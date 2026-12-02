package dreamhost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"
)

const apiBase = "https://api.dreamhost.com"

type recordKey struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type apiRecord struct {
	recordKey
	Protected bool `json:"isProtected"`
	Fields    struct {
		Content string `json:"content"`
	} `json:"fields"`
}

func (r apiRecord) rr() libdns.RR {
	data := r.Value
	if r.Type == "TXT" {
		data = r.Fields.Content
	}
	return libdns.RR{Name: r.Name, Type: r.Type, Data: data, TTL: 5 * time.Minute}
}

type recordInput struct {
	Name   string         `json:"name,omitempty"`
	Type   string         `json:"type"`
	Fields map[string]any `json:"fields"`
}

func input(rr libdns.RR) (recordInput, error) {
	in := recordInput{Name: rr.Name, Type: rr.Type}
	switch rr.Type {
	case "A", "AAAA":
		in.Fields = map[string]any{"ip": rr.Data}
	case "TXT", "CNAME", "NS", "PTR", "ALIAS":
		in.Fields = map[string]any{"content": rr.Data}
	case "CAA", "SRV", "NAPTR":
		parsed, err := dns.NewRR("record.invalid. 300 IN " + rr.Type + " " + rr.Data)
		if err != nil {
			return in, fmt.Errorf("invalid %s record: %w", rr.Type, err)
		}
		switch r := parsed.(type) {
		case *dns.CAA:
			in.Fields = map[string]any{"flag": r.Flag, "tag": r.Tag, "value": r.Value}
		case *dns.NAPTR:
			in.Fields = map[string]any{"order": r.Order, "preference": r.Preference, "flag": r.Flags, "service": r.Service, "regex": r.Regexp, "content": r.Replacement}
		case *dns.SRV:
			labels := strings.SplitN(rr.Name, ".", 3)
			if len(labels) < 2 || !strings.HasPrefix(labels[0], "_") || !strings.HasPrefix(labels[1], "_") {
				return in, fmt.Errorf("invalid SRV owner %q", rr.Name)
			}
			in.Name = ""
			in.Fields = map[string]any{"priority": r.Priority, "weight": r.Weight, "port": r.Port, "content": r.Target, "symbolicName": labels[0][1:], "protocol": labels[1][1:]}
			if len(labels) == 3 {
				in.Fields["sub"] = labels[2]
			}
		}
	default:
		return in, fmt.Errorf("DreamHost API does not support writing %s records", rr.Type)
	}
	return in, nil
}

var httpClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (p *Provider) request(ctx context.Context, method, path string, payload, result any, status int) error {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, apiBase+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.APIKey)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("DreamHost %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		return fmt.Errorf("DreamHost %s %s: HTTP %d (correlation ID %q, Retry-After %q)", method, path, resp.StatusCode, resp.Header.Get("Correlation-ID"), resp.Header.Get("Retry-After"))
	}
	return json.NewDecoder(resp.Body).Decode(result)
}

func zonePath(zone string) string {
	return "/v1/dns/" + url.PathEscape(strings.ToLower(strings.TrimSuffix(zone, ".")))
}

func (p *Provider) change(ctx context.Context, method, zone string, payload any) error {
	var task struct {
		ID     string `json:"taskId"`
		Status string `json:"status"`
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := p.request(ctx, method, zonePath(zone), payload, &task, http.StatusAccepted); err != nil {
		return err
	}
	if _, err := strconv.ParseUint(task.ID, 10, 64); err != nil {
		return fmt.Errorf("DreamHost returned an invalid task ID")
	}
	id := task.ID
	for task.Status == "scheduled" {
		select {
		case <-ctx.Done():
			return fmt.Errorf("DreamHost task %s: %w", id, ctx.Err())
		case <-time.After(2 * time.Second):
		}
		task.Status = ""
		if err := p.request(ctx, http.MethodGet, "/v1/tasks/"+id, nil, &task, http.StatusOK); err != nil {
			return err
		}
	}
	if task.Status != "success" {
		return fmt.Errorf("DreamHost task %s ended with status %q", id, task.Status)
	}
	return nil
}

func (p *Provider) list(ctx context.Context, zone string) ([]apiRecord, error) {
	var result struct {
		Data []apiRecord `json:"data"`
	}
	err := p.request(ctx, http.MethodGet, zonePath(zone), nil, &result, http.StatusOK)
	return result.Data, err
}

func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	records, err := p.list(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		parsed, err := record.rr().Parse()
		if err != nil {
			return nil, fmt.Errorf("DreamHost returned invalid %s record %q: %w", record.Type, record.Name, err)
		}
		out = append(out, parsed)
	}
	return out, nil
}

func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	inputs := make([]recordInput, 0, len(records))
	out := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		rr := record.RR()
		in, err := input(rr)
		if err != nil {
			return nil, err
		}
		rr.TTL = 5 * time.Minute
		parsed, err := rr.Parse()
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
		out = append(out, parsed)
	}
	// The API accepts at most 30 records of any one type per request.
	for start := 0; start < len(inputs); start += 30 {
		end := min(start+30, len(inputs))
		if err := p.change(ctx, http.MethodPost, zone, map[string]any{"records": inputs[start:end]}); err != nil {
			return out[:start], err
		}
	}
	return out, nil
}

// SetRecords preserves the legacy provider's add-only behavior.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.AppendRecords(ctx, zone, records)
}

func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}
	existing, err := p.list(ctx, zone)
	if err != nil {
		return nil, err
	}
	wanted := make(map[recordKey]bool, len(records))
	for _, record := range records {
		rr := record.RR()
		wanted[recordKey{strings.ToLower(rr.Name), rr.Type, rr.Data}] = true
	}
	var deleted []libdns.Record
	for _, record := range existing {
		rr := record.rr()
		if record.Protected || !wanted[recordKey{strings.ToLower(rr.Name), rr.Type, rr.Data}] {
			continue
		}
		parsed, err := rr.Parse()
		if err != nil {
			return deleted, err
		}
		if err := p.change(ctx, http.MethodDelete, zone, map[string]recordKey{"record": record.recordKey}); err != nil {
			return deleted, err
		}
		deleted = append(deleted, parsed)
	}
	return deleted, nil
}

var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
