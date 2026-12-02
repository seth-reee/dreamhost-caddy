package dreamhost

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/libdns/libdns"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestACMERecordLifecycle(t *testing.T) {
	const owner = "_acme-challenge"
	const token = "challenge-token"
	const zonePath = "/v1/dns/example.com"
	var steps []string
	var stepsMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step := r.Method + " " + r.URL.Path
		stepsMu.Lock()
		steps = append(steps, step)
		stepsMu.Unlock()
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("authorization = %q", got)
		}
		var body any
		switch step {
		case "POST " + zonePath:
			body = map[string]any{"records": []any{map[string]any{
				"name": owner, "type": "TXT", "fields": map[string]any{"content": token},
			}}}
		case "DELETE " + zonePath:
			body = map[string]any{"record": map[string]any{
				"name": owner, "type": "TXT", "value": `"challenge-token"`,
			}}
		case "GET " + zonePath:
			w.Write([]byte(`{"data":[
				{"name":"_acme-challenge","type":"TXT","value":"other-token","fields":{"content":"other-token"}},
				{"name":"_acme-challenge","type":"TXT","value":"\"challenge-token\"","fields":{"content":"challenge-token"}}
			]}`))
			return
		case "GET /v1/tasks/123":
			w.Write([]byte(`{"taskId":"123","status":"success"}`))
			return
		default:
			t.Errorf("unexpected request %s", step)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var got any
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, body) {
			t.Errorf("%s body = %#v, want %#v (decode error %v)", step, got, body, err)
		}
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{"taskId":"123","status":"scheduled"}`))
	}))
	defer server.Close()

	original := httpClient
	t.Cleanup(func() { httpClient = original })
	httpClient = &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.dreamhost.com" {
			t.Errorf("unexpected request URL %s", r.URL)
		}
		r = r.Clone(r.Context())
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(server.URL, "http://")
		return http.DefaultTransport.RoundTrip(r)
	})}

	p := &Provider{APIKey: "test-key"}
	added, err := p.AppendRecords(t.Context(), "Example.com.", []libdns.Record{libdns.TXT{Name: owner, Text: token}})
	if err != nil || len(added) != 1 {
		t.Fatalf("AppendRecords = %v, %v", added, err)
	}
	deleted, err := p.DeleteRecords(t.Context(), "example.com.", added)
	if err != nil || !reflect.DeepEqual(deleted, added) {
		t.Fatalf("DeleteRecords = %v, %v; want %v", deleted, err, added)
	}
	want := []string{"POST " + zonePath, "GET /v1/tasks/123", "GET " + zonePath, "DELETE " + zonePath, "GET /v1/tasks/123"}
	stepsMu.Lock()
	defer stepsMu.Unlock()
	if !reflect.DeepEqual(steps, want) {
		t.Fatalf("requests = %v, want %v", steps, want)
	}
}
