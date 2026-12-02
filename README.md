DreamHost module for Caddy
===========================

This package contains a DNS provider module for [Caddy](https://github.com/caddyserver/caddy). It can be used to manage DNS records with DreamHost.

## Caddy module name

```
dns.providers.dreamhost
```

## Build

From this checkout, with Go 1.26 or newer and xcaddy installed:

```sh
xcaddy build v2.11.9 --with "github.com/seth-reee/dreamhost-caddy=$PWD"
./caddy list-modules | grep -Fx dns.providers.dreamhost
```

## DreamHost API key

Create a new key in the DreamHost panel's API Keys dashboard with DNS read and
write access. Legacy DreamHost API keys are incompatible with the v1 API.
Pass the new key as `DREAMHOST_API_KEY` in the Caddy service environment.

DNS writes use DreamHost's fixed five-minute TTL and wait for the API task to
finish. DreamHost currently excludes MX from v1 DNS writes. As with the legacy
provider, `SetRecords` only adds records.

See the [DreamHost API reference](https://developers.dreamhost.com/).

## Config examples

To use this module for the ACME DNS challenge, [configure the ACME issuer in your Caddy JSON](https://caddyserver.com/docs/json/apps/tls/automation/policies/issuer/acme/) like so:

```json
{
	"module": "acme",
	"challenges": {
		"dns": {
			"provider": {
				"name": "dreamhost",
				"api_key": "YOUR_DREAMHOST_API_KEY"
			}
		}
	}
}
```

or with the Caddyfile:

```
# globally
{
	acme_dns dreamhost {
		api_key {env.DREAMHOST_API_KEY}
	}
}
```
