# yubikey-linux local API

Machine-readable specification: [openapi.yaml](openapi.yaml) (OpenAPI 3.0).

## Starting the server

```bash
yubikey-linux api serve                 # foreground, http://127.0.0.1:8765
systemctl --user enable --now yubikey-linux-api.service   # as a user service
yubikey-linux api token                 # print the bearer token
```

The server binds to the loopback interface only and runs with the privileges
of the user who started it. The token lives in
`~/.config/yubikey-linux/api-token` (mode 0600).

## Examples

```bash
TOKEN=$(yubikey-linux api token)
curl -s http://127.0.0.1:8765/v1/version
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8765/v1/devices?probe=0
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8765/v1/audit?domain=remote&domain=authentication"
curl -s -H "Authorization: Bearer $TOKEN" -X POST \
     -d '{"options": {"method": "ssh", "scope": "global"}}' \
     http://127.0.0.1:8765/v1/usages/git-signing/plan
```

## Rules

| Situation | Status |
|---|---|
| Missing or wrong token | 401 |
| Request with an `Origin` header, or a non-loopback `Host` | 403 |
| Plan needs root | 403 — use `yubikey-linux usage apply` or the GUI |
| Plan needs a terminal (PIN, touch) | 409 — use the CLI wizard |
| Invalid options or refused by a safety guard | 422 |
| Body over 64 KiB / invalid JSON | 413 / 400 |
| Unknown route / wrong method | 404 / 405 |

Secret options sent in a request body are used for that request only: they
are never logged, journaled or returned.
