# Local HTTP API

The API exposes the facade to local programs: inventory tools, CI agents
running on a developer workstation, desktop widgets, scripts. It is a JSON
API over HTTP/1.1, bound to the loopback interface, authenticated by a
bearer token and running with the privileges of the user who started it.
It uses only the standard library (`http.server`, `json`, `hmac`,
`secrets`).

The machine-readable specification is `docs/api/openapi.yaml` (OpenAPI
3.0.3, every route, parameter, request body and response schema);
`docs/api/README.md` is the quick-start guide. This chapter documents the
design and the security rules that the specification cannot express.

![API components](diagrams/09-api-components.svg)

## Components

| Component | Module | Role |
|---|---|---|
| `ApiServer` | `api/server.py` | Validates the bind address, loads or creates the token, builds the router, creates a `ThreadingHTTPServer` (IPv4, or an IPv6 subclass for `::1`) with daemon threads; `serve_forever`, `start` (background thread `ykl-api`, used by tests), `shutdown` |
| `Handler` | `api/server.py` (inner class) | Transport checks, body parsing, dispatch, response serialization; request logs go to the `logging` tree instead of standard error |
| `Router` | `api/router.py` | Route table with `{name}` path parameters compiled to regular expressions; method matching; `HttpError` to JSON |
| `build_router(app)` | `api/server.py` | Binds the eleven handlers to an `Application`; `guard` maps domain errors to HTTP statuses |
| `Request`, `Response`, `HttpError` | `api/router.py` | Plain data classes; handlers are pure functions of a `Request`, so the router is tested without sockets |

## Routes

| Method | Path | Facade call | Success body |
|---|---|---|---|
| GET | `/v1/version` | `version()` | `{"name", "version"}`; the only route without authentication |
| GET | `/v1/health` | `health()` | Distribution, desktop, dependency statuses, udev state, services, issues, `ok` |
| GET | `/v1/devices` | `devices(probe, include_all)` | Device list; `?probe=0` skips the providers (fast, sysfs only); `?all=1` includes non-security USB devices |
| GET | `/v1/devices/{id}` | `device(id)` | One device with reports and objects; the id is URL-decoded (`usb%3A1050%3A0407%3A12345678`); 404 when not found |
| GET | `/v1/audit` | `audit(domains)` | Score, grade, domains, findings; `?domain=` is repeatable |
| GET | `/v1/usages` | `usages.all()`, `status` | Every usage with translated title and description, options, dependencies, capabilities, status |
| GET | `/v1/usages/{id}` | `usage(id)` | One usage, same shape |
| POST | `/v1/usages/{id}/plan` | `plan(id, options)` | `Plan.to_dict()`: changes (kind, description, root, interactive, preview), warnings, manual steps, options |
| POST | `/v1/usages/{id}/apply` | `plan` then `apply` | `{"transaction": ID, "plan": {...}}` |
| POST | `/v1/usages/{id}/test` | `test(id, options)` | List of `{name, ok, detail, skipped}` |
| GET | `/v1/journal` | `journal.load()` | Every journal entry (active and reverted), without the file mementos: `previous`, `previous_text`, `previous_body` and `written_digest` are removed from each change |

POST bodies have the form `{"options": {"name": value}}`; an absent body
means no options. List values are joined with commas, matching the CLI
syntax of `multichoice` options. Responses use the user's interface
language for translated fields (`Settings.language`, else the locale of the
service).

There is deliberately no revert route: reverting can touch any file a
transaction touched, including root-owned ones, and is left to the CLI and
the GUI where the operator sees what happens.

## Request processing

![API request processing](diagrams/09-api-request.svg)

Checks run in this order, before any handler code:

| Order | Check | Failure |
|---|---|---|
| 1 | Request has no `Origin` header (browsers always send one on cross-origin requests and on POST) | 403 `cross-origin requests are refused` |
| 2 | `Host` header (port stripped, brackets removed) is `127.0.0.1`, `localhost` or `::1` | 403 `invalid Host header` |
| 3 | `Authorization: Bearer TOKEN` matches, compared with `hmac.compare_digest` (constant time); skipped for `/v1/version` | 401 with `WWW-Authenticate: Bearer` |
| 4 | `Content-Length` is an integer, not negative | 400 `invalid Content-Length` |
| 5 | Body at most 64 KiB | 413 `body too large` |
| 6 | Body is valid UTF-8 JSON | 400 `invalid JSON` |
| 7 | A route matches the path | 404 `no route for PATH` |
| 8 | The route accepts the method | 405 with `Allow: METHODS` |
| 9 | Body has the `{"options": {...}}` shape | 400 |

Every response carries `Content-Type: application/json; charset=utf-8`,
`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. An
unexpected exception in a handler is logged with its traceback and returns
500 `internal error` without details.

### Error mapping

| Situation | Status | Body |
|---|---|---|
| `ValidationError` (exit code 2), for example an unknown usage or an invalid option | 422 | `{"error": MESSAGE, "hint": HINT}` |
| `SafetyError` (exit code 10), for example the PAM lock-out guard | 422 | same |
| Any other `YklError` (dependency, command, device, transaction) | 500 | same |
| Plan requires root (`apply` only) | 403 | `this plan needs root`, hint: use the CLI or the GUI |
| Plan contains an interactive change (`apply` only) | 409 | `this plan needs a terminal (PIN/touch prompts)` |
| Device not found | 404 | `device not found` |

## Security design

### Why these checks

* **Loopback only.** `ApiServer` raises `ValueError` for any host other
  than `127.0.0.1`, `::1` or `localhost`; there is no option to listen on
  a network interface. Remote management is out of scope (chapter 1).
* **Token.** Loopback is shared by every local user and by every process
  of the user, including sandboxed or compromised ones. The token
  (`secrets.token_urlsafe(32)`, 256 bits) is stored in
  `~/.config/yubikey-linux/api-token` with mode 0600, created atomically,
  and regenerated when the file holds fewer than 32 characters. Only
  processes that can read the user's files can call the API.
* **Origin and Host.** A web page in the user's browser can send requests
  to `127.0.0.1` (cross-site request forgery) or make the browser resolve
  an attacker's domain to `127.0.0.1` (DNS rebinding). Rejecting any
  `Origin` header blocks the former, checking `Host` blocks the latter, and
  the token, which the page cannot read, blocks both independently.
* **No root, no terminal.** The API never elevates (403 for root plans) and
  never drives PIN or touch prompts (409), so a token holder cannot change
  the system configuration or use the key without the operator in front of
  it. What remains possible is what the user could do with their own
  rights: user-level, non-interactive usages (chapter 6).
* **Bounded input.** The 64 KiB body limit, the negative length check and
  daemon threads bound the resources a single client can hold.
* **No secrets out.** Plans and journal entries are already free of secret
  option values (chapter 3); the token is never logged. `GET /v1/journal`
  additionally strips the file mementos (`previous`, `previous_text`,
  `previous_body`, `written_digest`) from every change: the journal file
  keeps them for reverts, but the API exposes only the metadata of each
  change (type, path, block id, mode, position, redacted argv, undo,
  `requires_root`) and the entry status (`reverted`, `revert_errors`).

> **Limitation.** `GET /v1/devices` and `/v1/audit` probe devices and run
> tools synchronously in the request thread; a slow `gpg` or `ykman` delays
> the response by up to the tool timeouts. Clients that poll should use
> `?probe=0`.

### systemd user unit

`data/systemd/yubikey-linux-api.service` is installed in
`/usr/lib/systemd/user/` and enabled per user with
`systemctl --user enable --now yubikey-linux-api.service`:

```ini
[Service]
Type=simple
ExecStart=/usr/local/bin/yubikey-linux api serve
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
# Plans applied through the API edit user files (~/.gitconfig, ~/.ssh/config...):
# the home stays writable; the system tree is read-only (root plans are refused anyway).
ProtectSystem=full
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=default.target
```

| Directive | Effect |
|---|---|
| `NoNewPrivileges` | `sudo` and set-uid helpers cannot gain privileges from the API process |
| `PrivateTmp` | Private `/tmp` |
| `ProtectSystem=full` | `/usr`, the boot loader directories and `/etc` are read-only for the API process: even a bug that let a plan through could not change the system configuration |
| no `ProtectHome` | The home stays writable, because the user-level plans the API accepts write there (`~/.gitconfig`, `~/.ssh/config`, `~/.config/...`) besides the token, settings, journal and logs |
| `RestrictAddressFamilies` | No raw, netlink or packet sockets |
| `IPAddressDeny=any`, `IPAddressAllow=localhost` | Network traffic restricted to loopback, a second barrier behind the bind check |

> **Note.** The unit protects the system tree only; the home directory is
> deliberately writable so that every user-level, non-interactive plan the
> API accepts can be applied under the unit. Root plans are refused by the
> API itself (403) before any change. Several sandboxing directives in
> *user* units depend on the systemd version and on unprivileged user
> namespaces; `systemd-analyze --user security yubikey-linux-api.service`
> shows what is enforced on a given host.

## Examples

```bash
TOKEN=$(yubikey-linux api token)
API=http://127.0.0.1:8765

curl -s $API/v1/version
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/devices?probe=0"
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/audit?domain=remote&domain=kernel" | jq .score

curl -s -H "Authorization: Bearer $TOKEN" -X POST \
     -d '{"options": {"method": "ssh", "scope": "global"}}' \
     $API/v1/usages/git-signing/plan

# A root plan is refused
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" \
     -X POST -d '{"options": {}}' $API/v1/usages/sysctl-hardening/apply   # 403
```

```json
{"error": "this plan needs root", "hint": "use 'yubikey-linux usage apply' or the GUI"}
```

The port defaults to `Settings.api_port` (8765, validated between 1024 and
65535) and can be overridden with `--port`.
