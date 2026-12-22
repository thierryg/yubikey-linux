"""Local API server.

Security model:

* binds to ``127.0.0.1`` only (never a routable address);
* every endpoint except ``GET /v1/version`` requires
  ``Authorization: Bearer <token>``; the token is a 256-bit random value in
  ``~/.config/yubikey-linux/api-token`` (mode 0600), compared in constant time;
* requests with an ``Origin`` header are refused (no browser CSRF / DNS
  rebinding), and the ``Host`` header must be the loopback address;
* the API runs with the user's privileges: plans needing root are refused
  (``403``) -- use the CLI/GUI which elevate through sudo/pkexec;
* secrets are accepted only in request bodies, never logged, never echoed.
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from .. import APP_ID, __version__
from ..core.errors import YklError
from ..core.fsutil import atomic_write, read_text, xdg_dir
from .router import HttpError, Request, Response, Router

log = logging.getLogger(__name__)
MAX_BODY = 64 * 1024


def token_path() -> Path:
    """Location of the API token."""
    return xdg_dir("config") / APP_ID / "api-token"


def load_or_create_token(path: Optional[Path] = None) -> str:
    """Return the token, creating it (0600) on first use."""
    path = path or token_path()
    tok = (read_text(path) or "").strip()
    if len(tok) < 32:
        tok = secrets.token_urlsafe(32)
        atomic_write(path, tok + "\n", 0o600)
    return tok


def build_router(app) -> Router:
    """All API routes bound to an :class:`~yubikey_linux.app.Application`."""
    r = Router()

    def body_options(req: Request) -> Dict[str, Any]:
        b = req.body or {}
        if not isinstance(b, dict) or not isinstance(b.get("options", {}), dict):
            raise HttpError(400, "body must be {\"options\": {...}}")
        return {k: (",".join(v) if isinstance(v, list) else v) for k, v in b.get("options", {}).items()}

    def usage_json(u, ctx) -> Dict[str, Any]:
        tr = app.translator
        return {**u.describe(ctx), "title": tr(u.title_key), "description": tr(u.description_key),
                "status": u.status(ctx).to_dict()}

    def guard(fn):
        def wrapped(req: Request) -> Response:
            try:
                return fn(req)
            except YklError as exc:
                raise HttpError(422 if exc.exit_code in (2, 10) else 500, exc.message, exc.hint or "") from exc
        return wrapped

    @r.route("GET", "/v1/version")
    def version(req):
        return Response(200, app.version())

    @r.route("GET", "/v1/health")
    @guard
    def health(req):
        return Response(200, app.health().to_dict())

    @r.route("GET", "/v1/devices")
    @guard
    def devices(req):
        probe = req.q("probe", "1") != "0"
        return Response(200, [d.to_dict(full=probe) for d in app.devices(probe=probe, include_all=req.q("all") == "1")])

    @r.route("GET", "/v1/devices/{id}")
    @guard
    def device(req):
        d = app.device(urllib.parse.unquote(req.params["id"]))
        if d is None:
            raise HttpError(404, "device not found")
        return Response(200, d.to_dict())

    @r.route("GET", "/v1/audit")
    @guard
    def audit(req):
        return Response(200, app.audit(req.query.get("domain")).to_dict())

    @r.route("GET", "/v1/usages")
    @guard
    def usages(req):
        ctx = app.context()
        return Response(200, [usage_json(u, ctx) for u in app.usages.all()])

    @r.route("GET", "/v1/usages/{id}")
    @guard
    def usage(req):
        u = app.usage(req.params["id"])
        ctx = app.context()
        return Response(200, usage_json(u, ctx))

    @r.route("POST", "/v1/usages/{id}/plan")
    @guard
    def plan(req):
        return Response(200, app.plan(req.params["id"], body_options(req)).to_dict())

    @r.route("POST", "/v1/usages/{id}/apply")
    @guard
    def apply(req):
        p = app.plan(req.params["id"], body_options(req))
        if p.requires_root:
            raise HttpError(403, "this plan needs root", "use 'yubikey-linux usage apply' or the GUI")
        if any(getattr(c, "interactive", False) for c in p.changes):
            raise HttpError(409, "this plan needs a terminal (PIN/touch prompts)", "use the CLI wizard")
        return Response(200, {"transaction": app.apply(p), "plan": p.to_dict()})

    @r.route("POST", "/v1/usages/{id}/test")
    @guard
    def test(req):
        return Response(200, [t.to_dict() for t in app.test(req.params["id"], body_options(req))])

    @r.route("GET", "/v1/journal")
    @guard
    def journal(req):
        # File mementos (previous contents) may hold secrets of the files they replaced:
        # the API only exposes the metadata of each change.
        hidden = {"previous", "previous_text", "previous_body", "written_digest"}
        out = []
        for e in app.journal.load():
            e = dict(e)
            e["changes"] = [{k: v for k, v in c.items() if k not in hidden} for c in e.get("changes", [])]
            out.append(e)
        return Response(200, out)

    return r


class ApiServer:
    """Threaded HTTP server wrapping :func:`build_router`."""

    def __init__(self, app, port: int = 8765, host: str = "127.0.0.1", token: Optional[str] = None) -> None:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the API only binds to the loopback interface")
        self.router = build_router(app)
        self.token = token or load_or_create_token()
        router, tok = self.router, self.token

        class Handler(BaseHTTPRequestHandler):
            server_version = f"{APP_ID}/{__version__}"

            def log_message(self, fmt, *args):  # route through logging, never stderr
                log.info("api %s - %s", self.address_string(), fmt % args)

            def _send(self, resp: Response) -> None:
                data = json.dumps(resp.body, ensure_ascii=False, default=str).encode()
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _handle(self, method: str) -> None:
                url = urllib.parse.urlsplit(self.path)
                if self.headers.get("Origin"):
                    return self._send(Response(403, {"error": "cross-origin requests are refused"}))
                hosthdr = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
                if hosthdr not in ("127.0.0.1", "localhost", "::1"):
                    return self._send(Response(403, {"error": "invalid Host header"}))
                if url.path != "/v1/version":
                    auth = self.headers.get("Authorization", "")
                    given = auth[7:] if auth.startswith("Bearer ") else ""
                    if not hmac.compare_digest(given.encode(), tok.encode()):
                        return self._send(Response(401, {"error": "missing or invalid token"},
                                                   {"WWW-Authenticate": "Bearer"}))
                body = None
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                if length < 0:      # a negative length would make rfile.read() wait for EOF
                    return self._send(Response(400, {"error": "invalid Content-Length"}))
                if length > MAX_BODY:
                    return self._send(Response(413, {"error": "body too large"}))
                if length:
                    try:
                        body = json.loads(self.rfile.read(length))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        return self._send(Response(400, {"error": "invalid JSON"}))
                req = Request(method, url.path, query=urllib.parse.parse_qs(url.query), body=body,
                              headers=dict(self.headers))
                try:
                    resp = router.dispatch(req)
                except Exception:  # noqa: BLE001
                    log.exception("api handler crashed")
                    resp = Response(500, {"error": "internal error"})
                self._send(resp)

            def do_GET(self):  # noqa: N802
                self._handle("GET")

            def do_POST(self):  # noqa: N802
                self._handle("POST")

        server_cls = ThreadingHTTPServer
        if ":" in host:        # IPv6 loopback: the default server class is IPv4-only
            server_cls = type("ThreadingHTTPServerV6", (ThreadingHTTPServer,), {"address_family": socket.AF_INET6})
        self.httpd = server_cls((host, port), Handler)
        self.httpd.daemon_threads = True
        shown = f"[{host}]" if ":" in host else host
        self.url = f"http://{shown}:{self.httpd.server_address[1]}"

    def serve_forever(self) -> None:
        """Block serving requests."""
        self.httpd.serve_forever()

    def start(self) -> threading.Thread:
        """Serve in a background thread (tests, tray)."""
        t = threading.Thread(target=self.serve_forever, name="ykl-api", daemon=True)
        t.start()
        return t

    def shutdown(self) -> None:
        """Stop serving and close the socket."""
        self.httpd.shutdown()
        self.httpd.server_close()
