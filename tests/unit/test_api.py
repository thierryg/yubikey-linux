"""Local API: router, route handlers bound to a fake app, and the real HTTP server on an ephemeral port."""

import http.client
import json
import os
import socket
import stat
import sys
import urllib.error
import urllib.request

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import DEBIAN_SUDO, FakeApp, device, distro, english_translator  # noqa: E402,F401

from yubikey_linux.api import server as srv  # noqa: E402
from yubikey_linux.api.router import HttpError, Request, Response, Router  # noqa: E402
from yubikey_linux.app import HealthReport  # noqa: E402
from yubikey_linux.audit.model import AuditReport, Finding, Severity, Status  # noqa: E402
from yubikey_linux.core.errors import DeviceError, SafetyError, TransactionError  # noqa: E402
from yubikey_linux.core.transaction import Plan  # noqa: E402
from yubikey_linux.system.dependencies import DependencyReport  # noqa: E402
from yubikey_linux.system.desktop import DesktopInfo  # noqa: E402
from yubikey_linux.system.udev import UdevStatus  # noqa: E402
from yubikey_linux.usages import hardening  # noqa: E402
from yubikey_linux.usages.base import OptionSpec, Usage, UsageRegistry  # noqa: E402
from yubikey_linux.usages.devsecops import PackageSigningUsage  # noqa: E402
from yubikey_linux.usages.hardening import SysctlHardeningUsage  # noqa: E402
from yubikey_linux.usages.openpgp import OpenPgpUsage  # noqa: E402
from yubikey_linux.usages.static_password import StaticPasswordUsage  # noqa: E402

TOKEN = "t" * 43


# ================================================================ Router
def make_router():
    r = Router()

    @r.route("GET", "/items/{id}")
    def get_item(req):
        return Response(200, {"id": req.params["id"], "q": req.q("x"), "qd": req.q("y", "d")})

    @r.route("post", "/items/{id}")
    def post_item(req):
        raise HttpError(418, "teapot", "brew")

    @r.route("GET", "/a/{x}/b/{y}")
    def two(req):
        return Response(200, req.params)

    return r


def test_router_dispatch_params_and_query():
    resp = make_router().dispatch(Request("GET", "/items/42", query={"x": ["1", "2"]}))
    assert resp.status == 200 and resp.body == {"id": "42", "q": "1", "qd": "d"}


def test_router_two_params():
    assert make_router().dispatch(Request("get", "/a/1/b/2")).body == {"x": "1", "y": "2"}


def test_router_http_error():
    resp = make_router().dispatch(Request("POST", "/items/1"))
    assert resp.status == 418 and resp.body == {"error": "teapot", "hint": "brew"}


def test_router_405_with_allow():
    resp = make_router().dispatch(Request("DELETE", "/items/1"))
    assert resp.status == 405 and resp.headers == {"Allow": "GET, POST"}


@pytest.mark.parametrize("path", ["/items", "/items/", "/items/1/2", "/nope", "", "/a/1/b"])
def test_router_404(path):
    resp = make_router().dispatch(Request("GET", path))
    assert resp.status == 404 and path in resp.body["error"]


def test_router_routes_listing():
    assert make_router().routes() == [("GET", "/items/{id}"), ("POST", "/items/{id}"), ("GET", "/a/{x}/b/{y}")]


def test_router_handler_exception_propagates():
    r = Router()

    @r.route("GET", "/x")
    def boom(req):
        raise RuntimeError("bug")
    with pytest.raises(RuntimeError):
        r.dispatch(Request("GET", "/x"))


def test_request_q_default():
    assert Request("GET", "/").q("missing") is None


# ================================================================ build_router with a fake app
class Failing(Usage):
    id = "failing"
    title_key = "usage.pam.title"
    description_key = "usage.pam.description"

    def options(self, ctx=None):
        return [OptionSpec("kind", "choice", "K", default="device", choices=("device", "safety", "tx"))]

    def build_plan(self, ctx, opts):
        if opts["kind"] == "device":
            raise DeviceError("device unplugged", hint="plug it")
        if opts["kind"] == "safety":
            raise SafetyError("refused")
        return Plan(self.id, "ok")


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(hardening, "SYSCTL_DROPIN", str(tmp_path / "sysctl.conf"))
    reg = UsageRegistry([PackageSigningUsage(), StaticPasswordUsage(), SysctlHardeningUsage(), OpenPgpUsage(),
                         Failing()])
    rep = AuditReport([Finding("c1", "t", "keys", Severity.HIGH, Status.PASS)])
    health = HealthReport(distro(), DesktopInfo("KDE Plasma", "x11", True), DependencyReport(),
                          UdevStatus(True, True, generic_fido_rule=True))
    a = FakeApp(tmp_path, usages=reg, devices=[device()], audit_report=rep, health_report=health)
    return a


def call(app, method, path, body=None, query=None):
    return srv.build_router(app).dispatch(Request(method, path, query=query or {}, body=body))


def test_api_routes_table(app):
    assert srv.build_router(app).routes() == [
        ("GET", "/v1/version"), ("GET", "/v1/health"), ("GET", "/v1/devices"), ("GET", "/v1/devices/{id}"),
        ("GET", "/v1/audit"), ("GET", "/v1/usages"), ("GET", "/v1/usages/{id}"),
        ("POST", "/v1/usages/{id}/plan"), ("POST", "/v1/usages/{id}/apply"), ("POST", "/v1/usages/{id}/test"),
        ("GET", "/v1/journal")]


def test_api_version(app):
    assert call(app, "GET", "/v1/version").body == {"name": "yubikey-linux", "version": "1.0.0"}


def test_api_health(app):
    r = call(app, "GET", "/v1/health")
    assert r.status == 200 and r.body["ok"] is True and r.body["desktop"]["tray_supported"] == "yes"


@pytest.mark.parametrize("query,has_reports", [({}, True), ({"probe": ["0"]}, False), ({"probe": ["1"]}, True)])
def test_api_devices(app, query, has_reports):
    r = call(app, "GET", "/v1/devices", query=query)
    assert r.status == 200 and len(r.body) == 1 and ("reports" in r.body[0]) is has_reports


def test_api_device_by_quoted_id(app):
    r = call(app, "GET", "/v1/devices/usb%3A1050%3A0407%3A12345678")
    assert r.status == 200 and r.body["serial"] == "12345678"


def test_api_device_not_found(app):
    r = call(app, "GET", "/v1/devices/zzz")
    assert r.status == 404 and r.body["error"] == "device not found"


def test_api_audit_domains(app):
    r = call(app, "GET", "/v1/audit", query={"domain": ["keys", "kernel"]})
    assert r.status == 200 and r.body["score"] == 100 and app.audit_domains == ["keys", "kernel"]


def test_api_usages(app):
    r = call(app, "GET", "/v1/usages")
    assert [u["id"] for u in r.body] == app.usages.ids()
    assert all("status" in u for u in r.body)
    r = call(app, "GET", "/v1/usages/static-password")
    assert r.body["id"] == "static-password" and r.body["status"]["state"] == "missing_dependency"


def test_api_unknown_usage_is_422(app):
    r = call(app, "GET", "/v1/usages/nope")
    assert r.status == 422 and "unknown usage" in r.body["error"] and "available" in r.body["hint"]


def test_api_plan(app):
    r = call(app, "POST", "/v1/usages/package-signing/plan", {"options": {"key": "K", "formats": ["rpm", "deb"]}})
    assert r.status == 200 and r.body["usage"] == "package-signing" and len(r.body["changes"]) == 2


def test_api_plan_no_body_uses_defaults(app):
    r = call(app, "POST", "/v1/usages/static-password/plan")
    assert r.status == 200 and r.body["options"]["slot"] == "2"


@pytest.mark.parametrize("body", [[1, 2], "x", {"options": [1]}, {"options": "a=b"}])
def test_api_plan_bad_body(app, body):
    r = call(app, "POST", "/v1/usages/static-password/plan", body)
    assert r.status == 400 and "options" in r.body["error"]


def test_api_plan_validation_error_422(app):
    r = call(app, "POST", "/v1/usages/static-password/plan", {"options": {"length": "99"}})
    assert r.status == 422 and "length" in r.body["error"]


def test_api_plan_secret_not_echoed(app):
    r = call(app, "POST", "/v1/usages/openpgp/plan", {"options": {"admin_pin": "PIN-98765432", "generate": "no"}})
    assert r.status == 200 and "PIN-98765432" not in json.dumps(r.body)


@pytest.mark.parametrize("kind,status", [("device", 500), ("safety", 422)])
def test_api_ykl_error_mapping(app, kind, status):
    r = call(app, "POST", "/v1/usages/failing/plan", {"options": {"kind": kind}})
    assert r.status == status
    if kind == "device":
        assert r.body == {"error": "device unplugged", "hint": "plug it"}
    else:
        assert r.body == {"error": "refused", "hint": ""}


def test_api_apply_refuses_root(app):
    r = call(app, "POST", "/v1/usages/sysctl-hardening/apply", {"options": {}})
    assert r.status == 403 and "root" in r.body["error"] and app.applied == []


def test_api_apply_refuses_interactive(app):
    r = call(app, "POST", "/v1/usages/static-password/apply", {"options": {}})
    assert r.status == 409 and "terminal" in r.body["error"] and app.applied == []


def test_api_apply_ok(app):
    r = call(app, "POST", "/v1/usages/package-signing/apply", {"options": {"key": "K"}})
    assert r.status == 200 and r.body["transaction"] == "tx0001" and r.body["plan"]["usage"] == "package-signing"
    assert len(app.applied) == 1


def test_api_apply_transaction_error_500(app):
    def boom(plan):
        raise TransactionError("write failed", rolled_back=True)
    app.apply = boom
    r = call(app, "POST", "/v1/usages/package-signing/apply", {"options": {"key": "K"}})
    assert r.status == 500 and r.body["error"] == "write failed"


def test_api_test(app):
    r = call(app, "POST", "/v1/usages/static-password/test", {"options": {}})
    assert r.status == 200 and r.body == []


def test_api_journal(app):
    app.journal.append({"id": "t1", "usage": "pam"})
    app.journal.append({"id": "t2", "usage": "wireguard",
                        "changes": [{"type": "file", "path": "/etc/wireguard/wg0.conf",
                                     "previous": "[Interface]\nPrivateKey = SECRET\n", "previous_mode": 384}]})
    body = call(app, "GET", "/v1/journal").body
    assert body[0] == {"id": "t1", "usage": "pam", "changes": []}
    assert body[1]["changes"] == [{"type": "file", "path": "/etc/wireguard/wg0.conf", "previous_mode": 384}]
    assert "SECRET" not in str(body)          # file mementos never leave the journal file


def test_api_method_not_allowed(app):
    r = call(app, "GET", "/v1/usages/pam/apply")
    assert r.status == 405 and r.headers["Allow"] == "POST"


# ================================================================ token
@pytest.fixture
def xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    return tmp_path / "cfg"


def test_token_path(xdg):
    assert srv.token_path() == xdg / "yubikey-linux" / "api-token"


def test_token_created_0600_and_reused(xdg):
    tok = srv.load_or_create_token()
    p = srv.token_path()
    assert len(tok) >= 32 and p.read_text() == tok + "\n"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert srv.load_or_create_token() == tok


def test_short_token_replaced(tmp_path):
    p = tmp_path / "tok"
    p.write_text("short\n")
    tok = srv.load_or_create_token(p)
    assert tok != "short" and len(tok) >= 32


def test_existing_token_kept(tmp_path):
    p = tmp_path / "tok"
    p.write_text("  " + "k" * 40 + "  \n")
    assert srv.load_or_create_token(p) == "k" * 40


# ================================================================ real HTTP server
@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "::", "example.com", ""])
def test_server_refuses_non_loopback(app, host, xdg):
    with pytest.raises(ValueError, match="loopback"):
        srv.ApiServer(app, port=0, host=host, token=TOKEN)
    assert not (xdg / "yubikey-linux" / "api-token").exists()


@pytest.fixture
def server(app, xdg):
    s = srv.ApiServer(app, port=0, token=TOKEN)
    s.start()
    yield s
    s.shutdown()


def request(server, path, method="GET", token=TOKEN, body=None, headers=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(server.url + path, data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read()), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read()), dict(exc.headers)


def test_server_url(server):
    assert server.url.startswith("http://127.0.0.1:") and int(server.url.rsplit(":", 1)[1]) > 0


def test_server_version_without_token(server):
    code, body, headers = request(server, "/v1/version", token=None)
    assert code == 200 and body["name"] == "yubikey-linux"
    assert headers["Content-Type"] == "application/json; charset=utf-8"
    assert headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("token", [None, "", "wrong", TOKEN + "x", TOKEN[:-1]])
def test_server_401(server, token):
    code, body, headers = request(server, "/v1/usages", token=token)
    assert code == 401 and body["error"] == "missing or invalid token"
    assert headers["WWW-Authenticate"] == "Bearer"


def test_server_401_wrong_scheme(server):
    code, _, _ = request(server, "/v1/usages", token=None, headers={"Authorization": f"Basic {TOKEN}"})
    assert code == 401


def test_server_authorized(server):
    code, body, _ = request(server, "/v1/usages")
    assert code == 200 and isinstance(body, list)


@pytest.mark.parametrize("path", ["/v1/version", "/v1/usages"])
def test_server_403_origin(server, path):
    code, body, _ = request(server, path, headers={"Origin": "http://evil.example"})
    assert code == 403 and "cross-origin" in body["error"]


def raw_request(server, method, path, headers, body=b""):
    port = int(server.url.rsplit(":", 1)[1])
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    conn.endheaders(body or None)
    resp = conn.getresponse()
    out = resp.status, json.loads(resp.read())
    conn.close()
    return out


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8765", "192.168.0.1", "", "127.0.0.2:1"])
def test_server_403_bad_host(server, host):
    hdr = {"Authorization": f"Bearer {TOKEN}"}
    if host:
        hdr["Host"] = host
    code, body = raw_request(server, "GET", "/v1/version", hdr)
    assert code == 403 and body["error"] == "invalid Host header"


@pytest.mark.parametrize("host", ["localhost", "localhost:1234", "127.0.0.1", "[::1]:8765"])
def test_server_loopback_hosts_accepted(server, host):
    code, _ = raw_request(server, "GET", "/v1/version", {"Host": host})
    assert code == 200


def test_server_413(server):
    code, body = raw_request(server, "POST", "/v1/usages/static-password/plan",
                             {"Host": "127.0.0.1", "Authorization": f"Bearer {TOKEN}",
                              "Content-Length": str(srv.MAX_BODY + 1)})
    assert code == 413 and body["error"] == "body too large"


@pytest.mark.parametrize("value", ["abc", "-1", "-100", "1.5"])
def test_server_400_invalid_content_length(server, value):
    code, body = raw_request(server, "POST", "/v1/usages/static-password/plan",
                             {"Host": "127.0.0.1", "Authorization": f"Bearer {TOKEN}", "Content-Length": value})
    assert code == 400 and body["error"] == "invalid Content-Length"


def test_server_body_at_limit_is_read(server):
    payload = json.dumps({"options": {}, "pad": "x" * (srv.MAX_BODY - 40)}).encode()
    assert len(payload) <= srv.MAX_BODY
    code, body, _ = request(server, "/v1/usages/static-password/plan", "POST", raw=payload)
    assert code == 200


@pytest.mark.parametrize("raw", [b"{not json", b"[1,", b"\xff\xfe", b"\x80abc", b"{\"a\": \"\xc3\x28\"}"])
def test_server_400_bad_json(server, raw):
    code, body, _ = request(server, "/v1/usages/static-password/plan", "POST", raw=raw)
    assert code == 400 and body["error"] == "invalid JSON"


def test_server_plan_roundtrip(server):
    code, body, _ = request(server, "/v1/usages/package-signing/plan", "POST",
                            body={"options": {"key": "KEY1", "formats": ["deb"]}})
    assert code == 200 and body["options"] == {"key": "KEY1", "formats": ["deb"]}


def test_server_apply_403_root(server):
    code, body, _ = request(server, "/v1/usages/sysctl-hardening/apply", "POST", body={"options": {}})
    assert code == 403


def test_server_404_and_405(server):
    assert request(server, "/v1/nothing")[0] == 404
    code, _, headers = request(server, "/v1/usages", "POST", body={})
    assert code == 405 and headers["Allow"] == "GET"


def test_server_handler_crash_is_500(server, app):
    def boom():
        raise RuntimeError("secret detail")
    app.health = boom
    code, body, _ = request(server, "/v1/health")
    assert code == 500 and body == {"error": "internal error"}


def test_server_token_from_file(app, xdg):
    s = srv.ApiServer(app, port=0)
    try:
        assert s.token == (xdg / "yubikey-linux" / "api-token").read_text().strip()
        assert stat.S_IMODE((xdg / "yubikey-linux" / "api-token").stat().st_mode) == 0o600
    finally:
        s.httpd.server_close()


def _ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_loopback(), reason="no IPv6 loopback")
def test_server_ipv6_loopback(app, xdg):
    s = srv.ApiServer(app, port=0, host="::1", token=TOKEN)
    s.start()
    try:
        assert s.url.startswith("http://[::1]:")
        with urllib.request.urlopen(s.url + "/v1/version", timeout=10) as resp:
            assert json.loads(resp.read())["name"] == "yubikey-linux"
    finally:
        s.shutdown()


def test_server_localhost_bind(app, xdg):
    s = srv.ApiServer(app, port=0, host="localhost", token=TOKEN)
    try:
        assert s.url.startswith("http://localhost:")
    finally:
        s.httpd.server_close()
