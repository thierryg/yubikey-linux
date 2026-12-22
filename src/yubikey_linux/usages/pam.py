"""PAM authentication with a hardware key (pam_u2f or pam_yubico).

Policies (``mode`` x ``fallback``):

=====================  ===========  =========================================================
mode                   fallback     PAM line (inserted per service)
=====================  ===========  =========================================================
``key_only``           ``no``       ``auth [success=done new_authtok_reqd=done default=die]``
                                    *before* the password modules: the key alone logs in,
                                    nothing else does (passwordless, strict).
``key_only``           ``yes``      ``auth sufficient`` *before* the password modules: the key
                                    alone logs in; without it the password is asked.
``key_and_password``   ``no``       ``auth required`` *after* the password modules: both
                                    factors are mandatory (2FA).
``key_and_password``   ``yes``      same, plus ``nouserok``: users who have no enrolled key
                                    keep password-only access (progressive roll-out).
=====================  ===========  =========================================================

Only per-service files (``/etc/pam.d/sudo``...) are edited -- never the shared
``common-auth`` / ``system-auth`` stacks (those are owned by pam-auth-update or
authselect and would be overwritten). Each edit is a managed block, applied
atomically with a backup, journaled and reversible.

Lock-out guards: a strict policy is refused when the target user has no
enrolled credential, and the plan always tells the operator to keep a root
shell open and to run the built-in ``pamtester`` check before logging out.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.errors import SafetyError, ValidationError
from ..core.fsutil import atomic_write, backup_file, read_text
from ..core.runner import CommandRunner, CommandSpec
from ..core.transaction import Change, ManagedBlockChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext

PAM_DIR = "/etc/pam.d"

#: Services offered in the wizard: id -> human label.
SERVICES: Dict[str, str] = {
    "sudo": "sudo (privilege elevation)",
    "su": "su (switch user)",
    "polkit-1": "polkit (graphical administrator prompts)",
    "login": "console login (TTY)",
    "gdm-password": "GDM graphical login (GNOME)",
    "lightdm": "LightDM graphical login (Mint, Xfce...)",
    "sddm": "SDDM graphical login (KDE)",
    "kde": "KDE screen locker",
    "cinnamon-screensaver": "Cinnamon screen locker",
    "xscreensaver": "XScreenSaver",
}

#: Services where a strict policy can lock the operator out of the machine.
CRITICAL_SERVICES = {"login", "gdm-password", "lightdm", "sddm", "sudo", "su"}

#: Lines that represent the password step of a service stack.
_AUTH_ANCHOR = r"^\s*(-?auth\s|@include\s+common-auth\b)"

DEFAULT_ORIGIN = "pam://yubikey-linux"


def block_id(backend: str) -> str:
    """Managed block id for ``backend`` (``u2f`` or ``yubico``)."""
    return f"pam-{backend}"


def control_for(mode: str, fallback: bool) -> Tuple[str, str]:
    """Return ``(control, position)`` for a policy.

    :raises ValidationError: on an unknown mode.
    """
    if mode == "key_only":
        return ("sufficient", "before") if fallback else \
            ("[success=done new_authtok_reqd=done default=die]", "before")
    if mode == "key_and_password":
        return "required", "after_last"
    raise ValidationError(f"unknown PAM mode: {mode}")


def module_line(backend: str, mode: str, fallback: bool, authfile: Optional[str] = None,
                origin: str = DEFAULT_ORIGIN, require_pin: bool = False, cue: bool = True,
                debug: bool = False) -> str:
    """Build the PAM line for a policy (pure function, unit tested)."""
    control, _ = control_for(mode, fallback)
    if backend == "u2f":
        args = ["pam_u2f.so"]
        if authfile:
            args.append(f"authfile={authfile}")
        args += [f"origin={origin}", f"appid={origin}"]
        if cue:
            args.append("cue")
        if require_pin:
            args.append("pinverification=1")
        if mode == "key_and_password" and fallback:
            args.append("nouserok")
        if debug:
            args.append("debug")
    elif backend == "yubico":
        args = ["pam_yubico.so", "mode=challenge-response"]
        if debug:
            args.append("debug")
    else:
        raise ValidationError(f"unknown PAM backend: {backend}")
    return f"auth {control} {' '.join(args)}"


def find_module_lines(text: str, module: str) -> List[str]:
    """Active (non-comment) lines of ``text`` that load ``module``."""
    return [l for l in text.splitlines() if module in l and not l.lstrip().startswith("#")]


def has_auth_stack(text: str) -> bool:
    """``True`` when the file has an ``auth`` step we can anchor to."""
    return any(re.search(_AUTH_ANCHOR, l) for l in text.splitlines())


def parse_authfile(text: str) -> Dict[str, List[str]]:
    """Parse a pam_u2f mapping file: ``user:cred1:cred2`` per line."""
    out: Dict[str, List[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        user, _, rest = line.partition(":")
        creds = [c for c in rest.split(":") if c]
        out.setdefault(user, [])
        out[user] += [c for c in creds if c not in out[user]]
    return out


def render_authfile(mapping: Dict[str, List[str]]) -> str:
    """Serialize a mapping produced by :func:`parse_authfile`."""
    return "".join(f"{u}:{':'.join(c)}\n" for u, c in mapping.items() if c)


def merge_credential(text: str, pamu2fcfg_output: str, user: str) -> str:
    """Add the credential printed by ``pamu2fcfg`` to the mapping of ``user``.

    ``pamu2fcfg`` prints ``user:KH,PK,TYPE,FLAGS`` (or the bare credential
    with ``-n``). Duplicates are ignored.
    """
    out = pamu2fcfg_output.strip().splitlines()
    if not out:
        raise ValidationError("pamu2fcfg returned no credential")
    line = out[-1].strip()
    cred = line.split(":", 1)[1] if line.startswith(f"{user}:") else line.lstrip(":")
    if "," not in cred:
        raise ValidationError(f"unexpected pamu2fcfg output: {line[:40]}...")
    mapping = parse_authfile(text)
    mapping.setdefault(user, [])
    for c in cred.split(":"):
        if c and c not in mapping[user]:
            mapping[user].append(c)
    return render_authfile(mapping)


class U2fEnrollChange(Change):
    """Run ``pamu2fcfg`` (touch required) and merge the credential into the authfile."""

    def __init__(self, authfile: str, user: str, origin: str, require_pin: bool,
                 requires_root: bool) -> None:
        self.authfile = authfile
        self.user = user
        self.origin = origin
        self.require_pin = require_pin
        self.requires_root = requires_root
        self._previous: Optional[str] = None
        self._existed: Optional[bool] = None

    def argv(self) -> List[str]:
        """pamu2fcfg command line."""
        a = ["pamu2fcfg", "-u", self.user, "-o", self.origin, "-i", self.origin]
        if self.require_pin:
            a.append("-N")
        return a

    def describe(self) -> str:
        return f"enroll a FIDO credential for '{self.user}' (touch the key) into {self.authfile}"

    def apply(self, runner: CommandRunner) -> None:
        res = runner.run(CommandSpec(self.argv(), timeout=90, check=True))
        old = read_text(self.authfile)
        self._existed, self._previous = old is not None, old
        new = merge_credential(old or "", res.stdout, self.user)
        if old is not None:
            backup_file(self.authfile)
        mode = 0o644 if self.authfile.startswith("/etc/") else 0o600
        atomic_write(self.authfile, new, mode)

    def rollback(self, runner: CommandRunner) -> None:
        if self._existed is None:
            return
        if self._existed:
            atomic_write(self.authfile, self._previous or "")
        else:
            try:
                os.unlink(self.authfile)
            except FileNotFoundError:
                pass

    def to_record(self) -> Dict[str, Any]:
        return {"type": "file", "path": self.authfile, "existed": self._existed,
                "previous": self._previous, "requires_root": self.requires_root}


class PamUsage(Usage):
    """Linux login / sudo / screen-lock authentication with a hardware key."""

    id = "pam"
    title_key = "usage.pam.title"
    description_key = "usage.pam.description"
    group = "authentication"
    required_dependencies = ("pam_u2f", "pamu2fcfg")
    required_capabilities = ("fido_u2f", "fido2", "challenge_response")

    def __init__(self, pam_dir: str = PAM_DIR) -> None:
        self.pam_dir = pam_dir

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        authfile = ctx.settings.pam_authfile if ctx else "/etc/Yubico/u2f_keys"
        return [
            OptionSpec("mode", "choice", "Authentication policy",
                       "key_only: the key replaces the password; key_and_password: both are required (2FA).",
                       "key_and_password", ("key_only", "key_and_password")),
            OptionSpec("fallback", "bool", "Fall back to the password",
                       "key_only: accept the password when the key is absent. key_and_password: users "
                       "without an enrolled key keep password-only access.", True),
            OptionSpec("services", "multichoice", "PAM services", "Services to protect.",
                       ["sudo"], tuple(SERVICES)),
            OptionSpec("backend", "choice", "PAM module",
                       "u2f = pam_u2f (FIDO U2F/FIDO2, recommended); yubico = pam_yubico "
                       "HMAC-SHA1 challenge-response (slot 2).", "u2f", ("u2f", "yubico"), advanced=True),
            OptionSpec("enroll", "bool", "Enroll the key now",
                       "Register the plugged key for the user (touch it when it blinks).", True,
                       depends_on={"backend": "u2f"}),
            OptionSpec("user", "str", "User", "Account the key is enrolled for.",
                       ctx.user.name if ctx else ""),
            OptionSpec("authfile_scope", "choice", "Credential storage",
                       "central = /etc/Yubico/u2f_keys owned by root (users cannot add keys); "
                       "user = ~/.config/Yubico/u2f_keys.", "central", ("central", "user"),
                       advanced=True, depends_on={"backend": "u2f"}),
            OptionSpec("authfile", "path", "Central mapping file", "", authfile, advanced=True,
                       depends_on={"authfile_scope": "central"}),
            OptionSpec("require_pin", "bool", "Require the FIDO2 PIN",
                       "Adds pinverification=1 (FIDO2 keys with a PIN set).", False, advanced=True,
                       depends_on={"backend": "u2f"}),
            OptionSpec("origin", "str", "Origin / AppID",
                       "Fixed origin so credentials survive a hostname change.", DEFAULT_ORIGIN,
                       advanced=True, depends_on={"backend": "u2f"}),
            OptionSpec("debug", "bool", "Debug logging", "Add 'debug' (logs to the journal).", False, advanced=True),
            OptionSpec("force", "bool", "Override safety checks",
                       "Apply a strict policy even if no credential is enrolled yet (lock-out risk).",
                       False, advanced=True),
        ]

    def _service_path(self, service: str) -> str:
        return os.path.join(self.pam_dir, service)

    def _authfile(self, ctx: UsageContext, opts: Dict[str, Any]) -> Optional[str]:
        if opts["backend"] != "u2f":
            return None
        if opts.get("authfile_scope") == "user":
            return None        # pam_u2f default: ~/.config/Yubico/u2f_keys
        return opts.get("authfile") or ctx.settings.pam_authfile

    def _user_authfile(self, ctx: UsageContext, user: str) -> str:
        import pwd
        try:
            home = pwd.getpwnam(user).pw_dir
        except KeyError:
            home = str(ctx.user.home)
        return os.path.join(home, ".config", "Yubico", "u2f_keys")

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not opts["services"]:
            raise ValidationError("select at least one PAM service")
        if not opts.get("user"):
            raise ValidationError("a user name is required")
        if opts["backend"] == "yubico" and not ctx.deps.present("pam_yubico"):
            raise ValidationError("pam_yubico is not installed", hint="yubikey-linux deps install --dep pam_yubico")
        for s in opts["services"]:
            if not ctx.exists(self._service_path(s)):
                raise ValidationError(f"PAM service file not found: {self._service_path(s)}",
                                      hint="the corresponding program is not installed")

    def _enrolled(self, ctx: UsageContext, opts: Dict[str, Any]) -> bool:
        if opts["backend"] != "u2f":
            return True        # challenge files cannot be checked without the key
        path = self._authfile(ctx, opts) or self._user_authfile(ctx, opts["user"])
        return bool(parse_authfile(read_text(path, "") or "").get(opts["user"]))

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        backend, mode, fallback = opts["backend"], opts["mode"], opts["fallback"]
        authfile = self._authfile(ctx, opts)
        strict = not fallback
        summary = (f"{'passwordless' if mode == 'key_only' else 'two-factor'} authentication "
                   f"({'with' if fallback else 'without'} password fallback) for "
                   f"{', '.join(opts['services'])} using pam_{backend}")
        plan = Plan(self.id, summary)
        will_enroll = backend == "u2f" and opts.get("enroll")
        if strict and not will_enroll and not self._enrolled(ctx, opts) and not opts.get("force"):
            raise SafetyError(f"no credential is enrolled for '{opts['user']}': a strict policy would lock "
                              "this account out", hint="enable 'enroll' or use the password fallback")
        if will_enroll:
            path = authfile or self._user_authfile(ctx, opts["user"])
            plan.changes.append(U2fEnrollChange(path, opts["user"], opts["origin"],
                                                opts.get("require_pin", False),
                                                requires_root=path.startswith("/etc/")))
        if backend == "yubico":
            plan.manual_steps.append("Program slot 2 for HMAC-SHA1 challenge-response if it is empty: "
                                     "'ykman otp chalresp --touch --generate 2' (overwrites slot 2!).")
            plan.manual_steps.append(f"As {opts['user']}, store the initial challenge: 'ykpamcfg -2 -v'.")
        line = module_line(backend, mode, fallback, authfile, opts.get("origin", DEFAULT_ORIGIN),
                           opts.get("require_pin", False), True, opts.get("debug", False))
        _, position = control_for(mode, fallback)
        for service in opts["services"]:
            body = f"# {mode}, fallback={'yes' if fallback else 'no'} -- managed by yubikey-linux\n{line}"
            other = "yubico" if backend == "u2f" else "u2f"
            path = self._service_path(service)
            # Remove the other backend's block first: its 'auth' line would otherwise be the
            # anchor of the new block, which would land inside it and be removed with it.
            if f"yubikey-linux:{block_id(other)}" in (read_text(path, "") or ""):
                plan.changes.append(ManagedBlockChange(path, block_id(other), None, requires_root=True))
            plan.changes.append(ManagedBlockChange(path, block_id(backend), body,
                                                   position=position, anchor=_AUTH_ANCHOR,
                                                   requires_root=True))
            if strict and service in CRITICAL_SERVICES:
                plan.warnings.append(f"'{service}' will refuse logins without the key: keep a root shell "
                                     "open until the test succeeds.")
        plan.warnings.append("Keep a root shell open (sudo -i in another terminal) until "
                             "'yubikey-linux usage test pam' succeeds.")
        if ctx.distro.family in ("fedora", "rhel"):
            plan.warnings.append("authselect manages system-auth/password-auth; only per-service "
                                 "files are modified, which authselect leaves untouched.")
        plan.manual_steps.append("Enroll a backup key too: run the plan again with the second key plugged.")
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        out = []
        for service in SERVICES:
            text = read_text(self._service_path(service), "") or ""
            for backend in ("u2f", "yubico"):
                if f"BEGIN yubikey-linux:{block_id(backend)}" in text:
                    out.append(f"{service}: pam_{backend}")
                elif find_module_lines(text, f"pam_{backend}.so"):
                    out.append(f"{service}: pam_{backend} (configured outside yubikey-linux)")
        return out

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        results = []
        for service in opts.get("services") or ["sudo"]:
            text = read_text(self._service_path(service), "") or ""
            present = bool(find_module_lines(text, "pam_u2f.so") or find_module_lines(text, "pam_yubico.so"))
            results.append(CheckResult(f"{service}: module configured", present,
                                       self._service_path(service)))
        if opts.get("backend", "u2f") == "u2f":
            ok = self._enrolled(ctx, {**opts, "backend": "u2f"})
            results.append(CheckResult(f"credential enrolled for {opts.get('user')}", ok,
                                       self._authfile(ctx, opts) or "~/.config/Yubico/u2f_keys"))
        if ctx.runner.which("pamtester"):
            for service in opts.get("services") or ["sudo"]:
                results.append(CheckResult(
                    f"live test: pamtester {service} {opts.get('user')} authenticate", True,
                    "run it interactively: touch the key / type the password when asked", skipped=True))
        else:
            results.append(CheckResult("pamtester", False, "install pamtester for a live test", skipped=True))
        return results

    @staticmethod
    def live_test_command(service: str, user: str) -> Sequence[str]:
        """argv of the interactive live test."""
        return ["pamtester", service, user, "authenticate"]
