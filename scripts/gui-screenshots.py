#!/usr/bin/env python3
"""GUI smoke test and documentation screenshots (DEMO DATA, development only).

Instantiates the main window, every page and every wizard step under the
Qt ``offscreen`` platform and saves ``gui-*.png`` screenshots::

    QT_QPA_PLATFORM=offscreen python3 -B scripts/gui-screenshots.py [LANG] [OUTDIR]

LANG defaults to ``en``; OUTDIR defaults to ``docs/user-guide/images``.

Everything shown is a *demo data set* built in this script only: fake USB
devices (a YubiKey 5 NFC, the arduino-hsm prototype, an unknown FIDO token),
a fake journal and a fake score history, in a throw-away XDG directory under
the system temporary directory. The application runs in ``dry_run`` mode and
terminal elevation is stubbed, so nothing on the host is changed. The real
code paths never use this data.
"""
import os, sys, json, tempfile, time
from pathlib import Path
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
lang = sys.argv[1] if len(sys.argv) > 1 else "en"
outdir = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "docs/user-guide/images"
outdir.mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp(prefix="ykl-screenshots-", dir=os.environ.get("YKL_SCREENSHOT_TMP")))
os.environ["HOME"] = str(tmp / "home" / "alice")     # demo operator: paths display as ~/...
os.environ["XDG_CONFIG_HOME"] = str(tmp / "home" / "alice" / ".config")
os.environ["XDG_STATE_HOME"] = str(tmp / "state")

from yubikey_linux.gui.qt import QtCore, QtWidgets
from yubikey_linux.app import Application
from yubikey_linux.core.settings import SettingsStore
from yubikey_linux.devices.model import UsbDevice, UsbInterface
from yubikey_linux.core.capability import Capability, CapabilityState
from yubikey_linux.gui import wizard as wizmod

qapp = QtWidgets.QApplication(["ykl"])
qapp.setStyle("Fusion")
store = SettingsStore(tmp / "settings.json")
app = Application(settings_store=store, journal_path=tmp / "journal.json", dry_run=True,
                  user_device_dirs=[tmp / "home" / "alice" / ".config" / "yubikey-linux" / "devices.d"])
app.translator.set_language(lang)

fido = UsbInterface(0, 3, 0, 0, hid_fido=True)
kbd = UsbInterface(1, 3, 1, 1)
mouse = UsbInterface(2, 3, 1, 2)
ccid = UsbInterface(2, 0x0B, 0, 0)
usbs = [
    UsbDevice("1-2", 1, 7, "1050", "0407", "Yubico", "YubiKey OTP+FIDO+CCID", "", "5.72", "12", 0, (kbd, fido, ccid), ("/dev/hidraw3",)),
    UsbDevice("1-3", 1, 9, "1209", "0001", "arduino-hsm", "arduino-hsm Portenta H7 SE050 FIDO+CCID", "AH000042", "0.10", "12", 0, (fido, kbd, ccid), ("/dev/hidraw5",)),
    # fictive unknown token (made-up USB ID): the device the New device support demo teaches
    UsbDevice("1-4", 1, 11, "ec0f", "f1d2", "Example Corp", "Example Corp FIDO2 Key", "", "1.00", "12", 0,
              (fido, ccid), ("/dev/hidraw6",)),
    # a keyboard/mouse receiver: used to show the input-device warning of the New device support wizard
    UsbDevice("2-1", 2, 2, "046d", "c52b", "Logitech", "USB Receiver", "", "12.11", "12", 0, (kbd, mouse), ()),
]
devs = []
for u in usbs:
    d = app.inventory.build(u)
    if u.vid == "1050":
        d.firmware, d.serial, d.model = "5.7.2", "28411337", "YubiKey 5 NFC"
        d.capabilities.set(Capability("openpgp", CapabilityState.AVAILABLE, "gpg"))
        d.capabilities.set(Capability("otp_yubico", CapabilityState.UNAVAILABLE, "ykman", "OTP interface disabled"))
        d.capabilities.set(Capability("eddsa", CapabilityState.REQUIRES_FIRMWARE, "kb", "PIV Ed25519 needs 5.7"))
    devs.append(d)
sec = [d for d in devs if d.is_security_device]
app.devices = lambda probe=True, include_all=False, refresh=False: list(devs if include_all else sec)
app.enumerator.list = lambda: list(usbs)
now = time.strftime("%Y-%m-%dT%H:%M:%S")
entries = [
    {"id": "a1b2c3d4e5f6", "usage": "fido2", "time": "2026-12-18T09:12:44", "summary": "Set the FIDO2 PIN",
     "changes": [{"type": "command", "argv": ["fido2-token", "-S", "/dev/hidraw3"], "requires_root": False}]},
    {"id": "0f9e8d7c6b5a", "usage": "pam", "time": "2026-12-19T17:40:02", "summary": "Key + password for sudo",
     "changes": [{"type": "file", "path": "/etc/Yubico/u2f_keys", "requires_root": True},
                 {"type": "block", "path": "/etc/pam.d/sudo", "requires_root": True}]},
    {"id": "77aa88bb99cc", "usage": "git-signing", "time": "2026-12-20T11:03:10", "summary": "Sign commits with SSH",
     "changes": [{"type": "command", "argv": ["git", "config", "--global", "gpg.format", "ssh"]}]},
    {"id": "1234abcd5678", "usage": "sysctl-hardening", "time": "2026-12-15T08:00:00", "summary": "Kernel hardening",
     "reverted": "2026-12-16T10:00:00",
     "changes": [{"type": "file", "path": "/etc/sysctl.d/90-yubikey-linux.conf", "requires_root": True}]},
]
(tmp / "journal.json").write_text(json.dumps(entries))
hist = [{"time": "2026-12-%02dT10:00:00" % d, "score": s, "grade": "D"} for d, s in ((10, 48), (14, 55), (19, 61))]
(tmp / "state" / "yubikey-linux").mkdir(parents=True, exist_ok=True)
(tmp / "state" / "yubikey-linux" / "score-history.json").write_text(json.dumps(hist))
wizmod.run_in_terminal = lambda cmd: 0

# demo operator: never show the real login name or home directory in published screenshots
from yubikey_linux.usages import base as _ub
_ub.UserInfo.current = classmethod(lambda cls, name=None: cls("alice", tmp / "home" / "alice", os.getuid(), os.getgid()))
from yubikey_linux.gui.main_window import MainWindow
win = MainWindow(app, interactive=False, auto_refresh=False)
win.resize(1360, 860)
win.show()
win.refresh_all()
shots = []

def snap(name, widget=None):
    for _ in range(6):
        qapp.processEvents()
    w = widget or win
    path = outdir / f"gui-{name}.png"
    w.grab().save(str(path))
    shots.append(path.name)

for pid in ["overview", "keys", "add-usage", "installed", "audit", "system", "history", "settings", "help"]:
    win.go(pid)
    if pid == "keys":
        win.pages["keys"].list.setCurrentRow(1)
    if pid == "audit":
        t = win.pages["audit"].tree
        if t.topLevelItemCount() and t.topLevelItem(0).childCount():
            t.setCurrentItem(t.topLevelItem(0).child(0))
    snap(pid)

# add-key wizard
win.go("add-key")
ak = win.pages["add-key"]
ak.found.setCurrentRow(0)
for i, step in enumerate(ak.wiz.ids):
    ak.wiz.go_to(i)
    snap(f"add-key-{i+1}-{step}")
# arduino-hsm identify
ak.found.setCurrentRow(1); ak.wiz.go_to(1); snap("add-key-2-identify-arduino-hsm")
# empty state of plug step
saved = list(sec); sec.clear(); win.refresh_devices(); ak.wiz.go_to(0); snap("add-key-1-plug-empty"); sec.extend(saved); win.refresh_devices()

# new-device wizard
win.go("new-device")
nd = win.pages["new-device"]
nd.refresh()
nd.usb_list.setCurrentRow(0)
for i, step in enumerate(nd.wiz.ids):
    if i:
        nd.wiz.go_next()
    snap(f"new-device-{i+1}-{step}")

# the same wizard on a keyboard/mouse receiver: red warning, no uaccess rule unless confirmed
nd.wiz.go_to(0)
nd.usb_list.setCurrentRow([c.vid for c in nd._choices].index("046d"))
for _i in range(len(nd.wiz.ids) - 1):
    nd.wiz.go_next()
snap("new-device-keyboard-warning")

# usage wizard
uw = wizmod.UsageWizard(app, "git-signing", False, win)
uw.resize(1180, 760)
uw.show()
for i, step in enumerate(uw.STEPS):
    if i == 3:
        uw.wiz.go_to(3); snap(f"usage-{i+1}-{step}", uw)
        uw._do_apply(); snap(f"usage-{i+1}-{step}-done", uw); continue
    uw.wiz.go_to(i)
    snap(f"usage-{i+1}-{step}", uw)
uw.close()
uw2 = wizmod.UsageWizard(app, "pam", False, win); uw2.resize(1180, 760); uw2.show()
uw2.wiz.go_to(1); snap("usage-pam-options", uw2)
uw2.wiz.go_to(2); snap("usage-pam-review", uw2)
uw2.close()
print("\n".join(shots))
print(f"{len(shots)} screenshots in {outdir} (demo state in {tmp})")
