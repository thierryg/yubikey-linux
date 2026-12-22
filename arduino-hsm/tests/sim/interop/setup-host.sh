#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# One-time host preparation for tests/sim/interop/run-interop.sh (run as root).
#
#   sudo tests/sim/interop/setup-host.sh          # prepare
#   sudo tests/sim/interop/teardown-host.sh       # undo
#
# What it does, and nothing else:
#   1. installs the vsmartcard virtual reader (package vsmartcard-vpcd on
#      Debian/Ubuntu, vsmartcard on Fedora/EL with EPEL) and restarts pcscd;
#   2. grants the invoking user read/write access to /dev/uhid with an ACL
#      (not persistent: it is gone after a reboot);
#   3. installs /etc/udev/rules.d/70-ahsm-sim.rules, which gives the logged-in
#      user access to the simulator's hidraw node only (HID 0003:1209:0001).
#
# The simulator stores keys in clear: it is a development tool.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
user="${SUDO_USER:-}"
[ -n "$user" ] && [ "$user" != root ] || { echo "run with sudo from your user account" >&2; exit 1; }

echo "==> Installing the vsmartcard virtual reader"
if command -v apt-get >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y vsmartcard-vpcd pcscd
elif command -v dnf >/dev/null; then
  dnf install -y vsmartcard pcsc-lite
else
  echo "unsupported package manager: install vsmartcard (vpcd) by hand" >&2; exit 1
fi
systemctl restart pcscd.socket pcscd.service 2>/dev/null || systemctl restart pcscd || true

echo "==> Granting $user access to /dev/uhid (until reboot)"
modprobe uhid 2>/dev/null || true
setfacl -m "u:$user:rw" /dev/uhid

echo "==> Installing the udev rule for the simulator's hidraw node"
cat > /etc/udev/rules.d/70-ahsm-sim.rules <<'RULE'
# arduino-hsm simulator (ahsm-sim) FIDO HID over uhid: development only.
# Installed by arduino-hsm tests/sim/interop/setup-host.sh.
SUBSYSTEM=="hidraw", KERNELS=="0003:1209:0001.*", TAG+="uaccess"
RULE
udevadm control --reload-rules

echo "done: now run tests/sim/interop/run-interop.sh as $user (no sudo)"
