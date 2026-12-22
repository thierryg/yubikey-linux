#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Undo tests/sim/interop/setup-host.sh (run as root). The vsmartcard package
# is kept unless --purge is given.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
user="${SUDO_USER:-}"
rm -f /etc/udev/rules.d/70-ahsm-sim.rules && udevadm control --reload-rules
[ -n "$user" ] && setfacl -x "u:$user" /dev/uhid 2>/dev/null || true
if [ "${1:-}" = "--purge" ]; then
  if command -v apt-get >/dev/null; then apt-get remove -y vsmartcard-vpcd; else dnf remove -y vsmartcard; fi
  systemctl restart pcscd.socket pcscd.service 2>/dev/null || true
fi
echo "host restored"
