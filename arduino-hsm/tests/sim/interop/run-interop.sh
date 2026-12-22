#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Interoperability tests of the firmware core with the real Linux tools,
# through the simulator (build/ahsm-sim): libfido2 (fido2-token, fido2-cred,
# fido2-assert), OpenSSH, PC/SC (opensc-tool), ykman (OATH, PIV) and GnuPG.
#
# Prerequisites: `make build`, then once `sudo tests/sim/interop/setup-host.sh`.
# Run as your user (no sudo):   tests/sim/interop/run-interop.sh [--keep]
#
# Every test runs on a fresh simulator state in a temporary directory, with
# user presence confirmed automatically (--touch auto). The PINs and keys used
# here are the public factory defaults and RFC test vectors: nothing secret.
# A missing tool makes its tests SKIP; any FAIL makes the script exit 1.
#
# NB: the tools pick the simulator explicitly (hidraw path, reader name), so a
# real security key plugged in at the same time is never touched.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
sim="${AHSM_SIM:-$root/build/ahsm-sim}"
keep=0; [ "${1:-}" = "--keep" ] && keep=1

work="$(mktemp -d "${TMPDIR:-/tmp}/ahsm-interop.XXXXXX")"
log="$work/sim.log"
pass=0; fail=0; skip=0; sim_pid=""

cleanup() {
  [ -n "$sim_pid" ] && kill "$sim_pid" 2>/dev/null && wait "$sim_pid" 2>/dev/null
  [ -n "${GNUPGHOME:-}" ] && gpgconf --kill all 2>/dev/null
  if [ "$keep" -eq 1 ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

ok()   { pass=$((pass + 1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
ko()   { fail=$((fail + 1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && sed 's/^/       | /' <<<"$2" | head -15; }
sk()   { skip=$((skip + 1)); printf '  \033[33mSKIP\033[0m %s (%s)\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
b64()  { base64 -w0; }

[ -x "$sim" ] || { echo "simulator not built: run 'make build' (or set AHSM_SIM)" >&2; exit 2; }

echo "==> Starting the simulator ($sim)"
"$sim" --state "$work/state" --touch auto >"$log" 2>&1 &
sim_pid=$!
sleep 1
kill -0 "$sim_pid" 2>/dev/null || { cat "$log"; echo "simulator did not start" >&2; exit 2; }

# ---------------------------------------------------------------- FIDO (uhid)
echo "==> FIDO over /dev/uhid"
dev=""
for _ in $(seq 1 30); do
  for u in /sys/class/hidraw/hidraw*/device/uevent; do
    [ -e "$u" ] || continue
    if grep -qi '^HID_ID=0003:00001209:00000001' "$u" && grep -q 'simulator' "$u"; then
      dev="/dev/$(basename "$(dirname "$(dirname "$u")")")"
    fi
  done
  [ -n "$dev" ] && break
  sleep 0.2
done

if [ -z "$dev" ]; then
  sk "FIDO tests" "no simulator hidraw node: /dev/uhid not accessible? run setup-host.sh"
elif [ ! -r "$dev" ] || [ ! -w "$dev" ]; then
  sk "FIDO tests" "$dev not accessible to $(id -un): run setup-host.sh, then log in again if needed"
elif ! have fido2-token; then
  sk "FIDO tests" "fido2-tools not installed"
else
  echo "    device $dev"
  info="$(fido2-token -I "$dev" 2>&1)"
  if grep -q 'FIDO_2_0' <<<"$info" && grep -qi 'f5d0dff2-8616-4a63-bc4e-49c3fef82f39\|f5d0dff286164a63bc4e49c3fef82f39' <<<"$info"; then
    ok "fido2-token -I: CTAP2 getInfo, AAGUID of arduino-hsm"
  else
    ko "fido2-token -I" "$info"
  fi

  cdh="$(head -c32 /dev/urandom | b64)"
  printf '%s\n%s\n%s\n%s\n' "$cdh" "interop.example" "alice" "$(printf 'user-0001' | b64)" >"$work/cred.in"
  if fido2-cred -M -i "$work/cred.in" -o "$work/cred.out" "$dev" es256 >"$work/cred.log" 2>&1 &&
     fido2-cred -V -i "$work/cred.out" -o "$work/cred.pub" es256 >>"$work/cred.log" 2>&1; then
    ok "fido2-cred: make credential (ES256), attestation verified"
    credid="$(sed -n 1p "$work/cred.pub")"
    sed -n '2,$p' "$work/cred.pub" >"$work/pub.pem"
    cdh2="$(head -c32 /dev/urandom | b64)"
    printf '%s\n%s\n%s\n' "$cdh2" "interop.example" "$credid" >"$work/assert.in"
    if fido2-assert -G -i "$work/assert.in" -o "$work/assert.out" "$dev" >"$work/assert.log" 2>&1 &&
       fido2-assert -V -i "$work/assert.out" "$work/pub.pem" es256 >>"$work/assert.log" 2>&1; then
      ok "fido2-assert: assertion signature verified with the credential key"
    else
      ko "fido2-assert" "$(cat "$work/assert.log")"
    fi
  else
    ko "fido2-cred" "$(cat "$work/cred.log")"
  fi

  if have ssh-keygen; then
    if ssh-keygen -q -t ecdsa-sk -O "device=$dev" -O application=ssh:interop -N '' -C interop \
         -f "$work/id_sk" </dev/null >"$work/ssh.log" 2>&1; then
      echo "interop test" >"$work/msg"
      printf 'interop %s\n' "$(cut -d' ' -f1,2 "$work/id_sk.pub")" >"$work/allowed"
      if SSH_SK_PROVIDER=internal ssh-keygen -q -Y sign -f "$work/id_sk" -n file "$work/msg" >>"$work/ssh.log" 2>&1 &&
         ssh-keygen -Y verify -f "$work/allowed" -I interop -n file -s "$work/msg.sig" <"$work/msg" >>"$work/ssh.log" 2>&1; then
        ok "OpenSSH: ecdsa-sk key generated, signature verified"
      else
        ko "OpenSSH sign/verify" "$(cat "$work/ssh.log")"
      fi
    else
      ko "OpenSSH ssh-keygen -t ecdsa-sk" "$(cat "$work/ssh.log")"
    fi
  else
    sk "OpenSSH" "ssh-keygen not installed"
  fi
fi

# ------------------------------------------------------------ CCID (vpcd)
echo "==> Smart card over vpcd"
reader=""
if ! have opensc-tool; then
  sk "smart-card tests" "opensc not installed"
else
  for _ in $(seq 1 25); do
    reader="$(opensc-tool -l 2>/dev/null | grep -o 'Virtual PCD.*' | head -1)"
    # The card is "present" only once the simulator is connected to vpcd.
    [ -n "$reader" ] && opensc-tool -r "$reader" -a >/dev/null 2>&1 && break
    sleep 0.2
  done
  if [ -z "$reader" ]; then
    sk "smart-card tests" "no 'Virtual PCD' reader: install vsmartcard-vpcd (setup-host.sh) and restart pcscd"
  else
    echo "    reader '$reader'"
    atr="$(opensc-tool -r "$reader" -a 2>&1)"
    if grep -qi '41:72:64:75:48:53:4d\|41 72 64 75 48 53 4D' <<<"$atr"; then
      ok "PC/SC: card present, ATR carries 'ArduHSM'"
    else
      ko "PC/SC ATR" "$atr"
    fi

    if have ykman; then
      yk=(ykman --reader "$reader")
      out="$("${yk[@]}" info 2>&1)"
      if grep -qi 'serial' <<<"$out"; then ok "ykman info: Management applet answers"; else ko "ykman info" "$out"; fi

      # RFC 4226 test secret "12345678901234567890" (public test vector), given
      # on stdin rather than on the command line. First HOTP value: 755224.
      out="$(printf 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n' | "${yk[@]}" oath accounts add -f -o HOTP rfc4226 2>&1 &&
             "${yk[@]}" oath accounts code rfc4226 2>&1)"
      if grep -q '755224' <<<"$out"; then ok "ykman oath: HOTP account added, RFC 4226 code 755224"; else ko "ykman oath" "$out"; fi

      # PIV with the factory defaults (management key 010203...08, PIN 123456).
      mk=010203040506070801020304050607080102030405060708
      out="$("${yk[@]}" piv keys generate -m "$mk" -a ECCP256 9a "$work/piv.pub" 2>&1 &&
             "${yk[@]}" piv certificates generate -m "$mk" -P 123456 -s "CN=interop" 9a "$work/piv.pub" 2>&1 &&
             "${yk[@]}" piv info 2>&1)"
      if grep -q 'CN=interop' <<<"$out"; then ok "ykman piv: ECCP256 key in 9a, self-signed certificate"; else ko "ykman piv" "$out"; fi
    else
      sk "ykman tests" "ykman not installed"
    fi

    if have gpg; then
      export GNUPGHOME="$work/gnupg"; mkdir -m700 "$GNUPGHOME"
      printf 'disable-ccid\npcsc-shared\nreader-port %s\n' "$reader" >"$GNUPGHOME/scdaemon.conf"
      out="$(gpg --batch --card-status 2>&1)"
      if grep -q 'Application ID' <<<"$out" && grep -qi 'Version.*3\.4' <<<"$out"; then
        ok "GnuPG: gpg --card-status reads the OpenPGP card 3.4"
      else
        ko "gpg --card-status" "$out"
      fi
    else
      sk "GnuPG" "gpg not installed"
    fi
  fi
fi

kill -0 "$sim_pid" 2>/dev/null || ko "simulator still running at the end" "$(tail -20 "$log")"

echo
echo "interop: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
