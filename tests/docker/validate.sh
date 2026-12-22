#!/usr/bin/env bash
# In-container validation of the configurator (run by tests/docker/run.sh).
# Prints one "RESULT <PASS|FAIL|SKIP> <check> [detail]" line per check and
# exits with the number of failures (0 = all good).
#   validate.sh [installer options]
set -uo pipefail
[ $# -gt 0 ] || set -- --groups all   # the installer default is core,gui; validate everything
INSTALL_OPTS=("$@")
FAILS=0
OUT=/tmp/ykl-out
pass() { echo "RESULT PASS $1"; }
fail() { echo "RESULT FAIL $1 ${2:-}"; FAILS=$((FAILS + 1)); }
skip() { echo "RESULT SKIP $1 ${2:-}"; }
# check NAME CMD...: command must exit 0 and print no Python traceback.
check() {
  local name="$1"; shift
  if "$@" >"$OUT" 2>&1 && ! grep -q 'Traceback (most recent call last)' "$OUT"; then pass "$name"
  else fail "$name" "(exit $?)"; sed 's/^/    | /' "$OUT" | tail -25; fi
}
# check_rc NAME ALLOWED_RCS CMD...: command may exit with any listed code, no traceback.
check_rc() {
  local name="$1" allowed=" $2 " rc; shift 2
  "$@" >"$OUT" 2>&1; rc=$?
  if [[ "$allowed" == *" $rc "* ]] && ! grep -q 'Traceback (most recent call last)' "$OUT"; then pass "$name (rc=$rc)"
  else fail "$name" "(exit $rc)"; sed 's/^/    | /' "$OUT" | tail -25; fi
}
json_ok() { python3 -c 'import json,sys; json.load(sys.stdin)' <"$OUT"; }

. /etc/os-release
echo "=== $PRETTY_NAME -- installer options: ${INSTALL_OPTS[*]:-(default)}"

# 1. installer dry run then real install ------------------------------------
check "install --dry-run" bash scripts/install.sh --dry-run --yes --autostart no --start no "${INSTALL_OPTS[@]}"
check "install" bash scripts/install.sh --yes --autostart no --start no "${INSTALL_OPTS[@]}"
cat "$OUT" | sed 's/^/    | /' | grep -E '==>|warning|packages:' | head -40
for f in /usr/local/bin/yubikey-linux /etc/udev/rules.d/70-yubikey-linux.rules \
         /opt/yubikey-linux/lib/yubikey_linux/__init__.py /var/lib/yubikey-linux/install-manifest \
         /usr/share/icons/hicolor/scalable/apps/yubikey-linux.svg; do
  [ -e "$f" ] && pass "installed $f" || fail "installed $f"
done
find /opt/yubikey-linux -name '*.pyc' | grep -q . && fail "no bytecode in /opt" || pass "no bytecode in /opt"
YKL=/usr/local/bin/yubikey-linux

# 2. CLI ----------------------------------------------------------------------
check "version" $YKL --version
check_rc "doctor" "0 1" $YKL doctor
check_rc "deps check" "0 1" $YKL deps check
check "deps packages (4 families)" bash -c "for f in debian fedora rhel gentoo; do $YKL deps packages --family \$f >/dev/null || exit 1; done"
check "devices --all --json" $YKL --json devices --all; json_ok && pass "devices json" || fail "devices json"
check "udev status json" bash -c "$YKL --json udev status || true"
check_rc "audit" "0 1" $YKL audit
check_rc "audit --json" "0 1" $YKL --json audit; json_ok && pass "audit json" || fail "audit json"
check "usages --json" $YKL --json usages; json_ok && pass "usages json" || fail "usages json"
for u in $($YKL --json usages 2>/dev/null | python3 -c 'import json,sys; print(" ".join(x["id"] for x in json.load(sys.stdin)))'); do
  check "usage show $u" $YKL --json usage show "$u"
  # plan with defaults: success (0) or a clean refusal (2 validation, 3 dependency, 6 device, 7 unsupported, 10 safety)
  check_rc "usage plan $u" "0 2 3 6 7 8 10" $YKL --dry-run usage plan "$u"
done
for lang in en fr de nl es pt id zh_TW ja ru ko; do
  check "language $lang" $YKL --lang "$lang" usages
done
check "language catalogs" python3 -B scripts/check-i18n.py

# 3. real transaction + rollback (file-only usages) ---------------------------
snap() { for f in "$@"; do [ -e "$f" ] && sha256sum "$f" || echo "absent $f"; done; }
FILES=(/etc/sysctl.d/90-yubikey-linux-hardening.conf /etc/audit/rules.d/50-yubikey-linux.rules /etc/udev/rules.d/80-yubikey-linux-lock.rules)
before="$(snap "${FILES[@]}")"
check_rc "apply sysctl-hardening" "0 4 9" $YKL usage apply sysctl-hardening --yes
check_rc "apply lock-on-removal" "0 2 6 9" $YKL usage apply lock-on-removal --yes -o match=vendor
check_rc "journal" "0" $YKL journal
check "revert sysctl-hardening" bash -c "$YKL usage revert sysctl-hardening --yes || true"
check "revert lock-on-removal" bash -c "$YKL usage revert lock-on-removal --yes || true"
[ "$before" = "$(snap "${FILES[@]}")" ] && pass "rollback restores files" || fail "rollback restores files"
if [ -f /etc/pam.d/sudo ] && $YKL deps check 2>/dev/null | grep -q '^ok  *pam_u2f'; then
  pam_before="$(sha256sum /etc/pam.d/sudo)"
  check "apply pam (2FA, fallback, no enrollment)" $YKL usage apply pam --yes -o mode=key_and_password -o fallback=yes -o enroll=no -o services=sudo
  grep -q 'pam_u2f.so' /etc/pam.d/sudo && pass "pam_u2f in /etc/pam.d/sudo" || fail "pam_u2f in /etc/pam.d/sudo"
  check "revert pam" $YKL usage revert pam --yes
  [ "$pam_before" = "$(sha256sum /etc/pam.d/sudo)" ] && pass "pam rollback byte-exact" || fail "pam rollback byte-exact"
  check_rc "strict pam without credential refused" "10" $YKL usage apply pam --yes -o mode=key_only -o fallback=no -o enroll=no -o services=sudo
else
  skip "pam transaction" "pam_u2f not installed"
fi

# 4. unit tests ---------------------------------------------------------------
if python3 -c 'import pytest' 2>/dev/null || { (apt-get install -y -qq python3-pytest || dnf -y -q install python3-pytest) >/dev/null 2>&1 && python3 -c 'import pytest'; }; then
  check "unit tests" env PYTHONPATH=src python3 -B -m pytest -q -p no:cacheprovider -x tests/unit
  tail -3 "$OUT" | sed 's/^/    | /'
else
  skip "unit tests" "pytest not available"
fi

# 5. uninstall ----------------------------------------------------------------
check "uninstall --dry-run" bash /opt/yubikey-linux/uninstall.sh --dry-run --yes
check "uninstall" bash /opt/yubikey-linux/uninstall.sh --yes --purge --remove-packages
for f in /usr/local/bin/yubikey-linux /etc/udev/rules.d/70-yubikey-linux.rules /opt/yubikey-linux \
         /var/lib/yubikey-linux /usr/share/icons/hicolor/scalable/apps/yubikey-linux.svg; do
  [ -e "$f" ] && fail "removed $f" || pass "removed $f"
done

echo "=== failures: $FAILS"
exit "$FAILS"
