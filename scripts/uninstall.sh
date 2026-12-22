#!/usr/bin/env bash
# yubikey-linux uninstaller: undoes what scripts/install.sh recorded in
# /var/lib/yubikey-linux/install-manifest.
#
# Usage: sudo uninstall.sh [options]
#   -y, --yes           do not ask for confirmation
#   --revert-config     first revert every configuration change applied by the
#                       configurator (PAM, sshd, sudo, udev, ... -- system
#                       journal and the invoking user's journal)
#   --remove-packages   also remove the packages the installer added
#   --purge             also delete state, logs and the invoking user's settings
#   --dry-run           print the actions only
#   -h, --help
#
# Configuration applied with the configurator is NOT reverted unless
# --revert-config is given: removing the tool must never silently weaken or
# break authentication (e.g. a PAM stack still referencing pam_u2f keeps
# working; a reverted one goes back to passwords).
set -Eeuo pipefail

STATE_DIR=/var/lib/yubikey-linux
MANIFEST="$STATE_DIR/install-manifest"
ASSUME_YES=0 DRY_RUN=0 REVERT=0 REMOVE_PKGS=0 PURGE=0
TARGET_USER="${SUDO_USER:-}"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then C_B=$'\e[1m' C_Y=$'\e[33m' C_R=$'\e[31m' C_G=$'\e[32m' C_0=$'\e[0m'
else C_B="" C_Y="" C_R="" C_G="" C_0=""; fi
step() { printf '%s==> %s%s\n' "$C_B" "$*" "$C_0"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s%s%s\n' "$C_G" "$*" "$C_0"; }
warn() { printf '    %swarning:%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$C_R" "$C_0" "$1" >&2; exit "${2:-1}"; }
usage() { sed -n '2,/^set -E/p' "$0" | sed -e '/^set -E/d' -e 's/^# \{0,1\}//'; }
run() { if [ "$DRY_RUN" = 1 ]; then printf '    [dry-run] %s\n' "$*"; else "$@"; fi; }
ask() {
  local ans
  if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then [ "${2:-n}" = y ]; return; fi
  read -r -p "$1 [y/N] " ans || ans=""
  case "${ans,,}" in y|yes|o|oui|j|ja|s|si) return 0 ;; *) return 1 ;; esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) ASSUME_YES=1 ;;
    --revert-config) REVERT=1 ;;
    --remove-packages) REMOVE_PKGS=1 ;;
    --purge) PURGE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" 2 ;;
  esac
  shift
done
[ "$(id -u)" -eq 0 ] || [ "$DRY_RUN" = 1 ] || die "run as root: sudo $0"
[ -f "$MANIFEST" ] || die "no installation manifest ($MANIFEST): nothing to uninstall"

# values KEY: unique manifest values for KEY, in reverse order of recording.
values() { grep "^$1=" "$MANIFEST" | cut -d= -f2- | tac | awk '!seen[$0]++'; }
PREFIX="$(values prefix | head -n1)"
PREFIX="${PREFIX:-/opt/yubikey-linux}"

step "yubikey-linux uninstaller"
info "manifest: $MANIFEST"
info "files: $(values file | wc -l), services: $(values service | wc -l), packages: $(values package | wc -l)"
ask "Uninstall yubikey-linux?" y || [ "$ASSUME_YES" = 1 ] || die "aborted" 1

cli() { PYTHONPATH="$PREFIX/lib" PYTHONDONTWRITEBYTECODE=1 python3 -B -m yubikey_linux "$@"; }

if [ "$REVERT" = 1 ] && [ -d "$PREFIX/lib/yubikey_linux" ]; then
  step "Reverting configuration changes (journal)"
  run cli journal --revert-all || warn "some system changes could not be reverted (see above)"
  if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != root ]; then
    run runuser -u "$TARGET_USER" -- env PYTHONPATH="$PREFIX/lib" PYTHONDONTWRITEBYTECODE=1 \
      python3 -B -m yubikey_linux journal --revert-all || warn "some user changes could not be reverted"
  fi
else
  info "configuration applied with the configurator is kept (use --revert-config to undo it)"
fi

step "Disabling the tray autostart"
for u in $(values autostart); do
  home="$(getent passwd "$u" | cut -d: -f6)"
  [ -n "$home" ] && run rm -f "$home/.config/autostart/yubikey-linux-tray.desktop" && ok "autostart removed for $u"
done

step "Restoring services"
for s in $(values service); do
  run systemctl disable --now "$s" || warn "could not disable $s"
done
for s in $(values openrc); do
  run rc-update del "$s" default || warn "could not remove $s from the default runlevel"
done

step "Removing files"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  if [ -e "$f" ] || [ -L "$f" ]; then run rm -f "$f" && info "removed $f"; fi
done < <(values file)
for d in $(values dir); do
  case "$d" in /|/usr|/usr/*bin|/etc|/opt|/home|/root|"") warn "refusing to remove $d" ;;
    *) [ -f "$d/.yubikey-linux" ] && run rm -rf "$d" && info "removed $d" ;;
  esac
done
command -v udevadm >/dev/null 2>&1 && run udevadm control --reload-rules || true
command -v update-desktop-database >/dev/null 2>&1 && run update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && run gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true

if [ "$REMOVE_PKGS" = 1 ]; then
  mapfile -t pkgs < <(values package)
  if [ ${#pkgs[@]} -gt 0 ]; then
    step "Removing ${#pkgs[@]} package(s) installed by the installer"
    info "${pkgs[*]}"
    if ask "Remove these packages (other software may use them)?" n; then
      . /etc/os-release
      case " ${ID:-} ${ID_LIKE:-} " in
        *" gentoo "*) run emerge --deselect "${pkgs[@]}" && info "run 'emerge --depclean' to finish" ;;
        *" fedora "*|*" rhel "*|*" centos "*) run dnf remove -y "${pkgs[@]}" ;;
        *) run apt-get remove -y "${pkgs[@]}" ;;
      esac
    fi
  fi
else
  info "packages kept (use --remove-packages to remove those the installer added)"
fi

if [ "$PURGE" = 1 ]; then
  step "Purging state and settings"
  run rm -rf "$STATE_DIR" /var/log/yubikey-linux-install.log
  if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != root ]; then
    home="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    run rm -rf "$home/.config/yubikey-linux" "$home/.local/state/yubikey-linux"
    info "kept: GnuPG/SSH keys, ~/.config/Yubico/u2f_keys and secrets encrypted to the card (yours, not the tool's)"
  fi
else
  run rm -f "$MANIFEST"
  info "journal kept in $STATE_DIR (use --purge to delete it)"
fi
ok "yubikey-linux uninstalled"
