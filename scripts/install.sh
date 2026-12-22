#!/usr/bin/env bash
# yubikey-linux installer.
#
# Detects the distribution (Debian, Ubuntu, Mint, Fedora, RHEL/Rocky/Alma,
# Gentoo) and the desktop environment, installs the dependencies with the
# native package manager, installs the application under /opt/yubikey-linux,
# the CLI/GUI/tray launchers, udev rules, polkit policy, desktop entries and
# icon, enables pcscd, and optionally the tray icon at login. Every action is
# recorded in a manifest so that scripts/uninstall.sh can undo exactly what
# was done (packages are only removed on explicit request).
#
# Usage: sudo scripts/install.sh [options]
#   -y, --yes               non-interactive: accept the defaults below
#   --groups LIST           dependency groups (comma separated, default: core,gui;
#                           "all" for every group). Opt in case by case:
#                           core,gui,yubikey,openpgp,smartcard,fido,pam,ssh,git,
#                           luks,tpm,web,platform,network,devsecops,hardening
#   --minimal               only the required dependencies (core)
#   --no-deps               do not install packages
#   --no-gui                skip the Qt GUI/tray dependencies and launchers
#   --autostart yes|no|ask  tray icon at login for the invoking user (default no)
#   --start yes|no|ask      start the tray and open the configurator at the end (default no)
#   --prefix DIR            application directory (default /opt/yubikey-linux)
#   --dry-run               print the actions without changing the system
#   --force                 continue on an unsupported distribution
#   -h, --help
#
# Exit codes: 0 ok, 1 error, 2 usage error, 3 unsupported system.
set -Eeuo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_ROOT="$(dirname "$SCRIPT_DIR")"
PREFIX=/opt/yubikey-linux
BIN_DIR=/usr/local/bin
STATE_DIR=/var/lib/yubikey-linux
MANIFEST="$STATE_DIR/install-manifest"
LOG_FILE=/var/log/yubikey-linux-install.log
ASSUME_YES=0 DRY_RUN=0 FORCE=0 WITH_DEPS=1 WITH_GUI=1
GROUPS_ARG="core,gui" AUTOSTART=no START=no
DISTRO_ID="" DISTRO_FAMILY="" DISTRO_VERSION="" DISTRO_NAME=""
DESKTOP="none" SESSION_TYPE="tty"
TARGET_USER="${SUDO_USER:-}"
[ -n "$TARGET_USER" ] || { [ -n "${PKEXEC_UID:-}" ] && TARGET_USER="$(id -nu "$PKEXEC_UID" 2>/dev/null || true)"; }

# ---------------------------------------------------------------- output ---
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_B=$'\e[1m' C_G=$'\e[32m' C_Y=$'\e[33m' C_R=$'\e[31m' C_0=$'\e[0m'
else
  C_B="" C_G="" C_Y="" C_R="" C_0=""
fi
log()  { printf '%s\n' "$*" >>"$LOG_FILE" 2>/dev/null || true; }
step() { printf '%s==> %s%s\n' "$C_B" "$*" "$C_0"; log "==> $*"; }
info() { printf '    %s\n' "$*"; log "    $*"; }
ok()   { printf '    %s%s%s\n' "$C_G" "$*" "$C_0"; log "ok: $*"; }
warn() { printf '    %swarning:%s %s\n' "$C_Y" "$C_0" "$*" >&2; log "warning: $*"; }
die()  { printf '%serror:%s %s\n' "$C_R" "$C_0" "$1" >&2; log "error: $1"; exit "${2:-1}"; }
trap 'die "failed at line $LINENO: $BASH_COMMAND (see $LOG_FILE)"' ERR

usage() { sed -n '2,/^set -E/p' "$0" | sed -e '/^set -E/d' -e 's/^# \{0,1\}//'; }

# run CMD...: execute (or print in --dry-run), recording the command in the log.
run() {
  log "+ $*"
  if [ "$DRY_RUN" = 1 ]; then printf '    [dry-run] %s\n' "$*"; return 0; fi
  "$@"
}

# ask "question" default(y|n) -> returns 0 for yes
ask() {
  local q="$1" def="${2:-n}" ans
  if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then [ "$def" = y ]; return; fi
  if [ "$def" = y ]; then q="$q [Y/n] "; else q="$q [y/N] "; fi
  read -r -p "$q" ans || ans=""
  ans="${ans:-$def}"
  case "${ans,,}" in y|yes|o|oui|j|ja|s|si|sí) return 0 ;; *) return 1 ;; esac
}

# manifest KEY VALUE: record an action for the uninstaller.
manifest() {
  [ "$DRY_RUN" = 1 ] && return 0
  printf '%s=%s\n' "$1" "$2" >>"$MANIFEST"
}

# ---------------------------------------------------------------- options --
while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) ASSUME_YES=1 ;;
    --groups) GROUPS_ARG="${2:?}"; shift ;;
    --groups=*) GROUPS_ARG="${1#*=}" ;;
    --minimal) GROUPS_ARG="core" ;;
    --no-deps) WITH_DEPS=0 ;;
    --no-gui) WITH_GUI=0 ;;
    --autostart) AUTOSTART="${2:?}"; shift ;;
    --autostart=*) AUTOSTART="${1#*=}" ;;
    --start) START="${2:?}"; shift ;;
    --start=*) START="${1#*=}" ;;
    --prefix) PREFIX="${2:?}"; shift ;;
    --prefix=*) PREFIX="${1#*=}" ;;
    --dry-run) DRY_RUN=1 ;;
    --force) FORCE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" 2 ;;
  esac
  shift
done
[ "$GROUPS_ARG" = all ] && GROUPS_ARG=""   # no filter: every group
case "$AUTOSTART" in yes|no|ask) ;; *) die "--autostart expects yes, no or ask" 2 ;; esac
case "$START" in yes|no|ask) ;; *) die "--start expects yes, no or ask" 2 ;; esac

if [ "$(id -u)" -ne 0 ] && [ "$DRY_RUN" = 0 ]; then
  die "run as root: sudo $0 $*" 1
fi
[ "$DRY_RUN" = 1 ] && LOG_FILE=/dev/null
: >>"$LOG_FILE" 2>/dev/null || LOG_FILE=/dev/null

# --------------------------------------------------------------- detection -
detect_distro() {
  [ -r /etc/os-release ] || die "/etc/os-release not found: cannot identify the distribution" 3
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO_ID="${ID:-unknown}" DISTRO_VERSION="${VERSION_ID:-0}" DISTRO_NAME="${PRETTY_NAME:-$DISTRO_ID}"
  local ids=" ${ID:-} ${ID_LIKE:-} "
  case "$ids" in
    *" gentoo "*) DISTRO_FAMILY=gentoo ;;
    *" fedora "*)
      if [ "${ID:-}" = fedora ]; then DISTRO_FAMILY=fedora
      else
        case "$ids" in *" rhel "*|*" centos "*) DISTRO_FAMILY=rhel ;; *) DISTRO_FAMILY=fedora ;; esac
      fi ;;
    *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*) DISTRO_FAMILY=rhel ;;
    *" debian "*|*" ubuntu "*|*" linuxmint "*) DISTRO_FAMILY=debian ;;
    *) DISTRO_FAMILY=unknown ;;
  esac
}

# The installer runs through sudo, which drops the graphical environment:
# read it from a process of the invoking user's session.
user_session_env() {
  local var="$1" pid val
  [ -n "$TARGET_USER" ] || return 1
  for pid in $(pgrep -u "$TARGET_USER" -f 'gnome-session|plasmashell|xfce4-session|cinnamon-session|mate-session|lxqt-session|budgie|sway|Hyprland|gnome-shell|kwin' 2>/dev/null || true); do
    val="$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n "s/^$var=//p" | head -n1)"
    [ -n "$val" ] && { printf '%s' "$val"; return 0; }
  done
  return 1
}

detect_desktop() {
  DESKTOP="${XDG_CURRENT_DESKTOP:-}"
  SESSION_TYPE="${XDG_SESSION_TYPE:-}"
  [ -n "$DESKTOP" ] || DESKTOP="$(user_session_env XDG_CURRENT_DESKTOP || true)"
  [ -n "$SESSION_TYPE" ] || SESSION_TYPE="$(user_session_env XDG_SESSION_TYPE || true)"
  DESKTOP="${DESKTOP:-none}" SESSION_TYPE="${SESSION_TYPE:-tty}"
}

python_ok() {
  command -v python3 >/dev/null 2>&1 &&
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null
}

# ykl ARGS...: run the bundled CLI from the source tree (no bytecode written).
ykl() { PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC_ROOT/src" python3 -B -m yubikey_linux "$@"; }

# ---------------------------------------------------------- package steps --
pm_refresh() {
  case "$DISTRO_FAMILY" in
    debian) run apt-get update -qq ;;
    fedora|rhel) run dnf -q makecache ;;
    gentoo) info "Gentoo: run 'emerge --sync' yourself if the tree is old" ;;
  esac
}

pm_install() {
  [ $# -gt 0 ] || return 0
  case "$DISTRO_FAMILY" in
    debian) DEBIAN_FRONTEND=noninteractive run apt-get install -y --no-install-recommends "$@" ;;
    fedora|rhel) run dnf install -y "$@" ;;
    gentoo) run emerge --noreplace --quiet-build=y "$@" ;;
  esac
}

pm_installed() {
  case "$DISTRO_FAMILY" in
    debian) dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed' ;;
    fedora|rhel) rpm -q --whatprovides "$1" >/dev/null 2>&1 ;;
    gentoo) [ -n "$(compgen -G "/var/db/pkg/$1-[0-9]*" || true)" ] ;;
  esac
}

enable_rhel_repositories() {
  [ "$DISTRO_FAMILY" = rhel ] || return 0
  local major="${DISTRO_VERSION%%.*}"
  step "Enabling EPEL${major:+ and CRB/PowerTools} (RHEL family $major)"
  if [ "${DISTRO_ID}" = rhel ]; then
    run subscription-manager repos --enable "codeready-builder-for-rhel-${major}-$(uname -m)-rpms" || warn "could not enable CodeReady Builder"
    pm_installed epel-release || {
      run dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${major}.noarch.rpm"
      manifest package epel-release
    }
  else
    if [ "$major" -ge 9 ] 2>/dev/null; then run dnf config-manager --set-enabled crb || warn "crb not enabled"
    elif [ "$major" = 8 ]; then run dnf config-manager --set-enabled powertools || warn "powertools not enabled"; fi
    pm_installed epel-release || { pm_install epel-release; manifest package epel-release; }
  fi
}

install_dependencies() {
  [ "$WITH_DEPS" = 1 ] || { info "skipping dependencies (--no-deps)"; return 0; }
  step "Installing dependencies for $DISTRO_NAME ($DISTRO_FAMILY)"
  enable_rhel_repositories
  pm_refresh
  local groups=() g
  if [ -n "$GROUPS_ARG" ]; then IFS=, read -r -a groups <<<"$GROUPS_ARG"; fi
  [ "$WITH_GUI" = 1 ] || groups=("${groups[@]/gui/}")
  local args=(deps resolve --family "$DISTRO_FAMILY")
  for g in "${groups[@]}"; do [ -n "$g" ] && args+=(--group "$g"); done
  if [ "$WITH_GUI" = 0 ] && [ -z "$GROUPS_ARG" ]; then
    for g in core yubikey openpgp smartcard fido pam ssh git luks tpm web platform network devsecops hardening; do
      args+=(--group "$g"); done
  fi
  local pkgs=() p
  mapfile -t pkgs < <(ykl "${args[@]}" 2> >(grep -v '^WARNING' >&2 || true) | sed '/^$/d')
  # GNOME hides tray icons without the AppIndicator extension.
  if [ "$WITH_GUI" = 1 ] && [[ "${DESKTOP,,}" == *gnome* ]] && [[ "${DESKTOP,,}" != *unity* ]]; then
    case "$DISTRO_FAMILY" in
      debian|fedora|rhel) p=gnome-shell-extension-appindicator ;;
      gentoo) p=gnome-extra/gnome-shell-extension-appindicator ;;
    esac
    pm_installed "$p" || pkgs+=("$p")
  fi
  if [ ${#pkgs[@]} -eq 0 ]; then ok "all selected dependencies are already installed"; return 0; fi
  info "packages: ${pkgs[*]}"
  if ! ask "Install ${#pkgs[@]} package(s)?" y; then warn "dependencies not installed"; return 0; fi
  if ! pm_install "${pkgs[@]}"; then
    warn "bulk install failed: retrying one package at a time"
    for p in "${pkgs[@]}"; do pm_install "$p" || warn "could not install $p"; done
  fi
  for p in "${pkgs[@]}"; do pm_installed "$p" && manifest package "$p"; done
  ok "dependencies installed"
}

# ---------------------------------------------------------- file installs --
# put SRC DEST MODE: install a file and record it.
put() {
  run install -D -m "$3" "$1" "$2"
  manifest file "$2"
}

install_application() {
  step "Installing the application in $PREFIX"
  [ -d "$PREFIX" ] && [ ! -f "$PREFIX/.yubikey-linux" ] && die "$PREFIX exists and was not created by this installer"
  run mkdir -p "$PREFIX/lib" "$PREFIX/bin" "$STATE_DIR"
  run chmod 0700 "$STATE_DIR"
  if [ "$DRY_RUN" = 0 ]; then touch "$MANIFEST"; chmod 0600 "$MANIFEST"; fi   # re-runs append; uninstall dedups
  manifest prefix "$PREFIX"
  run rm -rf "$PREFIX/lib/yubikey_linux"
  if [ "$DRY_RUN" = 0 ]; then
    (cd "$SRC_ROOT/src" && tar --exclude=__pycache__ --exclude='*.pyc' -cf - yubikey_linux) | tar -C "$PREFIX/lib" -xf -
    find "$PREFIX/lib" -type d -exec chmod 0755 {} + && find "$PREFIX/lib" -type f -exec chmod 0644 {} +
    printf 'installed=%s\nversion=%s\n' "$(date -Is)" "$(ykl --version | awk '{print $2}')" >"$PREFIX/.yubikey-linux"
    cp "$SRC_ROOT/LICENSE" "$PREFIX/LICENSE"
    install -m 0755 "$SCRIPT_DIR/uninstall.sh" "$PREFIX/uninstall.sh"
  else
    info "[dry-run] copy $SRC_ROOT/src/yubikey_linux -> $PREFIX/lib"
  fi
  manifest dir "$PREFIX"
  local name entry
  for name in yubikey-linux yubikey-linux-gui yubikey-linux-tray; do
    case "$name" in
      yubikey-linux) entry="" ;;
      yubikey-linux-gui) entry="gui" ;;
      yubikey-linux-tray) entry="tray" ;;
    esac
    [ "$WITH_GUI" = 0 ] && [ -n "$entry" ] && continue
    if [ "$DRY_RUN" = 0 ]; then
      cat >"$PREFIX/bin/$name" <<EOF
#!/bin/sh
# Launcher generated by yubikey-linux install.sh
PYTHONPATH="$PREFIX/lib\${PYTHONPATH:+:\$PYTHONPATH}" PYTHONDONTWRITEBYTECODE=1 exec python3 -B -m yubikey_linux ${entry} "\$@"
EOF
      chmod 0755 "$PREFIX/bin/$name"
    fi
    run ln -sfn "$PREFIX/bin/$name" "$BIN_DIR/$name"
    manifest file "$BIN_DIR/$name"
  done
  # pkexec target (fixed path declared in the polkit policy).
  if [ "$DRY_RUN" = 0 ]; then
    cat >"$PREFIX/bin/yubikey-linux-root" <<EOF
#!/bin/sh
# Root entry point for pkexec (org.yubikey-linux.configure).
PYTHONPATH="$PREFIX/lib" PYTHONDONTWRITEBYTECODE=1 exec python3 -B -m yubikey_linux "\$@"
EOF
    chmod 0755 "$PREFIX/bin/yubikey-linux-root"
  fi
  ok "application installed"
}

install_system_files() {
  step "Installing udev rules, polkit policy, desktop entries and icon"
  if [ "$DRY_RUN" = 0 ]; then
    ykl udev render 2>/dev/null >"$STATE_DIR/70-yubikey-linux.rules"
    [ -s "$STATE_DIR/70-yubikey-linux.rules" ] || cp "$SRC_ROOT/data/udev/70-yubikey-linux.rules" "$STATE_DIR/70-yubikey-linux.rules"
  fi
  put "$STATE_DIR/70-yubikey-linux.rules" /etc/udev/rules.d/70-yubikey-linux.rules 0644
  [ "$DRY_RUN" = 0 ] && rm -f "$STATE_DIR/70-yubikey-linux.rules"
  if command -v udevadm >/dev/null 2>&1; then
    run udevadm control --reload-rules || warn "udev reload failed"
    run udevadm trigger --subsystem-match=hidraw --subsystem-match=usb --action=change || true
  fi
  if [ -d /usr/share/polkit-1/actions ] || command -v pkexec >/dev/null 2>&1; then
    put "$SRC_ROOT/data/polkit/org.yubikey-linux.policy" /usr/share/polkit-1/actions/org.yubikey-linux.policy 0644
    [ "$PREFIX" = /opt/yubikey-linux ] || run sed -i "s#/opt/yubikey-linux#$PREFIX#" /usr/share/polkit-1/actions/org.yubikey-linux.policy
  fi
  put "$SRC_ROOT/data/icons/yubikey-linux.svg" /usr/share/icons/hicolor/scalable/apps/yubikey-linux.svg 0644
  command -v gtk-update-icon-cache >/dev/null 2>&1 && run gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
  if [ "$WITH_GUI" = 1 ]; then
    put "$SRC_ROOT/data/desktop/yubikey-linux.desktop" /usr/share/applications/yubikey-linux.desktop 0644
    command -v update-desktop-database >/dev/null 2>&1 && run update-desktop-database -q /usr/share/applications || true
  fi
  put "$SRC_ROOT/data/systemd/yubikey-linux-api.service" /usr/lib/systemd/user/yubikey-linux-api.service 0644
  ok "system files installed"
}

enable_services() {
  case ",$GROUPS_ARG," in
    ,,|*,yubikey,*|*,openpgp,*|*,smartcard,*) ;;
    *) info "pcscd left as it is (no smart-card group selected)"; return 0 ;;
  esac
  step "Enabling the smart-card daemon (pcscd)"
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    if systemctl list-unit-files pcscd.socket >/dev/null 2>&1; then
      if ! systemctl is-enabled --quiet pcscd.socket 2>/dev/null; then
        run systemctl enable --now pcscd.socket && manifest service pcscd.socket
      fi
      ok "pcscd.socket enabled"
    else
      warn "pcscd is not installed (smart-card, PIV and OpenPGP functions need it)"
    fi
  elif command -v rc-update >/dev/null 2>&1; then
    if [ -x /etc/init.d/pcscd ] && ! rc-update show default 2>/dev/null | grep -qw pcscd; then
      run rc-update add pcscd default && manifest openrc pcscd
      run rc-service pcscd start || true
    fi
  else
    info "no systemd/OpenRC detected (container?): pcscd not enabled"
  fi
}

# as_user CMD...: run in the invoking user's graphical session.
as_user() {
  local uid; uid="$(id -u "$TARGET_USER")"
  local env=(HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)" XDG_RUNTIME_DIR="/run/user/$uid"
             DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus")
  local v
  for v in DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE LANG LANGUAGE; do
    local val; val="$(user_session_env "$v" || true)"
    [ -n "$val" ] && env+=("$v=$val")
  done
  run runuser -u "$TARGET_USER" -- env "${env[@]}" "$@"
}

configure_autostart() {
  [ "$WITH_GUI" = 1 ] || return 0
  [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != root ] || { info "no invoking desktop user: tray autostart skipped"; return 0; }
  local want=n
  case "$AUTOSTART" in
    yes) want=y ;;
    ask) ask "Start the tray icon automatically when $TARGET_USER logs in?" n && want=y ;;
  esac
  [ "$want" = y ] || { info "tray autostart not enabled"; return 0; }
  step "Enabling the tray icon at login for $TARGET_USER"
  as_user "$BIN_DIR/yubikey-linux" autostart enable >/dev/null && manifest autostart "$TARGET_USER"
  ok "autostart enabled (~$TARGET_USER/.config/autostart/yubikey-linux-tray.desktop)"
}

final_launch() {
  [ "$WITH_GUI" = 1 ] && [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != root ] || return 0
  [ "$SESSION_TYPE" = tty ] && [ -z "$(user_session_env DISPLAY || true)" ] && [ -z "$(user_session_env WAYLAND_DISPLAY || true)" ] && return 0
  local want=n
  case "$START" in
    yes) want=y ;;
    ask) ask "Start the tray icon and open the configurator now?" y && want=y ;;
  esac
  [ "$want" = y ] || return 0
  as_user setsid -f "$BIN_DIR/yubikey-linux-tray" >/dev/null 2>&1 || warn "could not start the tray"
  as_user setsid -f "$BIN_DIR/yubikey-linux-gui" >/dev/null 2>&1 || warn "could not open the configurator"
}

# ------------------------------------------------------------------- main --
main() {
  step "yubikey-linux installer"
  detect_distro
  detect_desktop
  info "distribution : $DISTRO_NAME (family: $DISTRO_FAMILY, version $DISTRO_VERSION)"
  info "desktop      : $DESKTOP ($SESSION_TYPE)${TARGET_USER:+, user $TARGET_USER}"
  if [ "$DISTRO_FAMILY" = unknown ]; then
    [ "$FORCE" = 1 ] || die "unsupported distribution '$DISTRO_ID' (Debian, Ubuntu, Mint, Fedora, RHEL/Rocky/Alma, Gentoo); --force to continue without dependencies" 3
    WITH_DEPS=0
  fi
  if ! python_ok; then
    step "Installing Python 3"
    case "$DISTRO_FAMILY" in
      gentoo) pm_install dev-lang/python ;;
      *) pm_refresh; pm_install python3 ;;
    esac
    python_ok || die "Python >= 3.8 is required" 3
  fi
  install_application
  install_dependencies
  install_system_files
  enable_services
  configure_autostart
  step "Self check"
  if [ -x "$BIN_DIR/yubikey-linux" ]; then
    "$BIN_DIR/yubikey-linux" doctor 2>/dev/null | sed 's/^/    /' || warn "the self check reports issues (see above)"
  else
    ykl doctor 2>/dev/null | sed 's/^/    /' || warn "the self check reports issues (see above)"
  fi
  [ "$DRY_RUN" = 1 ] || ok "installation complete -- manifest: $MANIFEST"
  info "uninstall with: sudo $PREFIX/uninstall.sh"
  final_launch
}

main
