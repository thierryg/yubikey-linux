# Usages

A *usage* is one thing the operator wants a device to do: log in through
PAM, sign Git commits, hold an SSH key, protect an Ansible Vault password,
harden `sudo`... The usage framework fixes the workflow once, and the 29
built-in usages only fill hooks. Front ends are generic: they render option
specifications and plans, so adding a usage needs no front-end code.

## Framework

![Usage framework classes](diagrams/06-usage-framework.svg)

### Lifecycle

```text
status(ctx) -> options(ctx) -> plan(ctx, raw) -> [operator review] -> Transaction.execute -> tests(ctx, opts)
```

| Step | Method | Kind | Responsibility |
|---|---|---|---|
| Availability | `status(ctx)` | template | Family support, dependencies, devices, `is_configured` evidence |
| Options | `options(ctx)` | hook (abstract) | Declarative `OptionSpec` list; defaults may depend on the context (detected keys, user's shell, home) |
| Parsing | `parse_options(ctx, raw)` | template | Reject unknown options; coerce each value; apply defaults; check required options that are visible |
| Validation | `validate(ctx, opts)` | hook | Cross-option checks, file existence, regular expressions; raise `ValidationError` or `SafetyError` |
| Planning | `build_plan(ctx, opts)` | hook (abstract) | Build a `Plan` of changes, warnings and manual steps; may raise `SafetyError` |
| Sanitizing | `plan(ctx, raw)` | template | Calls the three steps above and stores the options in the plan without `secret` values |
| Apply | `Application.apply(plan)` | framework | Transaction, journal, events (chapter 3) |
| Evidence | `is_configured(ctx)` | hook | Lines proving the usage is configured; default: active journal entries for the usage id |
| Verification | `tests(ctx, opts)` | hook | Non-destructive checks; interactive ones are returned as `skipped` with the command to run |

### States

`Usage.status` evaluates, in this order:

| Order | Condition | `UsageState` |
|---|---|---|
| 1 | `families` is set and the distribution family is not in it | `unsupported` |
| 2 | `is_configured(ctx)` returns evidence | `configured` (missing dependencies and matching devices are still reported) |
| 3 | a required dependency is missing | `missing_dependency` (with the missing ids) |
| 4 | the usage needs capabilities and no device has any of them available | `no_device` (details explain each device's non-available state, or "plug a device offering: ...") |
| 5 | otherwise | `ready` (with the matching device ids) |

`required_capabilities` means *any* of the listed capabilities;
`required_dependencies` means *all*. No built-in usage sets `families` in
1.0.0: distribution differences are handled inside the plans.

### Options

`OptionSpec(name, kind, label, help, default, choices, required, advanced,
depends_on)`:

| `kind` | Raw value accepted (`coerce`) | Rendering |
|---|---|---|
| `str` | any, converted to text | text field |
| `bool` | `true`, `1`, `yes`, `y`, `on` / `false`, `0`, `no`, `n`, `off` (case-insensitive) | check box, `[Y/n]` prompt |
| `int` | integer text | spin box |
| `choice` | one of `choices` | combo box, numbered list |
| `multichoice` | list, or comma-separated text; each item in `choices` | checkable list, comma-separated numbers |
| `path` | text with `~` expanded | text field |
| `secret` | text; never logged, never stored in plans or journals | password field, hidden prompt |

* `advanced=True` options are shown only in advanced mode (GUI
  `--advanced`, wizard `--advanced`, or `Settings.advanced_mode`); they keep
  their defaults otherwise, and can always be set with `-o` on the CLI.
* `depends_on={"option": value}` (or a list of accepted values) hides the
  option until the condition holds; a hidden required option is not
  enforced.
* A missing raw value takes the default; a raw `None` too.

### UsageContext

`Application.context(devices=None, user=None)` builds the only object a
usage may consult (no global state):

| Field | Content |
|---|---|
| `runner` | The **probe** runner (always real, even in dry run): usages may query tools while planning |
| `distro` | `DistroInfo` |
| `deps` | Cached `DependencyReport` |
| `devices` | Current devices (probed, from the inventory cache) |
| `settings` | `Settings` |
| `user` | `UserInfo` of the target account (`--user`, else the invoking user) |
| `journal` | The `Journal` of the current process |
| `hostname` | `socket.gethostname()` (key comments) |
| `exists` | `os.path.exists`, injectable for tests |

`devices_with(capabilities)` returns the devices offering at least one of
them.

## Catalogue

The table below lists every registered usage in registration order (the
order shown to the operator). "Root" tells whether the plan contains
changes flagged `requires_root` (the CLI then elevates and the API refuses
it); "Interactive" tells whether it contains a command flagged
`interactive` (it needs a terminal for a PIN, a touch or a password; the
API refuses it with 409 and the GUI runs the CLI in a terminal).

| Id | Group | What it does | Files and commands | Root | Interactive | Dependencies (all) / capabilities (any) |
|---|---|---|---|---|---|---|
| `pam` | authentication | Requires the key for PAM services (passwordless or 2FA, with or without fallback), optionally enrolls the key | Block `pam-u2f` or `pam-yubico` in `/etc/pam.d/SERVICE`; `pamu2fcfg` merged into `/etc/Yubico/u2f_keys` or `~/.config/Yubico/u2f_keys` | yes | no (touch needed during `pamu2fcfg`) | `pam_u2f`, `pamu2fcfg` / `fido_u2f`, `fido2`, `challenge_response` |
| `sudo-hardening` | hardening | No sudo credential caching (key at each elevation), `use_pty`, log file | `/etc/sudoers.d/50-yubikey-linux` (0440); `visudo -c -f` | yes | no | `visudo` / none |
| `lock-on-removal` | hardening | Lock every session (or suspend) when the key is unplugged | `/etc/udev/rules.d/80-yubikey-linux-lock.rules`; `udevadm control --reload-rules` | yes | no | `udevadm` / none (a plugged key is required) |
| `ssh` | remote-access | SSH key on the device: FIDO (`ed25519-sk`, `ecdsa-sk`), gpg-agent, or PIV through PKCS#11; optional `Host` block and deployment | `ssh-keygen -t TYPE-sk` (undo removes the handle files); blocks in `~/.gnupg/gpg-agent.conf`, shell rc file and `~/.ssh/config`; `gpgconf --kill gpg-agent`; public key exports to `~/.ssh/*.pub`; `ssh-copy-id` | no | yes for `fido` and for deployment | `ssh-keygen` / `fido2`, `openpgp`, `piv` |
| `sshd-hardening` | hardening | OpenSSH server: public keys only, optionally FIDO keys only, `verify-required`, trusted user CA | `/etc/ssh/sshd_config.d/10-yubikey-linux.conf`; `sshd -t`; `systemctl reload ssh.service` (Debian) or `sshd.service` | yes | no | `sshd` / none |
| `ssh-ca` | remote-access | SSH user certificate authority with its key in PIV slot 9c; signs user keys | `init`: `ykman piv keys generate` (ECCP384, PIN and touch always), `ykman piv certificates generate`, `ssh-keygen -D MODULE` captured to the CA file; `sign`: `ssh-keygen -s CA -D MODULE -I ... -n PRINCIPALS -V VALIDITY` | no | yes | `ykman`, `ssh-keygen`, `ykcs11` / `piv` |
| `git-signing` | development | Sign commits and tags with the OpenPGP card key or an SSH key | `git config [--global or -C REPO --local]` for `gpg.format`, `user.signingkey`, `commit.gpgsign`, `tag.gpgSign`, `gpg.ssh.allowedSignersFile` (each undo captures the previous value); block in `~/.config/git/allowed_signers` | no | no | `git` / `openpgp`, `fido2`, `piv` |
| `openpgp` | cryptography | Provision the OpenPGP application: KDF, key attributes, on-card generation, touch policy, public key export | Optional block `scdaemon` in `~/.gnupg/scdaemon.conf` and `gpgconf --kill scdaemon`; `gpg --card-edit` driven by a command-fd script on standard input; interactive `gpg --card-edit`; `ykman openpgp keys set-touch`; `gpg --armor --export` captured | no | yes when generating or setting touch | `gpg`, `scdaemon` / `openpgp` |
| `fido2` | authentication | Set or change the FIDO2 PIN | `fido2-token -S` or `-C /dev/hidrawN` | no | yes | `fido2-token` / `fido2` |
| `piv` | cryptography | Generate a PIV key and a self-signed certificate or a CSR | `ykman piv keys generate` (algorithm, PIN and touch policies), `ykman piv certificates generate` (undo: `certificates delete`) or `certificates request` | no | yes | `ykman`, `pcscd` / `piv` |
| `oath` | authentication | Store a TOTP or HOTP account on the device (from an `otpauth://` URI or fields) | `ykman oath accounts add ... NAME` with the base32 secret on standard input (undo: `accounts delete --force`) | no | no | `ykman`, `pcscd` / `oath_totp`, `oath_hotp` |
| `challenge-response` | authentication | Program HMAC-SHA1 challenge-response in OTP slot 1 or 2 | `ykman otp chalresp --generate [--touch] SLOT` (undo: `ykman otp delete --force SLOT`) | no | yes | `ykman` / `challenge_response` |
| `static-password` | authentication | Program a generated static password (up to 38 characters) in an OTP slot | `ykman otp static --generate --length N --keyboard-layout L SLOT` (undo: delete) | no | yes | `ykman` / `static_password` |
| `pkcs11` | cryptography | Register a PKCS#11 module for p11-kit-aware applications and optionally OpenSSL 3 | `~/.config/pkcs11/modules/yubikey-linux-NAME.module`; `~/.config/yubikey-linux/openssl-pkcs11.cnf` | no | no | `p11-kit` / none |
| `browser` | web | Load the PKCS#11 module in Firefox profiles and the Chrome/Chromium NSS database | `mkdir -p ~/.pki/nssdb` and `certutil -N --empty-password` when absent; `modutil -force -dbdir sql:DB -add yubikey-linux -libfile MODULE` (undo: `-delete`) | no | no | `modutil` / `piv`, `pkcs11`, `smartcard_hsm`, `fido2`, `fido_u2f` |
| `secureboot` | platform | Machine Owner Key for Secure Boot held in PIV slot 9c | `ykman piv keys generate --algorithm RSA2048 --pin-policy ALWAYS 9c`, `certificates generate`, `certificates export` (PEM and DER), `mokutil --import MOK.der` (undo: `mokutil --delete`) | yes when `enroll` | yes | `ykman`, `mokutil` / `piv` |
| `luks` | storage | Add a FIDO2 unlock slot to a LUKS2 volume (the passphrase keeps working) | `systemd-cryptenroll --fido2-device=auto --fido2-with-client-pin=... DEV` (undo: `--wipe-slot=fido2`) | yes | yes | `systemd-cryptenroll`, `cryptsetup` / `fido2` |
| `eap-tls` | network | NetworkManager 802.1X EAP-TLS profile (Wi-Fi or wired) with the PIV key through a `pkcs11:` URI | `nmcli connection add type wifi or ethernet ... 802-1x.private-key pkcs11:...` (undo: `nmcli connection delete NAME`) | no | no | `nmcli` / `piv`, `pkcs11` |
| `openvpn` | network | OpenVPN client key taken from the token | Block `openvpn-pkcs11` (`pkcs11-providers`, `pkcs11-id`, `pkcs11-pin-cache 300`) in the `.ovpn` file | no | no | `openvpn` / `piv`, `pkcs11`, `smartcard_hsm` |
| `wireguard` | network | WireGuard tunnel whose private key is stored encrypted to the OpenPGP card | `WireGuardKeyChange` (key pair in memory, `IFACE.key.gpg` and `IFACE.pub` under `~/.config/yubikey-linux/wireguard`); `/etc/wireguard/IFACE.conf` without `PrivateKey` (0600); helper `~/.local/bin/yubikey-linux-wg` | yes | no | `wg`, `gpg` / `openpgp` |
| `ansible-vault` | devsecops | Ansible Vault password generated in memory and stored only encrypted to the card; vault-id client script | `GpgEncryptedSecretChange` (`~/.config/yubikey-linux/ansible/ID.gpg`); `vault-pass-client` script (0700); block `ansible-vault` in `ansible.cfg` | no | no | `gpg` / `openpgp` |
| `password-store` | devsecops | Initialize `pass` with the card key | `pass init [-p SUBFOLDER] KEY`; `pass git init` | no | no | `gpg`, `pass` / `openpgp` |
| `sops` | devsecops | SOPS creation rule encrypting repository secrets to the card fingerprints | Block `sops` in `REPO/.sops.yaml` (optional `encrypted_regex` for Kubernetes `data`/`stringData`) | no | no | `gpg`, `sops` / `openpgp` |
| `package-signing` | devsecops | RPM and Debian package signing with the card key | Block `rpm-signing` in `~/.rpmmacros`, block `deb-signing` in `~/.devscripts` | no | no | `gpg` / `openpgp` |
| `cosign` | devsecops | Container image signing key in PIV (sigstore cosign) | `cosign piv-tool generate-key`; `cosign public-key --sk --outfile FILE` (undo: `rm -f`) | no | yes | `cosign` / `piv` |
| `device-hardening` | hardening | Disable unused YubiKey applications over USB (OTP by default) | `ykman config usb --force --disable APP` (undo: `--enable APP`) | no | no | `ykman` / `otp_yubico`, `fido2`, `piv`, `openpgp` |
| `sysctl-hardening` | hardening | Kernel hardening baseline (24 settings), optional aggressive settings | `/etc/sysctl.d/90-yubikey-linux-hardening.conf`; `sysctl --system` | yes | no | none / none |
| `usbguard` | hardening | Allow-list the devices plugged now and block new USB devices | `usbguard generate-policy` captured to `/etc/usbguard/rules.conf` (0600); block `usbguard` in `/etc/usbguard/usbguard-daemon.conf`; `systemctl enable --now usbguard.service` (undo: disable) | yes | no | `usbguard` / none |
| `audit-rules` | hardening | auditd watches on PAM, sudoers, sshd, udev, USBGuard, crypttab, PKCS#11 and key tooling | `/etc/audit/rules.d/50-yubikey-linux.rules` (0640); `augenrules --load` | yes | no | `auditctl` / none |

Eleven usages are user-level and non-interactive whatever their options,
and can therefore be applied through the API: `git-signing`, `oath`,
`pkcs11`, `browser`, `eap-tls`, `openvpn`, `ansible-vault`,
`password-store`, `sops`, `package-signing` and `device-hardening`. `ssh`
qualifies in `gpg-agent` and `pkcs11` modes without deployment, and
`secureboot` never does. The API decides per plan, not per usage.

> **Warning.** The `pam` enrollment (`pamu2fcfg`) waits up to 90 seconds
> for a touch but is not flagged interactive: its output is captured. The
> plan is a root plan anyway, so it is never applied by the API; in the GUI
> it runs through the CLI in a terminal where the key's blinking is the cue.

## Applying a usage from the CLI

![usage apply with elevation, transaction and journal](diagrams/06-usage-apply.svg)

1. `Cli.cmd_usage` parses `-o key=value` pairs (`parse_kv`), builds the
   context for `--user` (default: invoking user) and resolves the `secret`
   options not given on the command line (`Cli._ask_secrets`):
   * a *required* secret is read from the environment variable `YKL_NAME`
     (upper-cased option name), else with a hidden prompt; without a TTY
     and without the variable the CLI raises `ValidationError` (exit 2)
     with a hint instead of blocking;
   * an *optional* secret (for example OATH `uri` and `secret`) is read
     from `YKL_NAME` when set, else, in an interactive `usage plan` or
     `usage apply`, with a hidden prompt that Enter skips;
   * a secret given with `-o` is accepted with a warning, because the
     command line is visible in `/proc/PID/cmdline`.
2. `Application.plan` runs the template method. A `ValidationError` (exit
   2) or `SafetyError` (exit 10) stops here, before any change.
3. `Cli._apply` prints `Plan.render()` and the unified diffs, then:
   * an empty plan prints "nothing to apply" and exits 0;
   * a root plan in a non-root, non-dry-run process re-executes the same
     arguments through `sudo` (or `pkexec`) with `os.execvp`, which replaces
     the process; the program is the installed root launcher
     `PREFIX/bin/yubikey-linux-root`, or `env PYTHONPATH=... python3 -B -m yubikey_linux`
     from a source tree (`root_command`, chapter 1); the elevated process
     rebuilds everything and shows the plan again;
   * the operator confirms (`--yes` skips; without a TTY the CLI requires
     `--yes`);
   * `Application.apply` runs the transaction; in dry run nothing is
     executed or written, and the recorded commands and file changes are
     printed (chapter 3).
4. The CLI prints the transaction id and suggests
   `yubikey-linux usage test ID`.

`usage plan` stops after step 3's rendering (no apply), `usage test` runs
`tests` and exits 1 if a non-skipped check fails, `usage revert` reverts the
active journal entries of the usage after confirmation.

> **Note (mixed plans).** Elevation is all-or-nothing: when a plan
> contains one root change, *every* change of the plan runs in the root
> process. Plans that also write in the operator's home (`pam` with
> `authfile_scope=user`, `wireguard`) keep the operator's files usable:
> files and directories newly created in the operator's home, such as
> `~/.config/Yubico/u2f_keys`, the WireGuard `IFACE.key.gpg`, `IFACE.pub`
> and `~/.local/bin/yubikey-linux-wg`, are given to the operator
> (`fsutil.operator_owner`); existing files and their `.bak` backups keep
> their owner; and `gpg` and `wg` in `WireGuardKeyChange` and
> `GpgEncryptedSecretChange` run as the operator through
> `runuser -u USER` (`CommandSpec.run_as`), so the operator's keyring and
> `gpg-agent` are used.

## Deep dive: PAM

`usages/pam.py` edits **only per-service files** (`/etc/pam.d/sudo`,
`login`, `gdm-password`...), never the shared stacks owned by
`pam-auth-update` (`common-auth`) or `authselect` (`system-auth`,
`password-auth`), which would be regenerated and lose the change. Each edit
is a managed block applied atomically with a backup, journaled and
reversible.

### Services

| Option value | Service | Critical (lock-out risk) |
|---|---|---|
| `sudo` | privilege elevation | yes |
| `su` | switch user | yes |
| `polkit-1` | graphical administrator prompts | no |
| `login` | console login (TTY) | yes |
| `gdm-password` | GDM graphical login | yes |
| `lightdm` | LightDM graphical login | yes |
| `sddm` | SDDM graphical login | yes |
| `kde` | KDE screen locker | no |
| `cinnamon-screensaver` | Cinnamon screen locker | no |
| `xscreensaver` | XScreenSaver | no |

`validate` refuses a service whose file does not exist (the program is not
installed), an empty service list, an empty user, and the `yubico` backend
when `pam_yubico` is missing.

### Policy matrix

| `mode` | `fallback` | Control flag | Placement | Extra module options | Effect |
|---|---|---|---|---|---|
| `key_only` | `yes` | `sufficient` | before the first `auth` line | | The key alone logs in; without it, the password stack runs |
| `key_only` | `no` | `[success=done new_authtok_reqd=done default=die]` | before the first `auth` line | | Passwordless and strict: the key alone logs in, nothing else does |
| `key_and_password` | `no` | `required` | after the last `auth` line | | Two factors, both mandatory |
| `key_and_password` | `yes` (default) | `required` | after the last `auth` line | `nouserok` | Two factors; users without an enrolled key keep password-only access (progressive roll-out) |

"`auth` line" means a line matching `^\s*(-?auth\s|@include\s+common-auth\b)`
(so `auth include system-auth`, `-auth optional ...` and Debian's
`@include common-auth` are anchors). When the file has no such line the
block is appended at the end.

Module options for `pam_u2f` (`module_line`):

| Option | Source |
|---|---|
| `authfile=PATH` | central scope only (`authfile_scope=central`, default `/etc/Yubico/u2f_keys` from `Settings.pam_authfile`); the user scope relies on pam_u2f's default `~/.config/Yubico/u2f_keys` |
| `origin=ORIGIN appid=ORIGIN` | fixed `pam://yubikey-linux` by default, so credentials survive a hostname change |
| `cue` | always: prints "Please touch the device" |
| `pinverification=1` | `require_pin` (FIDO2 PIN) |
| `nouserok` | `key_and_password` with fallback |
| `debug` | `debug` option |

With the `yubico` backend the line is
`auth CONTROL pam_yubico.so mode=challenge-response [debug]`, and the plan
adds manual steps to program slot 2 (`ykman otp chalresp --touch --generate 2`)
and to store the initial challenge (`ykpamcfg -2 -v`).

Example result in `/etc/pam.d/sudo` on Debian (two-factor, fallback):

```text
#%PAM-1.0
session    required   pam_limits.so
@include common-auth
# BEGIN yubikey-linux:pam-u2f
# key_and_password, fallback=yes -- managed by yubikey-linux
auth required pam_u2f.so authfile=/etc/Yubico/u2f_keys origin=pam://yubikey-linux appid=pam://yubikey-linux cue nouserok
# END yubikey-linux:pam-u2f
@include common-account
@include common-session-noninteractive
```

Switching backend removes the other backend's block first, in the same
plan: otherwise its `auth` line would become the anchor of the new block,
which would land inside the old block and be removed with it.

### Enrollment

With the `u2f` backend and `enroll=yes` (default), the plan starts with a
`U2fEnrollChange`:

1. `pamu2fcfg -u USER -o ORIGIN -i ORIGIN [-N]` (touch required, 90-second
   timeout); `-N` requests PIN verification;
2. `merge_credential` parses the output (`user:KH,PK,TYPE,FLAGS` or a bare
   credential), checks it contains a comma, and merges it into the mapping
   file without duplicates (`user:cred1:cred2` per line);
3. the authfile is backed up and rewritten atomically (0644 under `/etc`,
   0600 elsewhere); rollback restores the previous content or deletes the
   file.

The plan always ends with the manual step "Enroll a backup key too: run the
plan again with the second key plugged", and the `keys.backup` audit check
warns while only one credential is enrolled.

### Lock-out guards

| Guard | Where | Behavior |
|---|---|---|
| No strict policy without a credential | `build_plan` | When `fallback` is `no`, no enrollment is part of the plan, and the authfile has no credential for the user, raise `SafetyError` ("a strict policy would lock this account out"), unless `force=yes` (advanced) |
| Warning per critical service | `build_plan` | For a strict policy on `login`, display managers, `sudo` or `su`: "'SERVICE' will refuse logins without the key: keep a root shell open until the test succeeds" |
| General warning | `build_plan` | Always: keep a root shell open (`sudo -i` in another terminal) until `yubikey-linux usage test pam` succeeds |
| authselect notice | `build_plan` | On Fedora and RHEL: only per-service files are modified, which authselect leaves untouched |
| Atomic writes and rollback | transaction | A partially written PAM file is impossible; a failed plan restores every edited service file |
| Tests | `tests` | Module configured per service, credential enrolled for the user, and the interactive `pamtester SERVICE USER authenticate` command (returned as skipped with the instruction) |
| Configuration evidence | `is_configured` | Lists managed blocks and also pam_u2f or pam_yubico lines added outside the tool |

The Docker bench verifies the guard (`usage apply pam -o mode=key_only -o
fallback=no -o enroll=no` must exit with 10) and that applying then
reverting a 2FA plan restores `/etc/pam.d/sudo` byte for byte.

## Deep dive: OpenPGP card provisioning

The usage implements a corporate provisioning procedure on top of GnuPG:

1. **Pre-check.** `gpg --batch --card-status --with-colons` is parsed; a
   card that already holds keys raises `SafetyError` unless `force=yes`. An
   unreadable card adds a warning ("the plan assumes an empty card").
2. **scdaemon access mode** (advanced): `disable-ccid` (go through `pcscd`)
   or `disable-ccid` plus `pcsc-shared` (share the card with other PC/SC
   clients such as age-plugin-yubikey), written as a managed block in
   `~/.gnupg/scdaemon.conf` (0600), followed by `gpgconf --kill scdaemon`.
3. **KDF and key attributes**, scripted through
   `gpg --batch --pinentry-mode loopback --command-fd 0 --status-fd 2 --card-edit`
   with the script on standard input and the admin PIN registered as a
   secret.
4. **On-card generation**, interactive (`gpg --card-edit`, 30-minute
   timeout): identity questions and PIN prompts stay in GnuPG's hands; the
   description tells the operator to answer "n" to the off-card backup.
5. **Touch policy** (YubiKey, advanced): `ykman openpgp keys set-touch`
   for `sig`, `dec` and `aut`.
6. **Export** of the public key when an identity is given
   (`gpg --armor --export IDENTITY`, captured to a file).

`card_edit_script(algorithm, admin_pin, kdf)` generates the command-fd
input. For `curve25519` with KDF:

```text
admin
kdf-setup
<admin PIN>
key-attr
2
1
<admin PIN>
2
1
<admin PIN>
2
1
<admin PIN>
quit
```

For RSA each slot gets `1` (RSA), the size (`4096` or `2048`) and the
admin PIN. `validate` requires an admin PIN of 8 to 127 non-space
characters. The tests compare the card's key attributes with the expected
ones (`rsa4096` three times, or `ed25519`, `cv25519`, `ed25519`) and check
that keys are present. Manual steps remind the operator to change the
default PINs (`123456` and `12345678`) with `gpg --change-pin`.

## Deep dive: SSH

| Mode | Key material | Changes |
|---|---|---|
| `fido` (default) | OpenSSH FIDO key `ed25519-sk` or `ecdsa-sk` | `ssh-keygen -t TYPE -f PATH -C "USER@HOST yubikey" -N ""` plus `-O resident -O application=ssh:LABEL` (resident, default) and `-O verify-required` (PIN, default); interactive (PIN and touch); undo removes the handle and `.pub`. An existing handle file is reused with a warning |
| `gpg-agent` | OpenPGP authentication subkey | Block `ssh-support` (`enable-ssh-support`) in `~/.gnupg/gpg-agent.conf`; block `gpg-agent-ssh` in the shell start-up file (`GPG_TTY`, `SSH_AUTH_SOCK` from `gpgconf --list-dirs agent-ssh-socket`, `gpgconf --launch gpg-agent`); `gpgconf --kill gpg-agent`; `gpg --export-ssh-key KEY` captured to `~/.ssh/yubikey_gpg.pub` |
| `pkcs11` | PIV slot 9a through ykcs11 or OpenSC | `ssh-keygen -D MODULE` captured to `~/.ssh/yubikey_piv.pub`; `PKCS11Provider` in the `Host` block |

With a `server` (`[user@]host[:port]`, validated by a regular expression),
the plan adds a block `ssh-ALIAS` in `~/.ssh/config`:

```text
Host build
    HostName build.example.org
    User alice
    IdentityFile /home/alice/.ssh/id_ed25519_sk_yubikey
    IdentitiesOnly yes
    PubkeyAuthentication yes
    ForwardAgent no
```

and, when `deploy=yes`, an interactive `ssh-copy-id -f -i PUB [-p PORT]
TARGET`. Manual steps state what rollback cannot undo: the line added to the
server's `authorized_keys`, and a resident credential stored on the key
(`ykman fido credentials delete`).

## Deep dive: Git signing

| Method | `git config` keys set |
|---|---|
| `gpg` | `gpg.format=openpgp`, `user.signingkey=KEYID` (default: first non-expired signing-capable key living on a card, from `gpg --list-secret-keys --with-colons`) |
| `ssh` | `gpg.format=ssh`, `user.signingkey=PUBFILE`, `gpg.ssh.allowedSignersFile=~/.config/git/allowed_signers` plus a block `git-PUBNAME` in that file (`PRINCIPAL namespaces="git" TYPE KEY`) |
| both | `commit.gpgsign=true`, `tag.gpgSign=true` (options) |

Each key is set by `git_set`, a `CommandChange` whose `undo_factory` runs
`git config --get KEY` at apply time: rollback restores the previous value,
or unsets the key when it was absent. The scope is `--global` or a
repository (`git -C REPO config --local`, validated to contain `.git`).
This plan is user-level and non-interactive, hence applicable through the
API.

## Deep dive: WireGuard

WireGuard has no token support: the private key must be given to the
kernel. The usage protects it *at rest* and gates every bring-up with the
card.

![WireGuard key generation](diagrams/06-wireguard.svg)

* `WireGuardKeyChange` runs `wg genkey`, feeds the private key on standard
  input to `wg pubkey` and to
  `gpg --batch --yes --armor --trust-model always --encrypt --recipient R`
  (registered as a secret each time), checks the output is a PGP message,
  then drops its reference and writes `IFACE.key.gpg` (0600) and
  `IFACE.pub` (0644). The clear key never touches the disk. The three
  commands carry `run_as` = the operator, so an elevated plan runs them
  through `runuser` with the operator's `HOME` and `gpg` keyring.
* `/etc/wireguard/IFACE.conf` (0600, root) contains the interface and peer
  sections but no `PrivateKey`.
* `~/.local/bin/yubikey-linux-wg up|down IFACE` brings the tunnel up with
  `sudo wg-quick up`, then pipes `gpg --decrypt` (PIN and touch) into
  `sudo wg set IFACE private-key /dev/stdin`.

`validate` checks the interface name (at most 15 characters), the peer key
format (44 base64 characters ending with `=`) and the `host:port` endpoint.
The plan warns that while the tunnel is up the key lives in kernel memory
(WireGuard design). This plan is a root plan (the `/etc/wireguard` file):
see the mixed-plan note above for the ownership of the user files and the
user that runs `wg` and `gpg`.

> **Limitation.** The journal record of `WireGuardKeyChange` covers the
> encrypted key file only; a revert leaves `IFACE.pub` in place.

## Deep dive: Ansible Vault client

* `GpgEncryptedSecretChange` generates `secrets.token_urlsafe(32)` (256
  bits) in memory, encrypts it to the first recipient with `gpg --encrypt`
  (value on standard input, registered as a secret), refuses an output
  without `BEGIN PGP MESSAGE`, and writes
  `~/.config/yubikey-linux/ansible/VAULT_ID.gpg` (0600).
* The client script `~/.config/yubikey-linux/ansible/vault-pass-client`
  (0700) implements Ansible's client-script protocol: it parses
  `--vault-id NAME`, refuses names outside `[A-Za-z0-9_.-]`, and executes
  `gpg --quiet --batch --decrypt DIR/NAME.gpg` (PIN or touch at each
  Ansible run).
* When `ansible_cfg` is set, a managed block
  `vault_identity_list = ID@SCRIPT` is inserted after `[defaults]` (or a
  new `[defaults]` section is appended); a warning is added when the file
  already sets a vault identity or password file.
* `generate=no` lets the operator encrypt an existing password (manual
  step). Extra recipients are not used for generation; a warning gives the
  re-encryption command.

## Deep dive: hardening usages

| Usage | Content | Safety |
|---|---|---|
| `sudo-hardening` | `Defaults timestamp_timeout=N` (0 to 60, default 0), `Defaults use_pty`, `Defaults logfile="/var/log/sudo.log"` | `visudo -c -f FILE` runs as a change after the file is written: a syntax error fails the transaction and rolls the file back |
| `lock-on-removal` | One udev rule per plugged security key (`plugged`: VID and PID; `vendor`: VID only, PID `*`) matching `ACTION=="remove"`, `ENV{PRODUCT}=="vid/pid/*"` (sysfs attributes are gone at removal), running `/usr/bin/loginctl lock-sessions` or `/usr/bin/systemctl suspend` | Refuses to plan without a plugged key (smart-card readers excluded) |
| `sshd-hardening` | `PubkeyAuthentication yes`, `PasswordAuthentication no` (unless `allow_password`), `KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`, optional `PubkeyAcceptedAlgorithms` restricted to `sk-` types and their certificates, `PubkeyAuthOptions verify-required`, `TrustedUserCAKeys` | `SafetyError` when FIDO-only without password fallback and `~/.ssh/authorized_keys` holds no `sk-` key; refuses servers without `sshd_config.d`; the drop-in is named `10-yubikey-linux.conf` because sshd keeps the first value it reads for most keywords, so it must sort before distribution drop-ins such as `50-cloud-init.conf` and `50-redhat.conf`; `sshd -t` before `systemctl reload`; warning to keep the current session open |
| `device-hardening` | `ykman config usb --force --disable APP` for each selected application among OTP, U2F, FIDO2, OATH, PIV, OPENPGP, HSMAUTH | `SafetyError` when every application except HSMAUTH would be disabled; reversible per application; warnings that the key re-enumerates and that its USB product ID changes with the enabled interfaces, so `lock-on-removal` (`match=plugged`) and `usbguard` must be re-applied afterwards |
| `sysctl-hardening` | 24 baseline settings aligned with the audit checks (ASLR, `kptr_restrict`, `dmesg_restrict`, unprivileged BPF, Yama ptrace, perf, SysRq, protected links/FIFOs/regular files, `suid_dumpable`, TTY line discipline autoload, SYN cookies, reverse-path filtering, redirects, source routing, martians, BPF JIT hardening); `router` keeps `rp_filter=2`; opt-in `kexec_load_disabled`, `unprivileged_userns_clone`, `max_user_namespaces`, `modules_disabled` | Warning that `kernel.modules_disabled=1` is one-way until reboot |
| `usbguard` | Policy generated from the devices plugged now; `ImplicitPolicyTarget`, `PresentDevicePolicy`, `IPCAllowedUsers=root USER`; service enabled | Warnings: plug keyboard, mouse, dock and the backup key before applying; duplicate keys in the daemon configuration |
| `audit-rules` | `-w PATH -p wa -k ykl_KEY` watches on `/etc/pam.d/`, `/etc/Yubico/`, sudoers, sshd configuration, `/etc/udev/rules.d/`, `/etc/usbguard/`, `/etc/crypttab`, `/etc/pkcs11/`; execution rules for `pamu2fcfg` and `ykman` | |

## Other notable usages

* **OATH**: `parse_otpauth` validates the scheme (`otpauth://totp/` or
  `hotp/`), the label (`Issuer:account`), digits (6, 7, 8) and algorithm
  (SHA1, SHA256, SHA512); `normalize_secret` upper-cases, strips spaces and
  dashes and checks the base32 alphabet. The secret reaches `ykman` on
  standard input only.
* **PIV**: slots `9a` (authentication), `9c` (signature), `9d` (key
  management), `9e` (card authentication); algorithms `ECCP256`,
  `ECCP384`, `RSA2048`, `RSA3072`, `RSA4096`, `ED25519`, `X25519`; the
  subject is validated as an RFC 4514-like DN (a bare name becomes
  `CN=NAME`); the public key is staged in `~/.cache/yubikey-linux/piv-SLOT.pem`.
* **Secure Boot**: the signing key never leaves slot 9c; manual steps give
  the `sbsign --engine pkcs11` and `sign-file` command lines and the
  MokManager confirmation at reboot.
* **LUKS**: `validate` requires systemd 248 or newer and a LUKS2 volume
  (`cryptsetup isLuks --type luks2`); the plan warns never to remove the
  last non-FIDO2 slot, and on Debian explains that initramfs-tools does not
  handle FIDO2 tokens.
* **Browser**: WebAuthn needs no configuration once udev grants hidraw
  access; the tests check that the FIDO hidraw nodes are accessible.

## Adding a usage

See chapter 13 for the step-by-step procedure (class, options, plan, tests,
translations, registration).
