# Linux PAM with Hardware Security Keys

Pluggable Authentication Modules (PAM) is the layer that decides whether a
person may log in, unlock a screen, run `sudo`, or approve a polkit action on a
GNU/Linux system. Every local authentication path that a security key can
strengthen goes through PAM, so this chapter is where a YubiKey, a Nitrokey, a
SoloKey or any FIDO2 authenticator becomes a login factor. The chapter covers
the PAM architecture in enough depth to write stacks by hand, the two Yubico
modules (`pam_u2f` and `pam_yubico`), three reference policies with exact PAM
lines, the per-application service files, and, above all, how to avoid locking
yourself out and how to recover when it happens anyway.

> **Warning.** A single typo in `/etc/pam.d/` can make `sudo`, `su` and every
> graphical login fail at the same time. Before editing anything in this
> chapter, open a root shell in a separate terminal (`sudo -i`) and keep it open
> until every change has been tested. Section "Lockout prevention" explains the
> full procedure.

## PAM architecture

### Actors

PAM separates three roles:

| Role | Examples | Responsibility |
|---|---|---|
| Application | `sudo`, `su`, `login`, `sshd`, `gdm`, `polkit-agent-helper-1`, `swaylock` | Calls the PAM API with a *service name*; provides a conversation function to display prompts |
| libpam | `/usr/lib/x86_64-linux-gnu/libpam.so.0` (Debian), `/usr/lib64/libpam.so.0` (Fedora/RHEL) | Reads the service configuration, loads modules, runs stacks, combines results |
| Modules | `pam_unix.so`, `pam_u2f.so`, `pam_yubico.so`, `pam_sss.so`, `pam_systemd.so` | Implement one or more of the four management groups |

The service name selects a file in `/etc/pam.d/`: `sudo` reads
`/etc/pam.d/sudo`, GDM password login reads `/etc/pam.d/gdm-password`, and an
application without its own file falls back to `/etc/pam.d/other` (which, on
any sane distribution, denies everything with `pam_deny.so`). Modules live in
`/usr/lib/x86_64-linux-gnu/security/` on Debian/Ubuntu and
`/usr/lib64/security/` on Fedora/RHEL; a module name without a path is looked
up there.

![PAM components and the four management stacks](diagrams/16-pam-stack.svg)

### The four management groups

| Group (type) | API call | Purpose | Typical security-key use |
|---|---|---|---|
| `auth` | `pam_authenticate()`, `pam_setcred()` | Prove identity; establish credentials | `pam_u2f`, `pam_yubico`, `pam_sss` (smart card), `pam_pkcs11` |
| `account` | `pam_acct_mgmt()` | Is this account allowed now? (expiry, time, host, `nologin`) | rarely; never put a key module here |
| `password` | `pam_chauthtok()` | Change the authentication token | not applicable to keys |
| `session` | `pam_open_session()`, `pam_close_session()` | Set up and tear down the session (logind, limits, env, mounts) | not applicable |

Security keys are only meaningful in the `auth` group. A frequent mistake is to
copy an `auth` line into `session` or `account`; the module either does
nothing or returns `PAM_SERVICE_ERR`.

### Line syntax

Each non-comment line has the form:

```text
type  control  module-path  [module-arguments ...]
```

`type` is `auth`, `account`, `password` or `session`, optionally prefixed by a
dash (`-auth`) which tells libpam to silently skip the line when the module file
is missing (useful for optional packages such as `pam_gnome_keyring.so`). A
module argument containing spaces must be enclosed in square brackets:
`cue_prompt=[Touch your key]`.

### Simple control flags

| Flag | On success | On failure | Notes |
|---|---|---|---|
| `required` | continue | remember failure, **continue** the stack, return failure at the end | hides which module failed from an attacker |
| `requisite` | continue | return failure **immediately** | leaks which factor failed but avoids extra prompts |
| `sufficient` | if no earlier `required` failed, return success **immediately** | ignored (treated as `optional`) | the classic "this factor alone is enough" |
| `optional` | result used only if it is the only module in the stack | ignored | |
| `include` | — | — | insert all lines of the same type from another file |
| `substack` | — | — | like `include`, but `done`/`die` inside it only end the substack |

The subtle point with `sufficient` is the clause "if no earlier `required`
failed": a `sufficient` success after a failed `required` does not rescue the
stack.

### The bracketed syntax

The simple flags are shorthands for the general syntax
`[value1=action1 value2=action2 ...]`. Values are PAM return codes in lower
case without the `PAM_` prefix (`success`, `auth_err`, `user_unknown`,
`authinfo_unavail`, `ignore`, `new_authtok_reqd`, `default` for everything not
listed). Actions are:

| Action | Meaning |
|---|---|
| `ignore` | do not let this module's result influence the final result |
| `bad` | mark the stack as failed; continue |
| `die` | mark as failed; return immediately |
| `ok` | record success unless the stack already failed; continue |
| `done` | record success unless already failed; return immediately |
| `reset` | forget the state accumulated so far; continue |
| `N` (integer) | jump over the next N lines of the same type |

The equivalences, from `pam.conf(5)`:

```text
required    [success=ok new_authtok_reqd=ok ignore=ignore default=bad]
requisite   [success=ok new_authtok_reqd=ok ignore=ignore default=die]
sufficient  [success=done new_authtok_reqd=done default=ignore]
optional    [success=ok new_authtok_reqd=ok default=ignore]
```

Debian's generated `common-auth` uses jumps:

```text
auth  [success=1 default=ignore]  pam_unix.so nullok
auth  requisite                   pam_deny.so
auth  required                    pam_permit.so
```

Read it as: "if `pam_unix` succeeds, skip one line (the `pam_deny`) and land on
`pam_permit`; otherwise fall through to `pam_deny`, which kills the stack".
When `pam-auth-update` adds another module (for instance `pam_sss`), it
rewrites the jump counts (`success=2`) so that every success path lands on
`pam_permit`. Hand-inserting a line inside this block without fixing the counts
is the single most common way to break `common-auth`.

### include versus substack

`include` pastes lines; a `sufficient` success inside the included file ends the
**whole** stack of the including file. `substack` evaluates the referenced file
as a unit; `done` and `die` only terminate the substack, after which the parent
continues with the substack's combined result. When you want a factor to be
mandatory *after* an included file that contains `sufficient` lines, prefer
`substack`, or place the factor before the include.

### Distribution plumbing

| Distribution family | Shared files | Managed by | Rule |
|---|---|---|---|
| Debian, Ubuntu, Mint | `/etc/pam.d/common-auth`, `common-account`, `common-password`, `common-session`, `common-session-noninteractive` | `pam-auth-update`, profiles in `/usr/share/pam-configs/` | Do not hand-edit the block between `# here are the per-package modules (the "Primary" block)` markers; write a profile instead, or edit the per-service files |
| Fedora, RHEL 8/9/10, Rocky, Alma, CentOS Stream | `/etc/pam.d/system-auth`, `password-auth`, `smartcard-auth`, `fingerprint-auth` (symlinks into `/etc/authselect/`) | `authselect` | Never edit the symlinked files; `authselect apply-changes` overwrites them. Use a custom profile or edit per-service files |
| Arch Linux | `/etc/pam.d/system-auth`, `system-local-login`, `system-login` | manual | edit directly; package updates create `.pacnew` files |
| openSUSE | `/etc/pam.d/common-auth-pc` and symlinks | `pam-config` | use `pam-config --add --u2f` where available (verify) |

#### Debian: a pam-auth-update profile

A profile is a file in `/usr/share/pam-configs/` that `pam-auth-update` merges
into the common files. A profile that makes `pam_u2f` a required second factor
for **every** service that includes `common-auth`:

```text
Name: Require FIDO2 security key (pam_u2f)
Default: no
Priority: 900
Auth-Type: Primary
Auth:
	[success=end default=ignore]	pam_u2f.so cue authfile=/etc/Yubico/u2f_keys
```

The exact semantics of `Auth-Type: Primary` vs `Additional` and the `end` jump
macro are documented in `pam-auth-update(8)`; the generated jump counts must be
checked by reading the resulting `/etc/pam.d/common-auth` after running
`sudo pam-auth-update`. In practice most administrators find it safer to leave
`common-auth` alone and add the key line to the per-service files (`sudo`,
`login`, `gdm-password`), which is what the rest of this chapter does.

#### Fedora/RHEL: authselect

```bash
authselect current                      # which profile and features are active
authselect list-features sssd           # look for with-pam-u2f, with-pam-u2f-2fa
sudo authselect select sssd with-pam-u2f-2fa with-mkhomedir --force
sudo authselect apply-changes
```

Recent authselect versions ship `with-pam-u2f` (key as an alternative factor)
and `with-pam-u2f-2fa` (key as a mandatory second factor) features in the
`local` and `sssd` profiles; they expect the mappings in the default per-user
location (verify the exact feature names and arguments with
`authselect show sssd` on your release). For anything the stock features do not
cover, create a custom profile:

```bash
sudo authselect create-profile u2f-custom -b sssd --symlink-meta
sudoedit /etc/authselect/custom/u2f-custom/system-auth
sudo authselect select custom/u2f-custom --force
```

## The Yubico PAM modules

Two modules from Yubico cover hardware-key authentication. They are unrelated
code bases with different threat models.

| Property | `pam_u2f` | `pam_yubico` (OTP mode) | `pam_yubico` (challenge-response mode) |
|---|---|---|---|
| Protocol | FIDO U2F / FIDO2 (CTAP1/CTAP2) via libfido2 | Yubico OTP, validated online | HMAC-SHA1 challenge-response (OTP applet slot 1/2) |
| Works with | any FIDO authenticator (YubiKey, Nitrokey 3, SoloKey, Google Titan, Feitian...) | YubiKey only | YubiKey (and compatible OTP-slot devices) |
| Needs network | no | yes (YubiCloud or a self-hosted validation server) | no |
| Phishing-resistant | yes (origin-bound) for the local use case | no (OTP can be replayed within its window if intercepted) | n/a (local only) |
| PIN on the key | optional (`pinverification=1`) | no | no |
| Per-user data | `~/.config/Yubico/u2f_keys` or central file | mapping of user to OTP public ID | `~/.yubico/challenge-SERIAL` |
| Package (Debian / Fedora) | `libpam-u2f` / `pam-u2f` | `libpam-yubico` / `pam_yubico` | same |
| Recommended today | **yes** | legacy, avoid for new deployments | acceptable offline fallback for keys without FIDO |

## pam_u2f in depth

### How it works

`pam_u2f` stores, for each user, one or more *credentials*: a key handle (or
credential ID) returned by the authenticator at registration, the credential
public key, the COSE algorithm, and option flags. At login it asks the
authenticator for an assertion over a random challenge with the stored
credential IDs in the allow list, then verifies the signature with the stored
public key. The relying-party identifier is the `origin` (default
`pam://` followed by the host name), and the `appid` defaults to the origin.
Because the credential is bound to that origin, a credential registered for
`pam://laptop` is not usable by a module configured with another origin; for
roaming home directories or fleets, set a fixed origin explicitly
(`origin=pam://corp-linux`) on every machine.

![sudo with pam_u2f](diagrams/16-sudo-pam-u2f.svg)

The FIDO messages themselves (CTAPHID framing, `authenticatorGetAssertion`,
user presence and user verification flags) are described in chapter 14; this
chapter treats them as a black box.

### Installing

```bash
# Debian / Ubuntu
sudo apt install libpam-u2f pamu2fcfg fido2-tools
# Fedora / RHEL (EPEL on RHEL) / Rocky
sudo dnf install pam-u2f pamu2fcfg fido2-tools
# Arch
sudo pacman -S pam-u2f libfido2
```

On Debian, `pamu2fcfg` lives in its own package; on Fedora it is part of
`pam-u2f` or `pamu2fcfg` depending on the release (verify with
`dnf provides pamu2fcfg`). The authenticator must be readable by the user
through `/dev/hidrawN`; systemd's `70-u2f.rules` (or the `libfido2` udev rule)
tags FIDO devices with `uaccess` so that the logged-in seat user gets an ACL.
Check with:

```bash
fido2-token -L
getfacl /dev/hidraw*  | grep -B3 "user:$USER"
```

> **Note.** When `pam_u2f` runs as part of `sudo` or `su`, it executes as root,
> so device permissions never block it. They do block `pamu2fcfg`, which runs
> as the user. A display manager (GDM) runs as its own user before the seat ACL
> is granted to anyone; GDM and most display managers run the PAM stack
> privileged enough for this to work, but it is the first thing to check if the
> key is not detected on the login screen.

### Registering keys with pamu2fcfg

```bash
mkdir -p ~/.config/Yubico
pamu2fcfg > ~/.config/Yubico/u2f_keys           # touch the key when it blinks
pamu2fcfg -n >> ~/.config/Yubico/u2f_keys       # backup key: -n omits the user name
chmod 600 ~/.config/Yubico/u2f_keys
```

Always register **at least two keys** (primary and backup) before enforcing a
policy. The file contains one line per user; each additional credential is
appended after a colon:

```text
alice:<KeyHandle1>,<PublicKey1>,es256,+presence:<KeyHandle2>,<PublicKey2>,es256,+presence+pin
```

The useful `pamu2fcfg` options:

| Option | Effect |
|---|---|
| `-u USER` | user name to write (default: current user) |
| `-n` | omit the user name (to append a second key to an existing line) |
| `-o ORIGIN` | origin, must match the module's `origin=` (default `pam://` + hostname) |
| `-i APPID` | appid, must match the module's `appid=` |
| `-t TYPE` | COSE type: `es256` (default), `eddsa`, `rs256` (authenticator support varies) |
| `-r` | create a resident (discoverable) credential |
| `-N` | require PIN verification for this credential (`+pin` flag) |
| `-V` | require built-in user verification, e.g. fingerprint (`+verification` flag) |
| `-P` | do not require user presence (`+presence` absent): **avoid** |
| `--debug`, `-v` | verbose output |

> **Security.** The authfile is security-critical: anybody who can append a
> line to it can register their own key for your account. The per-user file in
> the home directory is writable by the user (by definition) and by any process
> running as the user, including malware. For hardened machines, use a central
> root-owned file and the `authfile=` argument.

### Central mapping file

```bash
sudo mkdir -p /etc/Yubico
pamu2fcfg -u alice -o pam://corp-linux -i pam://corp-linux | sudo tee -a /etc/Yubico/u2f_keys
sudo chown root:root /etc/Yubico/u2f_keys
sudo chmod 644 /etc/Yubico/u2f_keys      # public keys only, readable is fine
```

Then add `authfile=/etc/Yubico/u2f_keys` to every `pam_u2f` line. With a
central file the module reads it as root and does not need to drop privileges
into the user's home; with a per-user file, the `openasuser` option makes the
module open the file with the user's privileges (recommended when home
directories are on NFS with root squash).

### Module arguments

| Argument | Meaning |
|---|---|
| `authfile=PATH` | mapping file (default `XDG_CONFIG_HOME/Yubico/u2f_keys`, i.e. `~/.config/Yubico/u2f_keys`); `%u` expansion supported with `expand` |
| `expand` | enable `%u` (user) and `%h` (home) expansion in `authfile` |
| `authpending_file=PATH` | file touched while waiting for the touch so that a desktop notifier can show a hint (default under `/var/run/user/UID/pam-u2f-authpending`) |
| `nouserok` | succeed (ignore) if the user has no registered key; useful during roll-out |
| `cue` | print a prompt asking the user to touch the device |
| `cue_prompt=[TEXT]` | custom cue text |
| `interactive` | wait for Enter before sending the request (gives time to insert the key) |
| `origin=ORIGIN`, `appid=APPID` | relying party; must match registration |
| `max_devices=N` | maximum credentials per user read from the file (default 24) |
| `manual` | print challenge and accept a response typed on the terminal (for remote use without HID) |
| `pinverification=0/1` | force PIN off/on regardless of the per-credential flag |
| `userpresence=0/1` | force touch off/on |
| `userverification=0/1` | force built-in UV off/on |
| `sshformat` | read credentials in OpenSSH `sk` private-key format (reuse an `ed25519-sk` key) |
| `nodetect` | do not probe for a matching key before prompting (avoids a pre-touch information leak when keys are absent; see `pam_u2f(8)`) |
| `debug`, `debug_file=PATH` | verbose logging (to stderr, syslog, or a file) |
| `alwaysok` | always return success: **for testing only, never in production** |

Exact defaults vary between pam_u2f releases (1.1 introduced the new
credential format with COSE type and flags, 1.2 added `sshformat` and
`expand`, 1.3 added a few more); read `man pam_u2f` on the target system
(verify version-specific behavior).

### PIN versus touch

A security key alone is *something you have*. With `pinverification=1` (or the
`+pin` flag from `pamu2fcfg -N`) the key also verifies a FIDO2 PIN that it
checks internally with retry counters, which makes the key alone a two-factor
credential: a stolen key is useless without the PIN, and the key locks after 8
wrong PINs (CTAP2 default retry counter). This is the preferred configuration
for the passwordless policy below. Note that the PIN is typed into the PAM
conversation and handed to the authenticator; it never appears in
`/etc/shadow`. If the key has no PIN set yet:

```bash
fido2-token -S /dev/hidraw3          # set the FIDO2 PIN
ykman fido access change-pin         # YubiKey equivalent
```

## pam_yubico

### OTP mode (validation server)

In OTP mode, the user types the 44-character Yubico OTP (by touching the key in
keyboard mode). The first 12 modhex characters are the public ID that maps the
key to a user; the module sends the OTP to a validation server (YubiCloud or a
self-hosted `yubikey-val` / `yubiserver`) which checks the AES-encrypted
counters (chapter 15).

```text
auth  required  pam_yubico.so  id=12345 key=BASE64KEY authfile=/etc/yubikey_mappings  mode=client
```

```text
# /etc/yubikey_mappings: user:publicid[:publicid...]
alice:cccccchbtvbr:ccccccldkjtr
```

The API `id`/`key` pair is obtained from Yubico (for YubiCloud); `urllist=`
points at a self-hosted server. The module needs network access at login time,
which makes it unsuitable for laptops offline and for the console during a
network outage. Yubico has announced long-term reduced emphasis on YubiCloud
OTP; check the current status before building on it (verify, consulted
2026-12-21).

### Challenge-response mode (offline)

Challenge-response uses the HMAC-SHA1 secret programmed in OTP slot 2 (or 1).
`ykpamcfg` sends a random challenge, stores the challenge and expected
response (as a salted hash) in a per-user file; at the next login the module
sends the stored challenge, checks the response, and **rolls** a new
challenge into the file.

```bash
ykman otp chalresp --generate --touch 2   # program slot 2 (touch required)
mkdir -m0700 -p ~/.yubico
ykpamcfg -2 -v                             # writes ~/.yubico/challenge-SERIAL
```

```text
auth  required  pam_yubico.so  mode=challenge-response  chalresp_path=/var/yubico
```

For a central, root-owned store, move the files to `/var/yubico/` named
`USER-SERIAL` with mode 0600 and set `chalresp_path=/var/yubico`. Two
limitations: only one HMAC secret per slot (the backup key must be programmed
with the **same** secret if you want it to work with the same file, or
registered separately), and the module does not prove origin binding: it only
proves possession of the HMAC secret.

## Three reference policies

The policies below are written for `/etc/pam.d/sudo` on Debian/Ubuntu, where
the stock file contains `@include common-auth`. The same patterns apply to any
service file. `pam_u2f` lines assume a central `authfile`; drop the argument to
use per-user files.

### Policy 1: key only (passwordless)

```text
#%PAM-1.0
# /etc/pam.d/sudo -- key only, PIN on the key
auth  sufficient  pam_u2f.so  authfile=/etc/Yubico/u2f_keys cue pinverification=1
auth  requisite   pam_deny.so
@include common-account
@include common-session-noninteractive
```

The password is no longer consulted. With `pinverification=1` the policy is
still two-factor (key + PIN). Without it, a stolen unlocked laptop plus the key
equals root. The `pam_deny` line prevents falling through to anything else.
Using `required` instead of `sufficient` + `pam_deny` is equivalent here; the
explicit form documents intent.

### Policy 2: key and password (two-factor)

```text
#%PAM-1.0
# /etc/pam.d/sudo -- password AND key
@include common-auth
auth  required  pam_u2f.so  authfile=/etc/Yubico/u2f_keys cue
@include common-account
@include common-session-noninteractive
```

On Debian, `common-auth` ends with `pam_permit` on success and `pam_deny`
(requisite) on failure, so a wrong password stops the stack before the key is
asked. On Fedora/RHEL the equivalent is:

```text
auth  include   system-auth
auth  required  pam_u2f.so  authfile=/etc/Yubico/u2f_keys cue
```

> **Warning.** On RHEL-family systems `system-auth` contains `sufficient`
> lines (for example `pam_unix.so ... try_first_pass` followed by
> `pam_sss.so`). Because `include` propagates `sufficient`/`done`, a successful
> password can end the stack **before** your `pam_u2f` line is reached, and the
> key is silently never asked. Use `auth substack system-auth` instead of
> `include`, or put the `pam_u2f` line *before* the include. Always test that a
> login **without** the key fails.

Order matters for user experience and information leakage: key first then
password means an attacker without the key learns nothing about the password;
password first then key avoids touch prompts when the password is wrong. Using
`requisite` on the first factor reveals which factor failed; `required` on both
hides it at the cost of always running both.

### Policy 3: key or password (fallback)

```text
#%PAM-1.0
# /etc/pam.d/sudo -- key, else password
auth  sufficient  pam_u2f.so  authfile=/etc/Yubico/u2f_keys cue nouserok
@include common-auth
@include common-account
@include common-session-noninteractive
```

If the key is present and touched, the stack ends with success; otherwise
`pam_u2f`'s failure is ignored and the ordinary password stack runs. This
policy improves convenience, not security: the weakest path (the password) is
still sufficient. It is the right first step of a roll-out. Add `nodetect`
only if you understand its effect on prompts; without a key plugged in,
`pam_u2f` fails quickly and falls through.

### Policy summary

| Policy | Security | Risk of lockout | Typical use |
|---|---|---|---|
| 1. Key only (with PIN) | strong (possession + knowledge in the key) | high: lost key = no access, keep a backup key and a fallback account | workstations with two registered keys |
| 2. Key and password | strongest | high | servers' console, admin laptops, `sudo` |
| 3. Key or password | equal to the password | low | roll-out phase, convenience on `sudo` |

## Per-service configuration

| Service | File (Debian/Ubuntu) | File (Fedora/RHEL) | Notes |
|---|---|---|---|
| `sudo` | `/etc/pam.d/sudo` | `/etc/pam.d/sudo` | `sudo -k` drops the cached timestamp to re-test; `Defaults timestamp_timeout=0` in sudoers forces a prompt every time |
| `su` | `/etc/pam.d/su` | `/etc/pam.d/su` | `su` authenticates the **target** user (root): the key must be registered for root, or use `pam_u2f` with the invoking user via sudo instead |
| console login | `/etc/pam.d/login` | `/etc/pam.d/login` | test on a VT (Ctrl+Alt+F3) |
| GDM | `/etc/pam.d/gdm-password` | `/etc/pam.d/gdm-password` | GNOME Shell's lock screen also uses `gdm-password` |
| LightDM | `/etc/pam.d/lightdm` | `/etc/pam.d/lightdm` | `lightdm-greeter` is for the greeter session itself, do not add keys there |
| SDDM | `/etc/pam.d/sddm` | `/etc/pam.d/sddm` | |
| KDE screen locker | `/etc/pam.d/kde` (verify for your Plasma version) | same | kscreenlocker; Plasma 6 may use a different service name (verify) |
| polkit | `/etc/pam.d/polkit-1` | `/etc/pam.d/polkit-1` | used by `pkexec` and graphical admin prompts |
| swaylock | `/etc/pam.d/swaylock` | same | |
| i3lock | `/etc/pam.d/i3lock` | same | |
| xscreensaver | `/etc/pam.d/xscreensaver` | same | |
| sshd | `/etc/pam.d/sshd` | `/etc/pam.d/sshd` | `pam_u2f` cannot reach a key on the **client**; use OpenSSH `sk` keys instead (chapter 17) |
| cron, systemd-user | `/etc/pam.d/cron`, `systemd-user` | | never add an interactive factor |

> **Note.** `sshd` plus `pam_u2f` does not work for remote logins: the module
> looks for a HID device on the **server**. The FIDO equivalent for SSH is the
> OpenSSH `sk` key type, which forwards the operation to the client's
> authenticator inside the SSH protocol.

### Display managers and unlocking

Graphical stacks often include `common-auth` and additionally run
`pam_gnome_keyring.so` (or `pam_kwallet5.so`) with `auto_start` to unlock the
login keyring **with the password**. In policy 1 (passwordless), no password is
captured, so the keyring stays locked and prompts later. Options: accept the
prompt, use policy 2, or set an empty-password keyring (insecure). The same
applies to `pam_ecryptfs` and to `systemd-homed` encrypted homes, which need
the password (or a FIDO2/PKCS#11 credential registered with `homectl`) to
unlock storage.

Example GDM file with policy 2 on Debian:

```text
#%PAM-1.0
auth    requisite       pam_nologin.so
auth    required        pam_succeed_if.so user != root quiet_success
@include common-auth
auth    required        pam_u2f.so authfile=/etc/Yubico/u2f_keys cue
auth    optional        pam_gnome_keyring.so
@include common-account
...
```

### Screen lock on key removal

A udev rule can lock all sessions when a key is unplugged. Match on the vendor
ID (`1050` is Yubico):

```text
# /etc/udev/rules.d/90-lock-on-key-removal.rules
ACTION=="remove", ENV{ID_BUS}=="usb", ENV{ID_VENDOR_ID}=="1050", \
  RUN+="/usr/bin/loginctl lock-sessions"
```

`ENV{ID_MODEL_ID}` can narrow it to a model. Removal events do not carry all
attributes of the add event, so match on `ENV{...}` properties (populated from
the udev database) rather than `ATTRS{...}`. Reload with
`sudo udevadm control --reload`.

## Lockout prevention

The workflow for any PAM change:

1. Open a root shell in a separate terminal or tmux pane: `sudo -i`. Keep it
   open. Optionally also keep an SSH session from another host.
2. Back up: `sudo cp -a /etc/pam.d /root/pam.d.bak-$(date +%F)` (run from the
   root shell).
3. Register **two** keys and verify both with `pamtester` *before* enforcing.
4. Edit one service at a time, starting with a service you do not need for
   recovery (for example a custom service name, see below).
5. Test positive and negative cases in a **new** terminal: with the key, without
   the key, wrong password, wrong PIN.
6. Only when everything works, close the root shell.

### Testing with pamtester

`pamtester` (package `pamtester`) runs a PAM transaction against any service
name without touching the real application:

```bash
sudo apt install pamtester
pamtester sudo alice authenticate
pamtester -v gdm-password alice authenticate
```

A trick for safe experiments: create a dedicated service file that no
application uses and iterate on it:

```bash
sudo tee /etc/pam.d/u2f-test >/dev/null <<'EOF'
auth required pam_u2f.so authfile=/etc/Yubico/u2f_keys cue debug
account required pam_permit.so
EOF
pamtester u2f-test alice authenticate
```

### Debugging

| Symptom | Likely cause | Check / fix |
|---|---|---|
| `pam_u2f` never prompts, password alone works | `include` of a file with `sufficient` before your line | use `substack` or move the line; test without key |
| "No device found" / immediate failure | no hidraw permission (user tools), key not FIDO-enabled, USB interface disabled with `ykman config usb` | `fido2-token -L`, `ykman info`, udev `uaccess` |
| touch accepted but authentication fails | origin/appid mismatch between `pamu2fcfg` and module | re-register with matching `-o`/`-i`, or set `origin=` explicitly |
| works for alice, not for root via `su` | `su` authenticates root; root has no mapping | add a mapping for root, or use `sudo` |
| GDM ignores the key | edited `gdm-autologin` or `gdm-fingerprint` instead of `gdm-password`; GDM caches config until restart | edit `gdm-password`, `systemctl restart gdm` from a VT |
| key works once then fails (challenge-response) | `~/.yubico` not writable, so the rolled challenge cannot be saved | permissions, or use `chalresp_path` |
| `PAM unable to dlopen(pam_u2f.so)` | wrong module path, multiarch path, package missing | `ls /usr/lib/*/security/pam_u2f.so` |
| SELinux denial (Fedora/RHEL) | module reading a file in an unexpected context | `ausearch -m avc -ts recent`, `restorecon -Rv /etc/Yubico` |
| PIN prompt appears twice | both `pinverification=1` and credential `+pin` with an older module | upgrade or remove one |

Logs go to the journal: `journalctl -t sudo -t pam_u2f -f` or
`journalctl _COMM=sudo`. With `debug debug_file=/var/log/pam_u2f.log` the
module writes detailed traces (create the file with mode 0600 first).

## Recovery from a broken PAM configuration

If you are locked out (no `sudo`, no graphical login), the options, from least
to most invasive:

1. **An open root shell or another working path.** Restore the backup:
   `cp -a /root/pam.d.bak-DATE/. /etc/pam.d/`.
2. **A different service that still works.** If only `sudo` is broken, a VT
   login (`login` service) or SSH with keys may still work; if `common-auth` is
   broken, everything including `login` is likely broken.
3. **Rescue boot with a root password.** At the GRUB menu, press `e`, append
   `systemd.unit=rescue.target` (or `emergency.target`) to the `linux` line,
   boot with Ctrl+X. `sulogin` asks for the root password; it does **not** use
   PAM, so it works even with a broken stack. Ubuntu locks the root account by
   default, in which case this asks for nothing useful (it may drop to a shell
   or refuse, depending on configuration; verify on your release).
4. **`init=/bin/bash`.** Append `init=/bin/bash` instead, then:

   ```bash
   mount -o remount,rw /
   cp -a /root/pam.d.bak-DATE/. /etc/pam.d/     # or fix the file with vi
   sync
   exec /sbin/init                               # or: reboot -f
   ```

   On Fedora/RHEL with SELinux enforcing, run `touch /.autorelabel` after
   editing, or files written without the proper context may cause new denials.
   Ubuntu with an encrypted root still asks for the LUKS passphrase first.
5. **Live USB and chroot.** Boot a live system, unlock and mount the root file
   system (`cryptsetup open`, `mount`), and repair `/etc/pam.d/` directly.

> **Security.** Steps 3 to 5 show that PAM protects a running system, not a
> machine in the attacker's hands: anyone with physical access and an
> unprotected boot loader can bypass every PAM policy in this chapter. Pair
> key-based PAM with full-disk encryption (chapter 19), a GRUB password or
> Secure Boot with a locked kernel command line, and firmware passwords.

### Lockout scenarios and their mitigations

| Scenario | Mitigation |
|---|---|
| Lost or broken key | register a backup key stored offsite; keep policy 3 for a break-glass account |
| Key PIN blocked (8 wrong attempts) | FIDO reset wipes all credentials (`ykman fido reset`); re-register with the backup key path |
| Origin changed (hostname changed) | set an explicit, stable `origin=` from day one |
| Home directory unavailable (NFS down) | central `authfile` in `/etc/Yubico` |
| Firmware update or new key model | nothing to do: credentials are per key, register the new key while the old works |
| Package upgrade rewrote `common-auth` | keep changes in per-service files or a `pam-auth-update` profile / authselect custom profile |

## Smart cards, SSSD and other modules

This chapter focuses on FIDO and OTP modules. Smart-card (PIV) login through
`pam_sss` with `p11_child` or the older `pam_pkcs11` is covered in chapter 12;
the PAM principles are identical, with `pam_sss.so` taking the place of
`pam_u2f.so` and SSSD's `pam_cert_auth = True` enabling certificate
authentication. Other modules worth knowing:

| Module | Purpose |
|---|---|
| `pam_oath` | HOTP/TOTP codes from a local file `/etc/users.oath` (OATH, chapter 15) |
| `pam_google_authenticator` | TOTP with per-user secrets in `~/.google_authenticator` |
| `pam_faillock` | lock accounts after N failures (`/etc/security/faillock.conf`) — interacts with key failures, count them |
| `pam_succeed_if` | conditional logic on user, group, UID, TTY |
| `pam_access`, `pam_time` | where/when an account may log in |
| `pam_exec` | run a script (logging, notification) |

A useful pattern with `pam_succeed_if` requires the key only for members of an
admin group:

```text
auth  [success=1 default=ignore]  pam_succeed_if.so user notingroup keyusers quiet
auth  required                    pam_u2f.so authfile=/etc/Yubico/u2f_keys cue
@include common-auth
```

If the user is **not** in `keyusers`, the next line (`pam_u2f`) is skipped.

## Security considerations

| Pitfall | Consequence | Recommendation |
|---|---|---|
| Per-user writable `u2f_keys` | user-level malware adds an attacker key | central root-owned authfile |
| `nouserok` left in production | users without a key bypass the factor | remove after roll-out; audit `u2f_keys` coverage |
| No PIN on passwordless policy | a stolen key unlocks the session | `pinverification=1` |
| `userpresence=0` | silent signing by malware with the key plugged in | never disable presence |
| `alwaysok` or `debug` left on | bypass; verbose logs | grep `/etc/pam.d` for them in audits |
| Only one key registered | lockout on loss | always two keys |
| Relying on PAM against physical access | trivial bypass via boot loader | disk encryption + Secure Boot |
| `pam_yubico` OTP mode with YubiCloud | network dependency; OTP phishable | prefer `pam_u2f` |

## Sources

1. pam.conf(5), pam.d(5) — Linux-PAM manual pages, Linux-PAM project, https://man7.org/linux/man-pages/man5/pam.conf.5.html (consulted 2026-12-21).
2. The Linux-PAM System Administrators' Guide, Linux-PAM project, https://github.com/linux-pam/linux-pam/tree/master/doc (consulted 2026-12-21).
3. pam-u2f — Pluggable Authentication Module for U2F/FIDO2, Yubico, https://developers.yubico.com/pam-u2f/ (consulted 2026-12-21).
4. pam_u2f(8) and pamu2fcfg(1) manual pages, Yubico, https://github.com/Yubico/pam-u2f/tree/main/man (consulted 2026-12-21).
5. yubico-pam — Yubico PAM module, Yubico, https://developers.yubico.com/yubico-pam/ (consulted 2026-12-21).
6. Using PAM with local system accounts / challenge-response, Yubico, https://developers.yubico.com/yubico-pam/Authentication_Using_Challenge-Response.html (consulted 2026-12-21).
7. pam-auth-update(8), Debian, https://manpages.debian.org/stable/libpam-runtime/pam-auth-update.8.en.html (consulted 2026-12-21).
8. authselect(8) and authselect-profiles(5), Red Hat / authselect project, https://github.com/authselect/authselect (consulted 2026-12-21).
9. Configuring user authentication using authselect, Red Hat Enterprise Linux 9 documentation, https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_authentication_and_authorization_in_rhel/configuring-user-authentication-using-authselect_configuring-authentication-and-authorization-in-rhel (consulted 2026-12-21).
10. pamtester, http://pamtester.sourceforge.net/ (consulted 2026-12-21).
11. Ubuntu: Configure Ubuntu to use a YubiKey for login (pam_u2f), Yubico Support, https://support.yubico.com/hc/en-us/articles/360016649099 (consulted 2026-12-21).
12. ArchWiki — Universal 2nd Factor, https://wiki.archlinux.org/title/Universal_2nd_Factor (consulted 2026-12-21).
13. sulogin(8), util-linux, https://man7.org/linux/man-pages/man8/sulogin.8.html (consulted 2026-12-21).
