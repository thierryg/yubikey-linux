# SSH with Hardware Security Keys

SSH is where most Linux engineers first meet a hardware key in daily work, and
there are three technically distinct ways to bind an SSH identity to a token:

1. **FIDO security-key types** (`ed25519-sk`, `ecdsa-sk`) native to OpenSSH
   since 8.2, talking CTAP to the authenticator through libfido2.
2. **gpg-agent as the SSH agent**, using the *Authentication* (AUT) key of an
   OpenPGP card.
3. **PKCS#11**, using a key in a PIV slot (or any PKCS#11 token, including an
   HSM) through `ssh -I` / `PKCS11Provider` / `ssh-add -s`.

On top of these, an SSH certificate authority whose signing key lives on a
token turns individual keys into short-lived certificates. This chapter covers
all four, the client configuration patterns, the server-side options, and the
agent-forwarding risks that remain even with hardware keys.

![The three hardware paths from the ssh client to a token](diagrams/17-ssh-key-paths.svg)

## Choosing a path

| Criterion | FIDO `sk` keys | gpg-agent + OpenPGP card | PKCS#11 (PIV) |
|---|---|---|---|
| Minimum OpenSSH (client and server) | 8.2 (8.4 for `verify-required`) | any (ordinary RSA/Ed25519 public key) | any (ordinary public key) |
| Key algorithms | Ed25519, ECDSA P-256 | RSA 2048–4096, Ed25519, NIST/Brainpool ECC (card-dependent) | RSA 2048/(3072/4096 on newer firmware), ECC P-256/P-384, Ed25519 on recent YubiKey firmware (verify OpenSSH PKCS#11 Ed25519 support on your version) |
| Server must understand the key type | **yes** (`sk-ssh-ed25519@openssh.com`) | no | no |
| Works with GitHub/GitLab | yes | yes | yes |
| Touch per authentication | default yes, verified by the **server** | optional (card UIF setting), not visible to the server | optional (PIV touch policy), not visible to the server |
| PIN | optional (`verify-required`), verified by the server via the UV flag | PW1 cached by gpg-agent | PIV PIN, cached per session |
| Private key backup | impossible (generated on-device) | possible if generated off-card then `keytocard` | possible if imported; impossible if generated on-device |
| Portable across machines | resident keys: `ssh-keygen -K`; non-resident: copy the stub file | export public key, `gpg --card-status` creates stubs | public key from `ssh-keygen -D` |
| Complexity | lowest | highest (GnuPG stack) | medium (module paths, PINs) |
| Works with any FIDO key (non-Yubico) | yes | needs OpenPGP card | needs PIV/PKCS#11 |

Recommendation: use `ed25519-sk` with `verify-required` for interactive
logins whenever the servers run OpenSSH 8.4 or newer. Use PIV/PKCS#11 when the
server fleet includes old OpenSSH (RHEL 8 ships OpenSSH 8.0, which does not
accept `sk` keys) or appliances, and when the same key must also serve TLS or
smart-card login. Use gpg-agent when you already carry an OpenPGP card for
signing and want a single identity.

## FIDO security-key types

### Concepts

OpenSSH 8.2 (February 2020) added two key types:

| Key type (`ssh-keygen -t`) | Public key algorithm name | Certificate type |
|---|---|---|
| `ecdsa-sk` | `sk-ecdsa-sha2-nistp256@openssh.com` | `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com` |
| `ed25519-sk` | `sk-ssh-ed25519@openssh.com` | `sk-ssh-ed25519-cert-v01@openssh.com` |

The private key is a FIDO credential created by the authenticator for the
relying party ID given by the *application* string (default `ssh:`). OpenSSH
does not use WebAuthn; it uses CTAP directly through its *security-key
middleware* (`SecurityKeyProvider`), by default the `internal` provider built on
libfido2. The file `~/.ssh/id_ed25519_sk` therefore does not contain a private
key: it contains the **key handle** (credential ID), the application string,
flags, and the public key. For non-resident credentials, the authenticator
re-derives the private key from the key handle and its internal master
secret, so the file plus the physical key are both needed; neither alone
works.

Ed25519 requires an authenticator that supports EdDSA in CTAP2 (YubiKey 5
from firmware 5.2.3, verify for other vendors); `ecdsa-sk` works on every
FIDO authenticator, including old U2F-only keys.

### What exactly is signed

For each authentication the client builds the usual RFC 4252 signature data
(session identifier, user name, service, algorithm, public key) and passes its
SHA-256 hash to the authenticator as the FIDO *client data hash*. The
authenticator returns authenticator data (RP ID hash, flags, signature
counter) and a signature. The SSH signature blob for `sk` keys therefore
carries the signature **plus** the flags byte and the 32-bit counter, and the
server verifies the signature over:

```text
SHA256(application) || flags (1 byte) || counter (uint32) || [extensions] || SHA256(message)
```

(OpenSSH `PROTOCOL.u2f`). Because the flags are signed, the server can
enforce that the user-presence (UP, bit 0) and user-verified (UV, bit 2) bits
were set: this is what `touch-required` and `verify-required` check. The
counter is reported but OpenSSH does not enforce monotonicity (verify for
your version).

![OpenSSH authentication with an ed25519-sk key](diagrams/17-sk-auth.svg)

### Generating keys

```bash
# Minimal: non-resident, touch required, no PIN
ssh-keygen -t ed25519-sk -C "alice@laptop yubikey-5c #12345678"

# Recommended: PIN + touch on every use
ssh-keygen -t ed25519-sk -O verify-required -C "alice yk-primary"

# Resident (discoverable) credential, named application, PIN + touch
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O application=ssh:work -O user=alice -C "alice work yk-primary"

# Fall back to ECDSA for keys without EdDSA support
ssh-keygen -t ecdsa-sk -C "alice u2f-only key"
```

The `-O` options for `sk` keys:

| Option | Meaning |
|---|---|
| `resident` | create a discoverable credential stored **on** the key; needs a FIDO2 PIN set on the device |
| `verify-required` | set the flag that requires user verification (PIN or biometrics) for every signature; enforced by the server (8.4+) |
| `no-touch-required` | allow signatures without user presence (also needs `no-touch-required` in `authorized_keys`); avoid |
| `application=ssh:NAME` | relying-party ID, must start with `ssh:`; lets you keep several resident keys apart |
| `user=NAME` | user ID stored with a resident credential (distinguishes several resident keys under one application) |
| `device=PATH` | select a specific `/dev/hidrawN` when several keys are plugged |
| `challenge=PATH` | use a custom challenge for registration (for attestation verification) |
| `write-attestation=PATH` | save the attestation certificate and signature to verify that the key is genuine |

When the key has no PIN, `-O resident` and `-O verify-required` fail with a
message about PIN; set one first:

```bash
ykman fido access change-pin           # YubiKey
fido2-token -S /dev/hidraw3            # any FIDO2 key
```

Register the key on a **second** authenticator as well, giving each one its own
`.pub` line on servers; `sk` private keys cannot be copied between devices.

### Resident keys and new machines

A resident (discoverable) credential lets you recreate the stub file on any
machine:

```bash
cd ~/.ssh
ssh-keygen -K                 # asks for the FIDO2 PIN, writes id_ed25519_sk_rk_work_alice{,.pub}
ssh-add -K                    # alternatively load all resident keys straight into ssh-agent
```

Trade-offs: a resident credential can be enumerated by anyone who has the key
and its PIN, and the number of slots is limited (25 discoverable credentials on
YubiKey 5 before firmware 5.7, 100 from 5.7; verify for your model). A
non-resident key leaks nothing from the device alone. Manage resident
credentials with `ykman fido credentials list` / `delete` or
`fido2-token -L -r` and `fido2-token -D -i`.

### Attestation

`ssh-keygen -O write-attestation=att.bin` keeps the attestation produced at
registration. A server administrator can check that a user's key comes from a
specific vendor's hardware by verifying the attestation certificate against the
vendor's FIDO root (from the FIDO Metadata Service or Yubico's published CA).
OpenSSH provides no built-in policy for this; tools such as `ssh-sk-attest`
(verify availability) or a small Python script with `cryptography` do the
verification during enrollment.

### Server side

The server needs OpenSSH 8.2+ to accept `sk` keys at all, and 8.4+ for
`verify-required`. Supported out of the box in Debian 11+, Ubuntu 20.04+,
Fedora 32+, RHEL 9+, not in RHEL 8 / Ubuntu 18.04 (verify for your exact
packages: run `ssh -V` on both ends).

`/etc/ssh/sshd_config`:

```text
PubkeyAuthentication yes
# Accept sk keys (included in the default list on current releases)
PubkeyAcceptedAlgorithms +sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com
# Ignore no-touch-required overrides; require PIN/UV for every sk key
PubkeyAuthOptions touch-required verify-required
```

`PubkeyAuthOptions` (from `sshd_config(5)`): `none` is the default; by default
sshd already requires user presence for `sk` keys **unless** the
`authorized_keys` line carries `no-touch-required`; `touch-required` forbids
that override; `verify-required` demands the UV flag on every `sk` signature.
Before OpenSSH 8.5 the option `PubkeyAcceptedAlgorithms` was called
`PubkeyAcceptedKeyTypes`.

Per key, in `~/.ssh/authorized_keys`:

```text
verify-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAI... alice yk-primary
sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAI... alice yk-backup
```

### Using sk keys with ssh-agent

`ssh-add ~/.ssh/id_ed25519_sk` loads the stub into ssh-agent. The agent still
calls the authenticator (through the helper `ssh-sk-helper`) for every
signature, so the touch and PIN remain per-use. Desktop agents vary: older
GNOME Keyring SSH agents did not support `sk` keys; on GNOME 46+ the SSH agent
component is `gcr-ssh-agent`, which wraps OpenSSH's `ssh-agent` (verify on
your desktop). When in doubt run OpenSSH's own agent:

```bash
systemctl --user enable --now ssh-agent.socket   # where the distribution ships the unit
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/ssh-agent.socket"
```

### Troubleshooting sk keys

| Message / symptom | Cause | Fix |
|---|---|---|
| `Key enrollment failed: requested feature not supported` | authenticator lacks EdDSA, or ssh built without FIDO support | use `ecdsa-sk`; check `ssh -Q key \| grep sk` |
| `Key enrollment failed: device not found` | no hidraw permission or FIDO interface disabled | udev `uaccess` rule (chapter 14), `fido2-token -L`, `ykman config usb --list` |
| `sign_and_send_pubkey: signing failed for ED25519-SK ...: device not found` | key unplugged, or agent running in a session without device access (containers, remote) | plug key; use local agent |
| `invalid format` when loading | OpenSSH client older than 8.2 | upgrade |
| server logs `userauth_pubkey: key type sk-ssh-ed25519@openssh.com not in PubkeyAcceptedAlgorithms` | server too old or restricted list | upgrade / extend the list |
| server logs `user presence check failed` / `user verification requirement not met` | signature lacks UP/UV flag | generate with `verify-required`, or remove server requirement |
| PIN asked even without `verify-required` | resident key operations always need PIN | expected |
| Works locally, fails through `sudo ssh` | root has no stub file / different `~/.ssh` | run ssh as the user |

## SSH through gpg-agent (OpenPGP card)

GnuPG's agent speaks the ssh-agent protocol and exposes any key that has the
*authentication* capability, including the AUT key of an OpenPGP card (chapter
13). The card setup is assumed done; here is the SSH-specific part.

```ini
# ~/.gnupg/gpg-agent.conf
enable-ssh-support
default-cache-ttl 600
max-cache-ttl 7200
pinentry-program /usr/bin/pinentry-gnome3
```

Shell setup (`~/.bashrc` or `~/.zshrc`):

```bash
unset SSH_AGENT_PID
export SSH_AUTH_SOCK="$(gpgconf --list-dirs agent-ssh-socket)"
export GPG_TTY="$(tty)"
gpg-connect-agent updatestartuptty /bye >/dev/null
```

`updatestartuptty` tells the agent which terminal to use for the pinentry;
without it, the PIN prompt may appear on a stale TTY or not at all when ssh
triggers a card operation. On systemd-based desktops, GnuPG's user units
(`gpg-agent-ssh.socket`) provide the socket; make sure no other agent
(`ssh-agent`, GNOME Keyring) overwrites `SSH_AUTH_SOCK` afterward.

Card keys are offered automatically. Software keys must be listed by keygrip
in `~/.gnupg/sshcontrol` (one per line; `ssh-add` on an ordinary key adds it
there). To publish the public key:

```bash
gpg --card-status                      # creates the stubs for the card keys
gpg --export-ssh-key alice@example.org > ~/.ssh/id_openpgp_card.pub
ssh-add -L                             # shows "cardno:000612345678"
gpg -K --with-keygrip                  # map keygrips to sub-keys
```

`--export-ssh-key` exports the authentication-capable subkey; append `!` to a
key ID to select a specific subkey. Troubleshooting is mostly GnuPG
troubleshooting (scdaemon versus pcscd conflicts, stale agent): see chapter 13.
`gpgconf --kill gpg-agent` and `gpg-connect-agent "scd serialno" /bye` are the
first two commands to run.

## SSH through PKCS#11 (PIV and HSMs)

OpenSSH can load a PKCS#11 module and use any RSA or ECDSA key (and Ed25519
on recent versions, verify) the module exposes. With a YubiKey the module is
`libykcs11.so` (from `yubico-piv-tool`) or OpenSC's `opensc-pkcs11.so`; for an
HSM, the vendor's module (chapter 11). Typical paths:

| Module | Debian/Ubuntu path | Fedora/RHEL path |
|---|---|---|
| OpenSC | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` | `/usr/lib64/opensc-pkcs11.so` |
| ykcs11 | `/usr/lib/x86_64-linux-gnu/libykcs11.so` | `/usr/lib64/libykcs11.so` |
| p11-kit proxy | `/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so` | `/usr/lib64/p11-kit-proxy.so` |
| SoftHSM2 (testing) | `/usr/lib/softhsm/libsofthsm2.so` | `/usr/lib64/pkcs11/libsofthsm2.so` |

### Create a key in PIV slot 9a

```bash
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy CACHED 9a pub.pem
ykman piv certificates generate --subject "CN=alice ssh" 9a pub.pem
```

A certificate in the slot is needed because most PKCS#11 modules only expose
a key object when a certificate is present (the certificate is self-signed
and only serves as a container). Chapter 12 covers PIV slots and policies.

### Use it

```bash
LIB=/usr/lib/x86_64-linux-gnu/libykcs11.so
ssh-keygen -D "$LIB"                     # print public keys in OpenSSH format
ssh-keygen -D "$LIB" > piv-keys.pub      # one line per slot; keep the 9a line
ssh -I "$LIB" alice@server               # one-off
ssh-add -s "$LIB"                        # load into ssh-agent (asks the PIV PIN)
ssh-add -e "$LIB"                        # unload
```

ykcs11 exposes every slot that holds a key (9a, 9c, 9d, 9e, retired 82–95), so
`ssh-keygen -D` may print several keys; the comment field identifies the slot
(the exact comment text depends on the module version). Pick the 9a key
(*PIV Authentication*). Slot 9c (*Digital Signature*) has a PIN policy of
ALWAYS by default, which makes every SSH login ask for the PIN.

`~/.ssh/config`:

```text
Host *.corp.example
    PKCS11Provider /usr/lib/x86_64-linux-gnu/libykcs11.so
    IdentitiesOnly yes
```

### ssh-agent provider allow-list

`ssh-agent` refuses to load modules outside an allow-list set with
`ssh-agent -P PATTERN`; the default allows `/usr/lib*/*,/usr/local/lib*/*`
(see `ssh-agent(1)`). Since a malicious PKCS#11 module is arbitrary code
inside the agent, do not widen the list to user-writable directories. When the
agent is forwarded, a remote attacker cannot ask it to load a module unless
OpenSSH's remote-loading protections are bypassed; CVE-2023-38408 was exactly
such a bypass (fixed in OpenSSH 9.3p2) — keep clients updated.

## SSH certificates with a CA key on a token

Plain public keys force every server to know every user key. An SSH CA signs
user (and host) keys into certificates with a validity period, principals and
options; servers trust the CA instead. Putting the CA key on a token (or HSM)
makes stealing it require physical theft.

### CA on a PIV token (PKCS#11)

```bash
# CA key in retired slot 82 (key + self-signed container certificate)
ykman piv keys generate --algorithm ECCP384 --pin-policy ALWAYS --touch-policy ALWAYS 82 ca.pem
ykman piv certificates generate --subject "CN=Corp SSH User CA" 82 ca.pem
ssh-keygen -D /usr/lib/x86_64-linux-gnu/libykcs11.so > all.pub
# edit all.pub, keep only the slot 82 line, save it as user_ca.pub

# Sign alice's public key: 8 hours, principals alice and admins
ssh-keygen -s user_ca.pub -D /usr/lib/x86_64-linux-gnu/libykcs11.so \
  -I "alice@corp 2026-12-21" -n alice,admins -V +8h \
  -O no-port-forwarding -z 1001 id_ed25519_sk.pub
ssh-keygen -L -f id_ed25519_sk-cert.pub      # inspect the certificate
```

With `-D`, `-s` takes the CA **public** key file, and the signature is
computed by the token. `-z` sets a serial number (for revocation); `-I` is the
key identity logged by sshd. With a CA key held in an agent instead (for
example the OpenPGP card through gpg-agent), use `ssh-keygen -Us user_ca.pub`.

### CA as an sk key

A FIDO key can also be a CA: `ssh-keygen -t ed25519-sk -O verify-required -f
user_ca` creates it, and `ssh-keygen -s user_ca ...` asks for touch and PIN
for every certificate issued. Servers must then support `sk` CA signatures
(8.2+).

### Server configuration

```text
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/principals/%u
RevokedKeys /etc/ssh/revoked_keys.krl
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
```

`/etc/ssh/principals/root` contains `admins`, so any certificate with principal
`admins` may log in as root. Without `AuthorizedPrincipalsFile`, the
certificate must contain the account name as a principal. Revoke with a key
revocation list:

```bash
ssh-keygen -k -f /etc/ssh/revoked_keys.krl -s user_ca.pub -z 1001   # revoke serial 1001
ssh-keygen -k -u -f /etc/ssh/revoked_keys.krl compromised.pub       # add a key (update)
```

Host certificates (`ssh-keygen -s host_ca.pub -D ... -h -I web01 -n
web01.corp.example host_key.pub`) let clients trust hosts by CA:

```text
# ~/.ssh/known_hosts
@cert-authority *.corp.example ecdsa-sha2-nistp384 AAAAE2VjZHNh...
```

Short-lived user certificates (hours) issued by an online service (step-ca's
SSH CA, HashiCorp Vault's SSH secrets engine, Teleport, smallstep) combined
with hardware-bound user keys give the best of both: the CA key lives in an
HSM or cloud KMS; the user key on a token.

## Client configuration patterns

```text
# ~/.ssh/config
# Defaults first-match-wins: put specific hosts before "Host *"
Host bastion
    HostName bastion.corp.example
    User alice
    IdentityFile ~/.ssh/id_ed25519_sk
    IdentitiesOnly yes

Host *.internal.corp.example
    ProxyJump bastion
    User alice
    IdentityFile ~/.ssh/id_ed25519_sk
    CertificateFile ~/.ssh/id_ed25519_sk-cert.pub
    IdentitiesOnly yes

Host github.com
    User git
    IdentityFile ~/.ssh/id_ed25519_sk_rk_github
    IdentitiesOnly yes

Host legacy-*
    PKCS11Provider /usr/lib/x86_64-linux-gnu/libykcs11.so
    PubkeyAcceptedAlgorithms +ssh-rsa

Host *
    ForwardAgent no
    AddKeysToAgent no
    HashKnownHosts yes
    UpdateHostKeys yes
```

| Directive | Why it matters with tokens |
|---|---|
| `IdentitiesOnly yes` | offer only the listed key; avoids `Too many authentication failures` when the agent holds many keys and avoids several touch prompts |
| `IdentityFile` | for `sk`, the stub file; for PKCS#11, the `.pub` exported by `ssh-keygen -D` restricts which token key is offered |
| `IdentityAgent` | point at gpg-agent's socket per host, e.g. `IdentityAgent ~/.gnupg/S.gpg-agent.ssh` (path differs, use `gpgconf --list-dirs`) |
| `CertificateFile` | pair a certificate with a token key |
| `ProxyJump` | authenticates to each hop from the client; the key never sees the bastion's agent |
| `ForwardAgent` | see the next section |
| `SecurityKeyProvider` | alternative FIDO middleware (default `internal`) |
| `ControlMaster auto`, `ControlPersist 10m` | reuse a connection: one touch for many sessions (trade convenience against exposure) |

## Agent forwarding risks

`ForwardAgent yes` creates a socket on the remote host through which processes
there can ask your local agent to sign. Root on that host (or anyone who
compromises your account there) can use it to log in **elsewhere as you** for
as long as the connection lasts. Hardware keys mitigate but do not remove the
risk:

| Agent content | What an attacker on the remote host can do |
|---|---|
| Software key | sign silently, unlimited |
| PKCS#11 key, PIN cached, no touch policy | sign silently, unlimited |
| PIV key with touch policy ALWAYS | sign only when you touch — but you may touch for their request believing it is yours |
| `sk` key (touch required) | same: each signature needs a touch; an unexpected blinking key is the only warning |
| `sk` key with `verify-required` | each signature needs PIN + touch |

Prefer `ProxyJump` (no forwarding needed for hopping). When forwarding is
necessary (for example `git` operations on a remote build host), use:

```bash
ssh-add -c ~/.ssh/id_ed25519_sk          # confirm each use with ssh-askpass
ssh-add -h bastion.corp.example -h "bastion.corp.example>git.corp.example" ~/.ssh/id_ed25519_sk
```

The `-h` destination constraints (OpenSSH 8.9+) restrict where and through
which hosts a forwarded key may be used; both ends need 8.9+ for full
enforcement (see the OpenSSH 8.9 release notes).

## Deploying the public key

```bash
ssh-copy-id -i ~/.ssh/id_ed25519_sk.pub alice@server
# PKCS#11 / gpg-agent: copy the exported .pub
ssh-copy-id -f -i ~/.ssh/id_piv_9a.pub alice@server
# Manual
cat ~/.ssh/id_ed25519_sk.pub | ssh alice@server 'umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys'
```

`ssh-copy-id` uses `.pub` files only; `-f` forces copying when it cannot test
the private key (the case for public keys exported from a token). Permissions
must be strict: `~/.ssh` 0700, `authorized_keys` 0600, home directory not
group-writable, otherwise sshd ignores the file (`StrictModes yes`).

### authorized_keys options

| Option | Effect |
|---|---|
| `restrict` | disable all forwarding, PTY, `~/.ssh/rc`; re-enable selectively (`restrict,pty`) |
| `from="10.0.0.0/8,!10.66.*"` | source address patterns |
| `command="/usr/local/bin/backup-only"` | forced command (`SSH_ORIGINAL_COMMAND` holds the requested one) |
| `no-agent-forwarding`, `no-port-forwarding`, `no-X11-forwarding`, `no-pty` | individual restrictions |
| `permitopen="host:port"`, `permitlisten="port"` | limit forwarding targets |
| `expiry-time="20271231"` | key stops working after that date |
| `principals="alice,admins"` | with `cert-authority`, accepted principals |
| `cert-authority` | the key is a CA for this account |
| `no-touch-required` | accept `sk` signatures without user presence (if the server allows) |
| `verify-required` | require user verification for this `sk` key |

Example for a backup robot that must never use a hardware key interactively
(contrast: the operator's key is `verify-required`):

```text
restrict,from="10.1.2.3",command="/usr/local/bin/rrsync -ro /srv" ssh-ed25519 AAAAC3... backup@nas
verify-required sk-ssh-ed25519@openssh.com AAAAGnNr... alice yk-primary
```

## Hardening checklist

| Item | Setting |
|---|---|
| Disable passwords once keys work | `PasswordAuthentication no`, `KbdInteractiveAuthentication no` |
| Root login | `PermitRootLogin prohibit-password` or `no` |
| Require hardware-backed keys only | `PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com` (only if every user has an `sk` key) |
| PIN on every login | `PubkeyAuthOptions verify-required` |
| Two keys per user | primary + backup lines in `authorized_keys` |
| Short-lived certificates | CA on token/HSM, `-V +8h` |
| Keep an out-of-band console | before restricting algorithms, keep a session open and test from a new one; `sshd -t` validates syntax |

> **Warning.** Restricting `PubkeyAcceptedAlgorithms` to `sk` types on a
> remote server locks out everyone using other key types, including automation.
> Test with `sshd -T | grep -i pubkey` and a second session before closing the
> first.

## Sources

1. OpenSSH 8.2 release notes (FIDO/U2F support), OpenBSD, https://www.openssh.com/txt/release-8.2 (consulted 2026-12-21).
2. OpenSSH 8.4 release notes (verify-required), OpenBSD, https://www.openssh.com/txt/release-8.4 (consulted 2026-12-21).
3. OpenSSH 8.9 release notes (agent destination constraints), OpenBSD, https://www.openssh.com/txt/release-8.9 (consulted 2026-12-21).
4. PROTOCOL.u2f — FIDO/U2F support in OpenSSH, OpenSSH portable, https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f (consulted 2026-12-21).
5. PROTOCOL.certkeys — OpenSSH certificate format, https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys (consulted 2026-12-21).
6. ssh-keygen(1), ssh(1), ssh-add(1), ssh-agent(1), ssh_config(5), sshd_config(5), OpenBSD manual pages, https://man.openbsd.org/ssh-keygen (consulted 2026-12-21).
7. RFC 4252 — The Secure Shell (SSH) Authentication Protocol, IETF, https://www.rfc-editor.org/rfc/rfc4252 (consulted 2026-12-21).
8. Securing SSH with FIDO2, Yubico Developers, https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html (consulted 2026-12-21).
9. Using PIV for SSH through PKCS#11, Yubico Developers, https://developers.yubico.com/PIV/Guides/SSH_with_PIV_and_PKCS11.html (consulted 2026-12-21).
10. GnuPG manual — gpg-agent options (enable-ssh-support), GnuPG, https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html (consulted 2026-12-21).
11. CVE-2023-38408 — OpenSSH ssh-agent PKCS#11 remote code execution, Qualys / OpenSSH 9.3p2 release notes, https://www.openssh.com/txt/release-9.3p2 (consulted 2026-12-21).
12. libfido2, Yubico, https://developers.yubico.com/libfido2/ (consulted 2026-12-21).
