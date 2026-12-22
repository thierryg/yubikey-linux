# DevSecOps Secrets Anchored in Hardware Keys

Infrastructure code needs secrets: Ansible variables with database
passwords, Kubernetes Secrets in a GitOps repository, the private key of a
WireGuard tunnel, the key that signs packages and container images. The usual
failure is not weak cryptography but secrets lying in clear text in a
repository, in a CI variable, in shell history or in a world-readable file.
This chapter shows how to anchor those secrets in a hardware key: every
secret is stored **encrypted to a key that lives on an OpenPGP card or in a
PIV slot**, and decrypting it requires the card, its PIN and, depending on
policy, a touch.

The chapter follows the `devsecops` usages of the configurator
(`ansible-vault`, `password-store`, `sops`, `package-signing`, `cosign`) and
its `wireguard` usage. Chapter 13 covers OpenPGP cards and GnuPG, Chapter 12
PIV, Chapter 21 the signing side of CI/CD and Kubernetes, Chapter 33 cloud
KMS and HSM services.

## The principle

The pattern is the same in every tool below:

1. A secret (or a random data key protecting many secrets) is encrypted to
   one or more **public keys**: the encryption subkey of an OpenPGP card, an
   age recipient backed by a PIV slot, a cloud KMS key.
2. Only the ciphertext is stored: on disk, in Git, in a backup.
3. To use the secret, a tool asks the hardware key to decrypt the session
   key. The card checks the PIN (user PIN, PW1) and, if the touch policy
   (User Interaction Flag, UIF) is on, waits for a touch. The private key
   never leaves the card.
4. The clear secret is passed to the consumer through a **pipe or memory**,
   never through a file, a command-line argument or an environment variable
   if it can be avoided.

| Channel | Visible to | Verdict |
|---|---|---|
| File in clear on disk | Backups, other root processes, forensic recovery, accidental `git add` | Avoid |
| Command-line argument (`argv`) | Every local user through `/proc/PID/cmdline` and `ps` | Avoid |
| Environment variable | Same UID through `/proc/PID/environ`, child processes, crash reports, CI logs | Avoid where possible |
| Pipe to stdin | The two processes at either end | Preferred |
| File descriptor or `/dev/stdin` path | The receiving process | Preferred |

What this pattern achieves: a stolen laptop disk, a leaked repository or a
copied backup does not reveal the secrets, and every decryption is an
explicit, physical act by a person who holds the card and knows the PIN. What
it does not achieve: once decrypted, the secret is in the memory of the
consuming process (Ansible, the kernel for WireGuard, `kubectl`), and malware
running as the user while the card is unlocked can ask for decryptions too.
Touch policy, short PIN caching and the hardening of Chapter 23 limit that
window.

> **Note.** GnuPG caches the card PIN in `scdaemon` for the lifetime of the
> card session. With UIF enabled for decryption
> (`ykman openpgp keys set-touch dec on`), each decryption still needs a touch
> even when the PIN is cached; `cached` allows touch-free reuse for 15 seconds,
> which helps scripts that decrypt several files in a row.

## Ansible Vault with a card-protected vault password

### How Ansible Vault works

Ansible Vault encrypts files or single variables with a symmetric key derived
from a *vault password* (AES-256 in CTR mode with an HMAC-SHA256, the key
derived with PBKDF2). Vault IDs label passwords, so that one repository can hold
`dev` and `prod` secrets encrypted with different passwords. The header of an
encrypted file records the format version, cipher and, in format 1.2, the vault
ID label:

```text
$ANSIBLE_VAULT;1.2;AES256;prod
6638643965326435...
```

The vault password itself is the weak point: it usually ends up in a file
such as `~/.vault_pass`, readable by anything running as the user, or in a CI
variable. The fix is to store it **encrypted to the OpenPGP card** and let
Ansible obtain it from a script.

### Password sources: files, scripts and client scripts

Ansible accepts a password source in three forms:

| Form | How Ansible uses it |
|---|---|
| Plain file | Reads the password from the file |
| Executable script | Runs it and reads the password from its standard output |
| Executable script whose name ends in `-client` | Runs it with `--vault-id LABEL` and reads the password for that label from standard output |

The source is given with `--vault-id LABEL@SOURCE` on the command line, with
`--vault-password-file SOURCE` (no label), or in `ansible.cfg` with
`vault_identity_list` (a comma-separated list of `LABEL@SOURCE`) or
`vault_password_file` (one source). Environment variables
`ANSIBLE_VAULT_IDENTITY_LIST` and `ANSIBLE_VAULT_PASSWORD_FILE` do the same.

### What the configurator sets up

The `ansible-vault` usage:

1. Generates a random password in memory (32 bytes of entropy, URL-safe
   base64) and pipes it to `gpg --encrypt` for the card's recipient. The clear
   value is never written to disk and is masked in the configurator's logs;
   only the armored ciphertext is stored, with mode 0600, in
   `~/.config/yubikey-linux/ansible/LABEL.gpg`.
2. Installs a **client script**, `~/.config/yubikey-linux/ansible/vault-pass-client`
   (mode 0700), that understands `--vault-id`.
3. Adds a managed line to `ansible.cfg` (by default `~/.ansible.cfg`) under
   `[defaults]`: `vault_identity_list = LABEL@/path/to/vault-pass-client`. It
   warns if the file already sets `vault_identity_list` or
   `vault_password_file`.

The client script, as generated:

```bash
#!/bin/sh
# ansible-vault-client -- managed by yubikey-linux.
# Prints the vault password decrypted by the OpenPGP card (PIN / touch required).
set -eu
vault_id=default
while [ $# -gt 0 ]; do
  case $1 in
    --vault-id) vault_id=${2:?}; shift 2 ;;
    --vault-id=*) vault_id=${1#--vault-id=}; shift ;;
    *) shift ;;
  esac
done
case $vault_id in *[!A-Za-z0-9_.-]*) echo "invalid vault id" >&2; exit 2 ;; esac
exec gpg --quiet --batch --decrypt "/home/alice/.config/yubikey-linux/ansible/$vault_id.gpg"
```

Design choices:

* The vault ID is validated against a strict character set before it is used
  in a path, so a label cannot traverse directories.
* `exec gpg --decrypt` writes the password to the script's standard output,
  which is a pipe read by Ansible. Nothing touches the disk.
* `--batch` stops gpg from prompting on the terminal itself; the card PIN is
  still requested by `gpg-agent` through pinentry. On a headless session, set
  `GPG_TTY=$(tty)` in the shell profile so that the curses pinentry can use
  the terminal.

![Ansible Vault password decrypted by the card](diagrams/24-ansible-vault-decrypt.svg)

### Day-to-day commands

```bash
# Use (the label must match the one used to encrypt)
ansible-playbook --vault-id prod@~/.config/yubikey-linux/ansible/vault-pass-client site.yml

# Encrypt a single variable
ansible-vault encrypt_string --vault-id prod@~/.config/yubikey-linux/ansible/vault-pass-client \
    's3cret' --name db_password

# Encrypt or edit a whole file
ansible-vault encrypt --vault-id prod@~/.config/yubikey-linux/ansible/vault-pass-client group_vars/prod/vault.yml
ansible-vault edit    --vault-id prod@~/.config/yubikey-linux/ansible/vault-pass-client group_vars/prod/vault.yml

# Rotate: create a new label, then re-encrypt
ansible-vault rekey --vault-id prod@~/.config/yubikey-linux/ansible/vault-pass-client \
    --new-vault-id prod2@~/.config/yubikey-linux/ansible/vault-pass-client group_vars/prod/vault.yml
```

With `vault_identity_list` in `ansible.cfg`, the `--vault-id` arguments can
be omitted for decryption. When several identities are configured and you
encrypt, select one with `--encrypt-vault-id LABEL` (or the
`vault_encrypt_identity` setting). Ansible asks each source once per run and
keeps the password in memory for the duration of the run: one PIN and touch
per playbook, not per variable.

Notes:

* `ansible-vault edit` writes the decrypted content to a temporary file for
  the editor. Use an editor configured not to write swap or backup files for
  that path, or prefer `encrypt_string` for individual values.
* Mark tasks that handle secrets with `no_log: true` so that values do not
  appear in output or callbacks.
* To share a vault password with a team, encrypt it to several recipients
  (`gpg -e -r alice -r bob -r backup`). The configurator generates the
  ciphertext for the first recipient and prints the command to re-encrypt for
  the others listed in `extra_recipients`. Chapter 21 shows the simpler
  `vault_password_file` variant with a non-client script.

## pass, the standard Unix password manager

`pass` stores each secret as a separate GPG-encrypted file under
`~/.password-store`, with a directory tree as the namespace
(`infra/db/prod.gpg`). It delegates all cryptography to GnuPG, so an OpenPGP
card works without any configuration in `pass` itself.

```bash
pass init 0x1234ABCD5678EF90         # whole store encrypted to the card key
pass git init                        # version the store
pass generate infra/db/prod 32       # random secret, encrypted on creation
pass show infra/db/prod              # decrypt: PIN / touch
pass show -c infra/db/prod           # copy to clipboard, cleared after 45 s
pass insert -m infra/api/token       # multi-line insert
```

The `password-store` usage runs `pass init` (with `-p SUBFOLDER` when a
subfolder is given) and, unless disabled, `pass git init`.

### Team sharing

Each directory may hold a `.gpg-id` file listing one or more key IDs; every
secret below it is encrypted to all of them. `pass init` with several IDs
writes `.gpg-id` and **re-encrypts** existing secrets:

```bash
pass init -p team/ops ALICE_FPR BOB_FPR BACKUP_FPR
```

* Always include an **offline backup key** among the recipients, so that the
  loss of every card does not lose the store.
* Use full 40-hex-digit fingerprints, not short IDs or e-mail addresses.
* Set `PASSWORD_STORE_SIGNING_KEY` to one or more fingerprints so that `pass`
  signs `.gpg-id` files and refuses to use unsigned or wrongly signed ones;
  otherwise anyone with write access to the shared Git repository can add
  their own key to `.gpg-id` and wait for the next re-encryption.
* Removing a member: remove their ID, run `pass init` again to re-encrypt, and
  **rotate the secrets themselves**. The former member may have decrypted
  them before, and the Git history keeps the old ciphertexts.
* File and directory names are not encrypted. Do not encode secrets in names.

Compatible clients include `gopass` (a Go reimplementation with team features
and multiple stores), browser extensions using `browserpass`, and mobile apps
that work with OpenPGP smart cards over NFC (verify NFC card support for your
platform).

## SOPS: structured secrets in Git

SOPS (Secrets OPerationS), now maintained by the CNCF `getsops` project,
encrypts the **values** of YAML, JSON, ENV and INI files while leaving keys
readable, so diffs and reviews remain meaningful. Each file has a random data
key; values are encrypted with AES-256-GCM, and a MAC over the values detects
tampering. The data key is then encrypted to each configured master key:
PGP fingerprints, age recipients, AWS KMS, GCP KMS, Azure Key Vault or
HashiCorp Vault transit keys. Any one of them can decrypt.

### Creation rules

`.sops.yaml` at the repository root selects master keys by path. The `sops`
usage writes a managed block like this one:

```yaml
creation_rules:
  - path_regex: secrets/.*\.ya?ml$
    pgp: >-
      0123456789ABCDEF0123456789ABCDEF01234567,89ABCDEF0123456789ABCDEF0123456789ABCDEF
    encrypted_regex: '^(data|stringData)$'
```

* `pgp` takes a comma-separated list of fingerprints: list the card key and
  an offline backup key. The usage validates each as a 40-hex-digit
  fingerprint (a 16-hex-digit long key ID is also accepted, but the full
  fingerprint is recommended) and normalizes them to upper case.
* `encrypted_regex: '^(data|stringData)$'` (the `kubernetes` option)
  encrypts only the `data` and `stringData` fields of Kubernetes Secret
  manifests, so `apiVersion`, `kind` and `metadata` remain readable by
  tools such as Kustomize.
* Rules are evaluated in order and the first matching `path_regex` wins. If
  `.sops.yaml` already exists, the usage appends its rule as a managed block
  and warns that the `creation_rules` lists may need to be merged by hand.

### Everyday use

```bash
sops -e -i secrets/app.yaml          # encrypt in place (no card needed: public keys only)
sops secrets/app.yaml                # edit: decrypts to a temp file, PIN / touch
sops -d secrets/app.yaml | kubectl apply -f -
sops updatekeys secrets/app.yaml     # apply changed recipients from .sops.yaml
sops -r -i secrets/app.yaml          # rotate the data key
```

Recent SOPS releases also provide subcommands (`sops encrypt`, `sops
decrypt`, `sops edit`, `sops rotate`); check `sops --help` for your version.
SOPS performs PGP operations through the `gpg` binary and `gpg-agent`, so
the card PIN and touch prompts are the normal GnuPG ones.

Encryption only needs public keys, so anyone can add a secret to the
repository; only holders of a listed private key can read it. The SOPS
documentation recommends age over PGP where possible, mostly for simplicity;
PGP remains supported and is the natural choice when the team already has
OpenPGP cards.

## age and age-plugin-yubikey

age is a small file encryption tool and format (X25519 recipients, ChaCha20-
Poly1305 payload) with a plugin mechanism for hardware-backed identities.
**age-plugin-yubikey** stores an age identity in a YubiKey PIV slot:

* The key is a NIST P-256 key generated on the YubiKey in one of the PIV
  "retired key management" slots, with configurable PIN and touch policies.
  The recipient string starts with `age1yubikey1`.
* The identity file kept on disk (`AGE-PLUGIN-YUBIKEY-1...`) is only a stub
  that tells the plugin which YubiKey serial and slot to use; it contains no
  secret.
* It needs `pcscd` and the plugin binary in `PATH` wherever decryption happens.

```bash
age-plugin-yubikey                      # interactive setup: choose slot, PIN and touch policy
age-plugin-yubikey --list               # show recipients of keys on plugged YubiKeys
age-plugin-yubikey --identity > ~/.config/age/yubikey-identity.txt
age -r age1yubikey1q... -o secret.age secret.txt
age -d -i ~/.config/age/yubikey-identity.txt secret.age
```

Exact flags evolve between releases; check `age-plugin-yubikey --help` for
your version.

Comparison with the OpenPGP card approach:

| Aspect | OpenPGP card + GnuPG | age-plugin-yubikey |
|---|---|---|
| Key storage | OpenPGP application, encryption subkey | PIV application, retired slot |
| Software stack | gpg, gpg-agent, scdaemon | age (or rage) plus plugin, pcscd |
| Backup of the private key | Possible if generated off-card and moved with `keytocard` | Not possible (generated on device): use several recipients |
| Ecosystem | pass, SOPS, Ansible client scripts, package signing | age-native tools; SOPS has added age plugin support in recent releases (verify with your version) |
| Complexity | High (keyrings, trust model, agent) | Low |

age with a plugin is a reasonable alternative for new setups where GnuPG is
not otherwise needed. Treat SOPS integration with hardware age plugins as a
feature to verify against the SOPS release notes of the version you deploy,
and always add a software or offline backup recipient.

## Kubernetes Secrets through GitOps

Chapter 21 covers signing and operator authentication for Kubernetes; here we
only address secrets in Git. A cluster cannot touch a USB key, so the design
has two classes of recipients:

* **People** (card keys) who create and edit secrets.
* **The cluster** (an age key or PGP key stored as a Kubernetes Secret in the
  controller namespace, or better a cloud KMS key reachable through workload
  identity) that decrypts at deploy time.

Both are listed in `.sops.yaml`, so every file is decryptable by either.

Common integrations:

* **Flux**: the kustomize-controller decrypts SOPS-encrypted manifests
  natively. The `Kustomization` declares `spec.decryption.provider: sops` and
  a `secretRef` to a Secret holding the cluster's private key (an armored PGP
  key or an age key file), or relies on KMS permissions.
* **KSOPS**: a Kustomize exec plugin that decrypts SOPS files during
  `kustomize build`; used with Argo CD through a custom repo-server image or
  a config management plugin. Kustomize must run with plugins enabled (for
  example `--enable-alpha-plugins --enable-exec`).
* **helm-secrets**: a Helm plugin that decrypts SOPS-encrypted values files.

```yaml
# Flux Kustomization excerpt
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: apps
  namespace: flux-system
spec:
  interval: 10m
  path: ./apps/prod
  prune: true
  sourceRef:
    kind: GitRepository
    name: platform
  decryption:
    provider: sops
    secretRef:
      name: sops-age
```

> **Security.** The cluster key is as sensitive as all the secrets it can
> decrypt. Prefer a KMS key with workload identity over a key stored in a
> Kubernetes Secret, restrict who can read the `flux-system` namespace, and
> remember that decrypted Secrets are only base64-encoded in etcd unless etcd
> encryption at rest is configured (ideally with a KMS provider).

## Signing packages with the card

Package and repository signing are covered in depth in Chapter 21; the
`package-signing` usage only configures the per-user tooling.

### RPM

The usage adds a managed block to `~/.rpmmacros`:

```text
%_signature gpg
%_gpg_name 0123456789ABCDEF0123456789ABCDEF01234567
```

```bash
rpmsign --addsign pkg-1.0-1.x86_64.rpm   # or: rpm --addsign (PIN / touch per package)
sudo rpm --import RPM-GPG-KEY-corp
rpm -K pkg-1.0-1.x86_64.rpm              # verify the signature
```

`%_signature gpg` is only required by old rpm versions; it is harmless on
current ones. Repository metadata is signed separately: `gpg --detach-sign
--armor repodata/repomd.xml`, referenced by `gpgkey=` and `repo_gpgcheck=1`
in the `.repo` file.

### Debian

The usage sets `DEBSIGN_KEYID` in `~/.devscripts`, used by `debsign` to sign
`.changes` and `.dsc` files for uploads:

```bash
debsign mypkg_1.0-1_amd64.changes
```

APT does not verify signatures embedded in individual `.deb` files; it
verifies the **repository** `InRelease`/`Release.gpg` signature and the
hashes it lists. Signing the repository is therefore what matters: set
`SignWith:` in reprepro's `conf/distributions`, or pass the key to `aptly
publish` with `-gpg-key`. `dpkg-sig` is unmaintained and has been removed from
recent Debian releases; `debsigs` and `debsig-verify` exist for per-package
signatures but are rarely deployed.

> **Warning.** Each signature needs the card, the PIN and, with UIF on, a
> touch. That is the point for release signing by a person; it is a blocker for
> automation. See "CI considerations" below.

### Containers with cosign and PIV

The `cosign` usage generates a signing key in PIV with `cosign piv-tool
generate-key` (slot 9c; the existing key is overwritten) and exports the public
key with `cosign public-key --sk`:

```bash
cosign piv-tool generate-key --random-management-key=true
cosign public-key --sk --outfile ~/cosign.pub
cosign sign --sk registry.example/app@sha256:4b1e...
cosign verify --key ~/cosign.pub registry.example/app@sha256:4b1e...
```

cosign must be built with PIV support (the `pivkey` build tag); verify with
`cosign piv-tool --help`. Alternatively, use the PKCS#11 path (`pkcs11key`
tag) with a URI such as:

```text
pkcs11:token=YubiKey%20PIV%20%2312345678;slot-id=0;id=%02?module-path=/usr/lib/x86_64-linux-gnu/libykcs11.so
```

`id=%02` selects slot 9c through `ykcs11` (9a is `%01`, 9d `%03`, 9e `%04`).
Leave `pin-value` out of the URI so that cosign prompts for the PIN rather
than storing it in shell history. Chapter 21 lists the keyless and KMS
alternatives and admission control in Kubernetes.

## WireGuard private keys encrypted to the card

WireGuard has no hardware token support: its Noise IK handshake performs
Diffie-Hellman operations with the interface's static private key inside the
kernel, at every handshake (every two minutes for an active session). There
is no PKCS#11 hook, and there cannot be one without changing the protocol
implementation. The best a hardware key can do is protect the private key
**at rest** and **gate every bring-up**.

### What the configurator does

The `wireguard` usage:

1. Generates the key pair in memory: `wg genkey`, then `wg pubkey` and
   `gpg --encrypt` both fed through standard input. The clear private key
   exists only in the configurator's memory and in those pipes; the
   configurator drops its reference immediately and masks it in logs.
2. Stores `~/.config/yubikey-linux/wireguard/IFACE.key.gpg` (mode 0600,
   armored ciphertext) and `IFACE.pub` (mode 0644, to give to the server).
3. Writes `/etc/wireguard/IFACE.conf` (mode 0600) **without** a `PrivateKey`
   line:

```ini
# Managed by yubikey-linux: the private key is injected from the hardware-encrypted
# file at bring-up -- start with 'yubikey-linux-wg up IFACE', not plain wg-quick.
[Interface]
Address = 10.8.0.2/32
DNS = 10.8.0.1

[Peer]
PublicKey = 0zQ6c3...server-public-key...=
Endpoint = vpn.example.org:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

4. Installs a helper, `~/.local/bin/yubikey-linux-wg`:

```bash
#!/bin/sh
# yubikey-linux-wg -- WireGuard with a private key protected by the OpenPGP card.
# Usage: yubikey-linux-wg up|down IFACE
set -eu
action=${1:?usage: yubikey-linux-wg up|down IFACE}
iface=${2:?interface name required}
keyfile="$HOME/.config/yubikey-linux/wireguard/$iface.key.gpg"
case $action in
  up)
    [ -r "$keyfile" ] || { echo "missing $keyfile" >&2; exit 1; }
    sudo wg-quick up "$iface"
    # decrypted in memory by gpg (card PIN + touch) and piped to the kernel
    gpg --quiet --batch --decrypt "$keyfile" | sudo wg set "$iface" private-key /dev/stdin
    ;;
  down) sudo wg-quick down "$iface" ;;
  *) echo "usage: yubikey-linux-wg up|down IFACE" >&2; exit 2 ;;
esac
```

The usage validates the interface name (at most 15 characters, the Linux
limit), the server public key (44 base64 characters, a 32-byte Curve25519
key) and the endpoint (`host:port`).

![WireGuard key flow](diagrams/24-wireguard-key-flow.svg)

### Why this order

* `gpg` runs as the **user**, so it talks to the user's `gpg-agent` and card.
  Running the decryption from a `PostUp` hook would run it as root, without
  the user's agent.
* `wg set IFACE private-key FILE` reads the key from a file path; `/dev/stdin`
  makes that path the pipe. The key never appears in `argv` or in a file.
* `wg-quick up` first creates the interface, addresses and routes without a
  key. Until the key is set, no handshake can succeed, so the tunnel fails
  closed. With `AllowedIPs = 0.0.0.0/0` the routes are already installed,
  so if decryption fails (wrong PIN, no card) traffic is black-holed; run
  `yubikey-linux-wg down IFACE` to restore the normal route.
* Two `sudo` invocations follow; with `timestamp_timeout=0` (Chapter 23) and
  `pam_u2f`, each asks for a touch. That is consistent with the policy, if
  slightly verbose.

### Limits

> **Warning.** While the tunnel is up, the private key lives in kernel memory,
> by WireGuard design. Root can read it back at any time with `wg showconf
> IFACE` or `wg show IFACE private-key`, and a kernel compromise exposes it.
> The card protects the key at rest and makes each bring-up deliberate; it does
> not make the key non-exportable.

Practical mitigations:

* Rotate WireGuard keys regularly (re-run the usage and update the peer on the
  server); short-lived keys limit the value of a stolen one.
* Bring the interface down when the tunnel is not needed.
* Add a `PresharedKey` per peer (symmetric, also loaded in the kernel) for
  defense in depth, including against future quantum attacks on Curve25519.

Hardware-backed alternatives, when non-exportability is a requirement:

| Option | Key in hardware | Notes |
|---|---|---|
| IPsec/IKEv2 (strongSwan) with a PIV certificate | Yes, for IKE authentication | Session keys still in the kernel, but the identity key is non-exportable (Chapter 20) |
| OpenVPN with PKCS#11 | Yes, for TLS authentication | Same split: identity in the token, data-channel keys in memory (Chapter 20) |
| WireGuard with frequent key rotation by a coordination service | No | Reduces exposure time; trust moves to the coordination server and its authentication (SSO with WebAuthn) |
| WireGuard key encrypted to the card (this section) | At rest only | Simple, interoperable with any WireGuard server |

## CI considerations

A security key requires a human: a PIN typed into a pinentry and a finger on
the contact. A CI runner has neither, and working around that (storing the
PIN, disabling touch, leaving a key plugged into a build server) turns the key
into a networked signing oracle with none of its guarantees. The rules:

* **Never put a personal card in CI.** The configurator's `sops` usage
  reminds you to give the pipeline its own key.
* **Give CI its own recipient** in `.sops.yaml`, ideally a cloud KMS key
  reached through OIDC workload identity federation (no long-lived secret in
  the CI system), or an age key stored in the CI secret store as a weaker
  fallback.
* **Use an HSM or KMS for automated signing**: a network HSM or a YubiHSM 2
  on a dedicated signing host through PKCS#11, or a cloud KMS key for cosign
  (`awskms://`, `gcpkms://`, `azurekms://`, `hashivault://`). Chapter 30
  covers USB HSMs, Chapter 33 cloud HSM and KMS services, Chapter 21 keyless
  signing.
* **Keep release signing with people** where volumes allow: a release
  manager signs the repository metadata with their card after CI has built
  and tested the artifacts.
* **Scope CI keys**: one key per environment and per pipeline, read access to
  `prod` secrets only from protected branches, audit logs on the KMS.

![Recipients of a secret: people and machines](diagrams/24-secret-recipients.svg)

## Key backup and revocation

Hardware anchoring makes loss a real risk: a card that breaks takes its
private key with it. Plan for loss before the first secret is encrypted.

**Backup.**

* For OpenPGP cards, generate the encryption subkey off-card on an offline
  machine, back it up (paper, encrypted USB in a safe), then move it to the
  card with `keytocard` (Chapter 13). Alternatively, encrypt every secret to a
  second card or an offline backup key as an extra recipient.
* For PIV-based keys (age-plugin-yubikey, cosign), on-device generation
  forbids backup: always add a second recipient.
* Back up the ciphertexts as well: `IFACE.key.gpg`, vault password files,
  the password store and the Git repositories. They are useless without a
  private key, so they can be stored with ordinary backups.

**Loss of a card.**

1. Remove the lost key from every recipient list: `.gpg-id` files,
   `.sops.yaml`, Ansible vault password ciphertexts (re-encrypt with the
   remaining recipients).
2. Re-encrypt: `pass init ...`, `sops updatekeys` on each file followed by
   `sops -r -i` to rotate the data key.
3. Decide whether to rotate the **secrets themselves**. The card limits PIN
   attempts (three tries by default for the OpenPGP user PIN), so a lost card
   whose PIN was not exposed is a low risk; a card lost together with a
   written PIN, or a compromised workstation, is a full compromise of every
   secret it could decrypt, including old ciphertexts in Git history.
4. Revoke the OpenPGP subkey and publish the revocation; remove the public key
   from package-signing trust stores if a signing key is affected, and issue
   a new signing key.

**Departure of a team member.** Same steps; rotation of the secrets is
mandatory because the person had legitimate access to the clear values.

## Operational runbook

| Task | Commands (summary) | Card needed |
|---|---|---|
| Onboard a new environment in Ansible | `ansible-vault` usage with a new `vault_id`; `ansible-vault encrypt_string --vault-id LABEL@client ...` | Only to decrypt |
| Run a playbook | `ansible-playbook site.yml` (identity from `ansible.cfg`) | Yes, once per run |
| Add a team member to pass | Import and verify their key; `pass init -p DIR ID1 ID2 NEWID` | Yes (re-encryption decrypts) |
| Add a secret to a GitOps repository | `sops -e -i secrets/x.yaml`; commit | No |
| Edit a secret | `sops secrets/x.yaml` | Yes |
| Change recipients | Edit `.sops.yaml`; `sops updatekeys FILE` for each file | Yes |
| Bring up the VPN | `yubikey-linux-wg up wg0` | Yes |
| Rotate the WireGuard key | Re-run the `wireguard` usage; update the server peer | No (new key) |
| Sign a release | `rpmsign --addsign`, `debsign`, `cosign sign --sk` | Yes, per signature |
| Lose a card | Backup procedure above | Backup key |
| Quarterly check | Decrypt a test secret with the **backup** key; list recipients in `.gpg-id` and `.sops.yaml`; verify no clear secrets with a scanner (for example gitleaks) | Backup key |

Habits that keep the system sound:

* Run a secret scanner in pre-commit hooks and in CI; encryption is useless if
  someone commits the decrypted file next to the encrypted one.
* Add decrypted file patterns (`*.dec.yaml`, `.vault_pass`) to `.gitignore`.
* Keep `gpg-agent` and `scdaemon` up to date and the card PIN policy strict;
  harden the workstation as in Chapter 23.
* Document, for each secret store, its recipients, the backup location and
  the owner who can perform recovery.

## Sources

1. Ansible documentation, "Protecting sensitive data with Ansible vault" and "Managing vault passwords", Red Hat, https://docs.ansible.com/ansible/latest/vault_guide/index.html — consulted 2026-12-21.
2. Ansible documentation, "Ansible Configuration Settings" (DEFAULT_VAULT_IDENTITY_LIST, DEFAULT_VAULT_PASSWORD_FILE), https://docs.ansible.com/ansible/latest/reference_appendices/config.html — consulted 2026-12-21.
3. pass, the standard unix password manager, https://www.passwordstore.org/ — consulted 2026-12-21.
4. SOPS: Secrets OPerationS, getsops project (CNCF), https://github.com/getsops/sops — consulted 2026-12-21.
5. SOPS documentation, https://getsops.io/docs/ — consulted 2026-12-21.
6. age, a simple, modern and secure file encryption tool, https://github.com/FiloSottile/age — consulted 2026-12-21.
7. age-plugin-yubikey, https://github.com/str4d/age-plugin-yubikey — consulted 2026-12-21.
8. Flux documentation, "Manage Kubernetes secrets with SOPS", https://fluxcd.io/flux/guides/mozilla-sops/ — consulted 2026-12-21.
9. KSOPS (kustomize-sops), viaduct-ai, https://github.com/viaduct-ai/kustomize-sops — consulted 2026-12-21.
10. WireGuard, "Quick Start" and wg(8), https://www.wireguard.com/quickstart/ — consulted 2026-12-21.
11. wg(8) and wg-quick(8) manual pages, https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8 — consulted 2026-12-21.
12. Sigstore cosign documentation, "Hardware tokens", https://docs.sigstore.dev/cosign/key_management/hardware-based-tokens/ — consulted 2026-12-21.
13. RPM documentation, rpmsign(8), https://rpm.org/ — consulted 2026-12-21.
14. debsign(1) manual, devscripts, https://manpages.debian.org/devscripts/debsign.1.en.html — consulted 2026-12-21.
15. GnuPG documentation, "Invoking GPG" and "Smart card support", https://www.gnupg.org/documentation/ — consulted 2026-12-21.
16. ykman CLI reference, "ykman openpgp keys set-touch", Yubico, https://docs.yubico.com/software/yubikey/tools/ykman/OpenPGP_Commands.html — consulted 2026-12-21.
