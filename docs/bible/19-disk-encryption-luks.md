# Disk Encryption with LUKS2 and Hardware Tokens

Full-disk encryption protects data at rest against loss, theft and offline
tampering of the storage medium. On Linux the standard is **LUKS** (Linux
Unified Key Setup) on top of the kernel **dm-crypt** target. Since LUKS2 and
systemd 248, a volume can be unlocked by a FIDO2 security key, a PKCS#11
token (PIV smart card, YubiKey PIV, HSM), or a TPM 2.0, in addition to (never
instead of) a passphrase or recovery key. This chapter explains the on-disk
format, the cryptographic binding used by each token type, the boot-time
integration (initramfs) that most guides gloss over, and the recovery and
backup practices that prevent self-inflicted data loss.

## Threat model and what disk encryption does not do

| Threat | Protected by LUKS? | Notes |
|---|---|---|
| Laptop stolen while powered off | Yes | Strength depends on passphrase / token binding |
| Disk pulled from a decommissioned server | Yes | Also allows crypto-erase by destroying the header |
| Laptop stolen while suspended to RAM | No | Volume key is in RAM; cold-boot and DMA attacks apply |
| Malware running as root on the unlocked system | No | The filesystem is mounted and readable |
| "Evil maid" modifying an unencrypted `/boot` or initrd | No, by itself | Needs Secure Boot, signed UKIs, or TPM measured boot |
| Remote attacker over the network | No | Out of scope |

> **Security.** A hardware token changes *how the passphrase is obtained*,
> not what LUKS protects. Once the volume is open, the token can be removed
> and the data stays accessible until the mapping is closed.

## LUKS2 on-disk format

LUKS1 (2004, Clemens Fruhwirth) used a fixed binary header with eight key
slots and PBKDF2. LUKS2 (cryptsetup 2.0, 2017) replaces it with a small binary
header followed by a **JSON metadata area**, stored twice for redundancy.

![LUKS2 header, JSON metadata, keyslots and tokens](diagrams/19-luks2-layout.svg)

| Element | Purpose |
|---|---|
| Binary header (4096 bytes, two copies) | Magic `LUKS\xba\xbe`, version 2, header size, sequence ID, label, UUID, checksum of header + JSON |
| JSON area (two copies) | Objects `keyslots`, `tokens`, `segments`, `digests`, `config` |
| Keyslots area | Encrypted, anti-forensic-split copies of the **volume key** (one per keyslot) |
| Data segment | The encrypted payload (`aes-xts-plain64` by default) |

Key concepts:

* **Volume key** (master key): the random key that encrypts the data
  segment. It is never stored in clear. Each keyslot holds a copy of it
  encrypted by a key derived from a passphrase.
* **Keyslot**: up to 32 in LUKS2. Each has its own KDF parameters. LUKS2
  defaults to **Argon2id** (memory-hard); LUKS1 used PBKDF2.
* **Digest**: a PBKDF2 hash of the volume key used to check that a keyslot
  decrypted correctly.
* **Token**: a JSON object (up to 32) that tells a program *how to obtain
  the passphrase* for one or more keyslots. Built-in token types include
  `luks2-keyring`; systemd adds `systemd-fido2`, `systemd-pkcs11` and
  `systemd-tpm2`; Clevis adds `clevis`. LUKS itself never interprets the
  token beyond storing it — only the unlocking program does.

The crucial design property: **a token does not hold the volume key**. It
holds the material (salt, credential ID, encrypted blob, sealed object) from
which the external device can reproduce a *passphrase*, and that passphrase
opens an ordinary Argon2id keyslot.

Inspect a volume:

```bash
sudo cryptsetup luksDump /dev/nvme0n1p3
# LUKS header information
# Version:        2
# ...
# Keyslots:
#   0: luks2
#      Key:        512 bits
#      PBKDF:      argon2id
#      ...
#   1: luks2
# Tokens:
#   0: systemd-fido2
#      fido2-credential: 3f7a...
#      fido2-salt: Xb0Q...
#      fido2-rp: io.systemd.cryptsetup
#      fido2-clientPin-required: true
#      fido2-up-required: true
#      fido2-uv-required: false
#      Keyslot:    1
sudo cryptsetup token export --token-id 0 /dev/nvme0n1p3 | jq .
```

### Creating a volume

```bash
# Explicit modern defaults (they are also the cryptsetup 2.x defaults)
sudo cryptsetup luksFormat --type luks2 \
     --cipher aes-xts-plain64 --key-size 512 --hash sha256 \
     --pbkdf argon2id --sector-size 4096 \
     --label data /dev/sdb1
sudo cryptsetup open /dev/sdb1 data
sudo mkfs.ext4 /dev/mapper/data
```

`--key-size 512` for XTS means two AES-256 keys. `--sector-size 4096`
reduces per-sector IV overhead on 4Kn/NVMe devices.

## Token binding mechanisms in detail

### FIDO2 hmac-secret

A FIDO2 authenticator (chapter 14) supports the CTAP2 **hmac-secret**
extension: when a credential is created with it, the authenticator generates
a per-credential random secret `CredRandom`. During `authenticatorGetAssertion`
the client sends a 32-byte salt (encrypted under the ClientPIN shared secret)
and the authenticator returns `HMAC-SHA-256(CredRandom, salt)`, encrypted.
The output is deterministic for (credential, salt) and cannot be computed
without the authenticator.

`systemd-cryptenroll --fido2-device=` does:

1. `authenticatorMakeCredential` with RP ID `io.systemd.cryptsetup`, a
   non-resident (non-discoverable) credential and the `hmac-secret`
   extension.
2. Generate a random salt.
3. `authenticatorGetAssertion` with that salt to get the HMAC output.
4. Base64-encode the 32-byte output and use it as the passphrase of a new
   Argon2id keyslot.
5. Store credential ID, salt, RP ID and the PIN/UP/UV requirements in a
   `systemd-fido2` token.

![Unlocking with FIDO2 hmac-secret](diagrams/19-fido2-unlock.svg)

Consequences:

* The credential is **bound to one physical authenticator**. A second key
  must be enrolled separately (new keyslot).
* Because the credential is non-resident, a factory reset of the key
  destroys `CredRandom`: the keyslot becomes useless (have a recovery key).
* With `--fido2-with-client-pin=yes` (the default), the PIN is required: theft
  of laptop + key is not enough. The authenticator enforces its PIN retry
  counter (8 attempts on most keys, then the FIDO2 application must be
  reset).
* `--fido2-with-user-verification=yes` uses built-in UV (biometric
  YubiKey Bio, for example) instead of or in addition to the PIN.

### PKCS#11 (smart card, PIV, HSM)

`systemd-cryptenroll --pkcs11-token-uri=` generates a random 256-bit (or
larger) secret, encrypts it with the **public key of the certificate** found
on the token (RSA PKCS#1 v1.5 in the original implementation), stores the
ciphertext in the `systemd-pkcs11` token as `pkcs11-key`, and uses the base64
of the secret as the passphrase of a new keyslot. At boot,
systemd-cryptsetup asks for the token PIN, calls `C_Decrypt` with the private
key on the card, and opens the keyslot.

* Requires a key pair **and a certificate** on the token (a self-signed one
  is enough). On a YubiKey PIV, slot 9D (Key Management) is the natural choice.
* EC keys are supported in recent systemd versions through ECDH-based
  wrapping (added around systemd 254/255 — verify against your
  `systemd-cryptenroll(1)` man page).
* Because the encrypted secret is stored in the header, enrolling the same
  certificate on two cards (key imported, not generated) gives two cards that
  open the same keyslot. With on-card generated keys, enroll each card
  separately.

### TPM 2.0 sealing

`systemd-cryptenroll --tpm2-device=` generates a random secret and **seals**
it to the TPM: the sealed object can only be unsealed by the same TPM, and only
if a policy is satisfied — typically that selected PCRs hold the expected
values, optionally combined with a PIN (`--tpm2-with-pin=yes`, policy
`PolicyAuthValue`). Chapter 22 explains PCRs and sealing in depth.

![Unlocking with a TPM2-sealed secret](diagrams/19-tpm2-unlock.svg)

PCR binding options:

| Option | Binding | Fragility |
|---|---|---|
| `--tpm2-pcrs=7` | Secure Boot state and certificates (db/dbx, shim/MOK) | Breaks on Secure Boot DB/DBX updates |
| `--tpm2-pcrs=0+7` | Plus firmware code | Breaks on every firmware update |
| `--tpm2-public-key=` (+ `--tpm2-public-key-pcrs=11`) | Signed policy: PCR 11 must match a value **signed** by the OS vendor key (UKI built with `ukify`/`systemd-measure`) | Survives kernel updates as long as the UKI is signed |
| `--tpm2-pcrlock=` | Policy maintained by `systemd-pcrlock` in a TPM NV index | Predicts future values; experimental in early versions |
| `--tpm2-pcrs=` (empty) | No PCR binding, only "this TPM" | Disk removed from the machine is protected; laptop theft is not |

> **Warning.** The default value of `--tpm2-pcrs=` has changed across systemd
> releases (historically PCR 7). Always pass it explicitly and read
> `man systemd-cryptenroll` for the installed version.

> **Security.** TPM-only unlock (no PIN) means the machine boots to the login
> screen unattended. The data is then protected only by the OS login and by
> resistance to DMA, cold-boot and bus-sniffing attacks. Use
> `--tpm2-with-pin=yes` on laptops.

### Comparison of token types

| Property | FIDO2 hmac-secret | PKCS#11 (PIV) | TPM 2.0 | Passphrase |
|---|---|---|---|---|
| Something you have | Removable key | Removable card | The machine itself | — |
| PIN enforced by hardware | Yes (ClientPIN) | Yes (card PIN) | Optional (`--tpm2-with-pin`) | — |
| Anti-hammering | Authenticator retry counter | Card retry counter | TPM dictionary-attack lockout | Argon2id cost only |
| Detects tampered boot chain | No | No | Yes (PCR policy) | No |
| Works on another machine | Yes | Yes | No | Yes |
| Unattended boot (servers) | No | No | Yes | No |
| Typical device | YubiKey 5, Solo, Nitrokey 3 | YubiKey PIV, Nitrokey, CAC/PIV card | fTPM, dTPM | Keyboard |

## systemd-cryptenroll reference

```bash
# List keyslots and tokens
sudo systemd-cryptenroll /dev/nvme0n1p3

# List FIDO2 devices / PKCS#11 tokens / TPMs
systemd-cryptenroll --fido2-device=list
systemd-cryptenroll --pkcs11-token-uri=list
systemd-cryptenroll --tpm2-device=list

# Enroll a FIDO2 key (asks the existing passphrase, then PIN + touch)
sudo systemd-cryptenroll --fido2-device=auto \
     --fido2-with-client-pin=yes \
     --fido2-with-user-presence=yes \
     /dev/nvme0n1p3

# Enroll a second, backup FIDO2 key (plug only that one)
sudo systemd-cryptenroll --fido2-device=auto /dev/nvme0n1p3

# Enroll a PIV smart card (certificate in slot 9D)
sudo systemd-cryptenroll \
     --pkcs11-token-uri='pkcs11:model=YubiKey%20YK5;manufacturer=Yubico;serial=12345678;token=YubiKey%20PIV%20%2312345678' \
     /dev/nvme0n1p3

# Enroll the TPM with a PIN, bound to Secure Boot state
sudo systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 \
     --tpm2-with-pin=yes /dev/nvme0n1p3

# Add a recovery key (printed once; store it offline)
sudo systemd-cryptenroll --recovery-key /dev/nvme0n1p3

# Remove the original password keyslot ONLY after testing everything
sudo systemd-cryptenroll --wipe-slot=password /dev/nvme0n1p3

# Re-seal after a firmware update broke the PCR 0 binding
sudo systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto \
     --tpm2-pcrs=7 /dev/nvme0n1p3
```

`--wipe-slot=` accepts slot numbers and the keywords `all`, `empty`,
`password`, `recovery`, `pkcs11`, `fido2`, `tpm2`. The recovery key is a
random 256-bit value displayed in the YubiKey **modhex** alphabet
(`cbdefghijklnrtuv`), chosen because those characters sit at the same position
on most keyboard layouts — useful at an initrd prompt with a US keymap.

Unlocking manually (useful to test without rebooting):

```bash
# systemd's own tool
sudo /usr/lib/systemd/systemd-cryptsetup attach test /dev/sdb1 - fido2-device=auto
sudo /usr/lib/systemd/systemd-cryptsetup detach test

# cryptsetup with systemd's token plugins (libcryptsetup-token-systemd-*.so)
sudo cryptsetup open --token-only /dev/sdb1 test
```

systemd installs libcryptsetup token plugins
(`libcryptsetup-token-systemd-fido2.so`, `-pkcs11.so`, `-tpm2.so`, under the
`cryptsetup/` library directory), which lets plain `cryptsetup open` use the
`systemd-*` tokens. Check with `cryptsetup --help | grep -i token` and
`ls /usr/lib/*/cryptsetup/`.

## /etc/crypttab

`/etc/crypttab` lists volumes to open at boot. Fields: name, device,
key file (`-` or `none` for interactive), options.

```text
# <name>    <device>                                    <key>  <options>
cryptroot   UUID=2b1c...-root                           none   luks,discard,fido2-device=auto
cryptdata   UUID=77aa...-data                           none   luks,pkcs11-uri=auto
cryptsrv    UUID=91de...-srv                            none   luks,tpm2-device=auto,tpm2-pcrs=7
cryptswap   /dev/disk/by-partuuid/0f3c...               /dev/urandom  swap,cipher=aes-xts-plain64,size=512
```

| Option | Meaning |
|---|---|
| `fido2-device=auto` | Use the `systemd-fido2` token; `auto` picks the plugged authenticator |
| `pkcs11-uri=auto` | Use the `systemd-pkcs11` token; a full URI may be given |
| `tpm2-device=auto` | Use the `systemd-tpm2` token |
| `tpm2-pcrs=`, `tpm2-signature=`, `tpm2-pcrlock=` | Override binding parameters at unlock time |
| `token-timeout=30s` | How long to wait for the token before falling back to a passphrase prompt |
| `headless=yes` | Never ask interactively (servers); fail instead |
| `discard` | Pass TRIM through (leaks free-space layout; usually acceptable on SSDs) |
| `x-initrd.attach` | Open in the initrd even for non-root volumes |
| `tries=`, `timeout=` | Passphrase attempts and prompt timeout |
| `keyfile-timeout=` | Wait for a key file on removable media |

The token options are read by **systemd-cryptsetup** (through
`systemd-cryptsetup-generator`). Debian's classic `cryptdisks` scripts and
the initramfs-tools `cryptroot` hook implement their own parser and ignore
most of them (see below). Root volumes can also be described on the kernel
command line:

```text
rd.luks.uuid=2b1c... rd.luks.options=2b1c...=fido2-device=auto,discard
```

## Initramfs integration

The root filesystem is unlocked by the **initramfs**, so the token software
(libfido2, p11-kit + PKCS#11 module, tpm2-tss) and the udev rules for the
device must be *inside the initramfs*. This is where most "it works with
`cryptsetup open` but not at boot" problems come from.

| Generator | Distributions | systemd-cryptsetup in initrd | FIDO2/PKCS#11/TPM2 tokens |
|---|---|---|---|
| dracut | Fedora, RHEL/Rocky/Alma, openSUSE, Ubuntu 25.10+ (verify), optional on Debian | Yes (`systemd` + `crypt` modules) | Yes, with `fido2`, `pkcs11`, `tpm2-tss` dracut modules |
| mkinitcpio | Arch, Manjaro | Yes with the `systemd` + `sd-encrypt` hooks | Yes (sd-encrypt pulls libfido2 / tpm2 libs when installed — verify for your version) |
| initramfs-tools | Debian, Ubuntu ≤ 25.04 | No — uses `cryptroot` and `cryptsetup` directly | Not natively; needs a keyscript, the cryptsetup token plugins, or a switch to dracut |
| systemd-ukify / mkosi-initrd | Image-based / UKI setups | Yes | Yes |

### dracut (Fedora/RHEL)

```bash
# /etc/dracut.conf.d/50-tokens.conf
cat <<'EOF' | sudo tee /etc/dracut.conf.d/50-tokens.conf
add_dracutmodules+=" fido2 pkcs11 tpm2-tss "
EOF
sudo dracut -f --regenerate-all
# Verify the content
lsinitrd /boot/initramfs-$(uname -r).img | grep -E 'libfido2|p11-kit|opensc|tpm2'
```

On RHEL 9 / Fedora, the `crypttab` file is copied into the initrd; the
`rd.luks.options=` kernel parameter wins over it for the root device. For a
PIV card, also ensure the PKCS#11 module (`opensc-pkcs11.so` or
`libykcs11.so`) and its p11-kit registration file are pulled in by the
`pkcs11` module (dracut installs the modules registered in p11-kit).

### mkinitcpio (Arch)

```text
# /etc/mkinitcpio.conf
HOOKS=(base systemd autodetect microcode modconf kms keyboard sd-vconsole block sd-encrypt filesystems fsck)
```

Put root volume options in `/etc/crypttab.initramfs` (copied as
`/etc/crypttab` into the image), then `mkinitcpio -P`. The legacy `encrypt`
(busybox) hook does not support tokens.

### initramfs-tools (Debian, older Ubuntu)

Debian's `cryptsetup-initramfs` reads `crypttab` with its own parser and
calls `cryptsetup` directly. Options for token unlock:

1. **Switch to dracut** (`apt install dracut` replaces initramfs-tools on
   Debian; test in a VM first). This is the most robust path.
2. **Use the libcryptsetup token plugins**: recent `cryptsetup` versions try
   tokens before asking for a passphrase, but the plugins, libfido2, and udev
   hidraw rules must be copied into the initramfs with a custom hook in
   `/etc/initramfs-tools/hooks/`. Behavior varies by release — verify.
3. **keyscript**: `keyscript=/path/script` in crypttab, where the script
   prints the passphrase on stdout (historical approach used by
   `yubikey-luks`, below).

> **Warning.** Always keep a passphrase or recovery-key keyslot. An initramfs
> that lacks the token libraries falls back to a passphrase prompt — if no
> passphrase keyslot exists, the system is unbootable until you boot rescue
> media.

### Plymouth and the PIN prompt

systemd-cryptsetup asks for the token PIN through the systemd password agent
framework, which Plymouth implements graphically. Touch requests are shown as
a message ("Please confirm presence on security token"). On headless servers
use `headless=yes` with TPM2, or Clevis/Tang (network-bound disk encryption).

## Clevis and network-bound disk encryption

**Clevis** (Red Hat) is an alternative framework with **pins**:

* `tpm2` — seal to the TPM (similar to systemd's TPM2 token);
* `tang` — derive the key through a McCallum–Relyea exchange with a **Tang**
  server on the network (the server never learns the key; the disk unlocks
  only on the trusted network);
* `sss` — Shamir secret sharing combining pins (e.g. "TPM AND Tang", or
  "two of three Tang servers").

```bash
sudo clevis luks bind -d /dev/sda3 tpm2 '{"pcr_bank":"sha256","pcr_ids":"7"}'
sudo clevis luks bind -d /dev/sda3 sss \
  '{"t":2,"pins":{"tpm2":{"pcr_ids":"7"},"tang":[{"url":"http://tang1.lan"}]}}'
sudo clevis luks list -d /dev/sda3
sudo dnf install clevis-dracut && sudo dracut -f
```

Clevis does not support FIDO2 or PKCS#11 pins upstream (verify for recent
releases). For servers in a data center, Clevis + Tang + TPM is the usual
answer; for laptops, systemd-cryptenroll with FIDO2 or TPM+PIN.

## yubikey-luks (historical)

Before systemd tokens, Debian and Ubuntu shipped **yubikey-luks**, which uses
the YubiKey OTP application's **HMAC-SHA1 challenge-response** (chapter 15),
not FIDO2:

```bash
# Program slot 2 for challenge-response (destroys slot 2 contents)
ykpersonalize -2 -ochal-resp -ochal-hmac -ohmac-lt64 -oserial-api-visible
# or: ykman otp chalresp --generate 2
sudo apt install yubikey-luks
sudo yubikey-luks-enroll -d /dev/sda3 -s 7      # keyslot 7
# /etc/crypttab
# sda3_crypt UUID=... none luks,keyscript=/usr/share/yubikey-luks/ykluks-keyscript
sudo update-initramfs -u
```

At boot, the user types a passphrase which is sent as the **challenge**; the
20-byte HMAC-SHA1 **response** (hex) becomes the LUKS passphrase. With
`CONCATENATE=1` in `/etc/ykluks.cfg`, the passphrase is prepended to the
response.

Weaknesses compared with FIDO2 hmac-secret:

| Aspect | yubikey-luks | systemd FIDO2 |
|---|---|---|
| Secret on the key | One HMAC key per slot, shared by every use | Per-credential `CredRandom` |
| Hardware PIN | None (the "passphrase" is only the challenge) | ClientPIN with retry counter |
| Touch | Optional (slot setting) | Default on |
| Response replay | Same challenge → same response; anyone who records it can unlock | Salt is per volume; output never typed |
| Maintenance | Shell keyscript, initramfs-tools only | systemd, all generators with systemd |

Prefer systemd-cryptenroll for new installations; migrate by enrolling a
FIDO2 keyslot and then wiping the yubikey-luks keyslot.

## Recovery and header management

LUKS turns header damage into total data loss: without a valid keyslot area
the volume key is gone. Practices:

```bash
# Back up the header (contains keyslots; treat it like the passphrase)
sudo cryptsetup luksHeaderBackup /dev/nvme0n1p3 \
     --header-backup-file /secure/nvme0n1p3.luksheader
# Restore (overwrites keyslots and tokens!)
sudo cryptsetup luksHeaderRestore /dev/nvme0n1p3 \
     --header-backup-file /secure/nvme0n1p3.luksheader
# Check / repair metadata
sudo cryptsetup repair /dev/nvme0n1p3
# Test a passphrase/recovery key without opening
sudo cryptsetup open --test-passphrase /dev/nvme0n1p3
```

> **Security.** A header backup still opens the volume with *any passphrase
> valid at backup time*. After revoking a passphrase or losing a token,
> destroy old header backups too.

Recommended keyslot layout for a laptop:

| Keyslot | Unlocks with | Stored |
|---|---|---|
| 0 | Recovery key (`--recovery-key`) | Printed, in a safe; or in a password manager not on this laptop |
| 1 | Primary FIDO2 key + PIN | Daily key on keyring |
| 2 | Backup FIDO2 key + PIN | Second key in a safe |
| 3 | TPM2 + PIN (optional) | Convenience when the key is not at hand |

Fleet management: in enterprises, escrow the recovery key (e.g. into FreeIPA,
Vault, or an MDM) at enrollment time, the Linux equivalent of BitLocker
recovery keys in Active Directory.

### Crypto-erase

Destroying all keyslots makes the data unrecoverable instantly, without
overwriting the disk:

```bash
sudo cryptsetup erase /dev/sdb1        # wipes all keyslots (LUKS2)
sudo wipefs -a /dev/sdb1               # removes the signature
```

Make sure no header backup survives.

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Boot asks for passphrase, ignores key | Token libs or hidraw rules missing from initramfs | `lsinitrd`/`lsinitramfs`; add dracut `fido2` module; rebuild |
| `No FIDO2 device found` | Key plugged after the timeout; USB hub not initialized in initrd | Plug before boot; `token-timeout=`; add `usbhid`, `xhci_pci` drivers |
| TPM2 unlock fails after BIOS update | PCR 0/2 changed | Recovery key, then re-enroll with `--tpm2-pcrs=7` or signed policy |
| TPM2 unlock fails after Secure Boot DBX update | PCR 7 changed | Same; consider `systemd-pcrlock` |
| `Failed to unseal secret using TPM2: State not recoverable` | TPM cleared / ownership reset | Recovery key; re-enroll |
| PIN prompt loops | Wrong PIN or PIN blocked | Check retries: `fido2-token -I`; `ykman fido info` |
| `Token plugin not found` with `cryptsetup open` | systemd token plugins not installed | Install `systemd-cryptsetup` package (Debian 12+) |
| PKCS#11 enroll: "no suitable certificate" | No certificate object on the card | Generate a self-signed cert in PIV slot 9D (chapter 12) |

## Encrypting backups with a token

Full-disk encryption protects the disk; backups leave the machine and need
their own encryption. Keys on a token are well suited because backup
decryption is rare and interactive.

### GnuPG with an OpenPGP card

The encryption subkey lives on the card (chapter 13); encryption uses only
the public key, so unattended backup jobs can encrypt without the card:

```bash
# Encrypt (no card needed: public key only)
tar -C / --xattrs --acls -cpf - etc home srv \
  | zstd -T0 -19 \
  | gpg --encrypt --recipient 0xA1B2C3D4E5F60718 \
        --recipient 0xBACKUPKEYOFFLINE00 \
        --output /backup/host-$(date +%F).tar.zst.gpg

# Decrypt (card + PIN + touch if UIF is enabled on DEC)
gpg --decrypt /backup/host-2026-12-21.tar.zst.gpg | zstd -d | tar -xpf - -C /restore
```

> **Warning.** If the encryption subkey was **generated on the card**, it
> cannot be backed up: losing the card loses every backup. Either generate the
> subkey offline and copy it to two cards with `keytocard` (keeping an offline
> backup), or always add a second recipient whose key sits in a safe.

### Session-key passphrase pattern

Tools such as restic and borg encrypt with a repository password. Keep that
password encrypted to the token and let the tool call GnuPG:

```bash
# restic
gpg --encrypt -r 0xA1B2C3D4E5F60718 -o ~/.config/restic/pass.gpg < pass.txt
export RESTIC_PASSWORD_COMMAND='gpg --quiet --decrypt /home/user/.config/restic/pass.gpg'
restic -r sftp:backup@nas:/srv/restic snapshots

# borg
export BORG_PASSCOMMAND='gpg --quiet --decrypt /home/user/.config/borg/pass.gpg'
```

The trade-off: once decrypted for a run, the repository password is in the
process memory of the backup tool.

### age with PIV or FIDO2 plugins

`age` supports plugins: `age-plugin-yubikey` stores an X25519-wrapped
identity in a PIV **retired slot** (82–95) using a P-256 key;
`age-plugin-fido2-hmac` uses hmac-secret like systemd.

```bash
age-plugin-yubikey --generate --slot 1 --pin-policy once --touch-policy cached
age-plugin-yubikey --identity > ~/.config/age/yubikey-identity.txt
tar -cf - /srv | age -r age1yubikey1q... -o srv.tar.age
age -d -i ~/.config/age/yubikey-identity.txt srv.tar.age | tar -xf -
```

### Duplicity / deja-dup

Duplicity encrypts with GnuPG natively (`--encrypt-key`), so the OpenPGP card
workflow applies directly; restores need the card.

## Security pitfalls

* **Unencrypted `/boot`**: the kernel and initrd can be replaced to capture
  the PIN. Use Secure Boot with signed UKIs or a TPM PCR policy to detect it.
* **TPM without PIN on laptops**: the attacker gets a running system; local
  privilege escalation or DMA (Thunderbolt) yields the volume key. Enable
  IOMMU/kernel DMA protection and require a PIN.
* **Discrete TPM bus sniffing**: on machines with a discrete TPM on SPI/LPC,
  the unsealed secret crosses the bus in clear unless parameter encryption is
  used. systemd uses salted, encrypted sessions for unseal in recent versions
  (verify for yours); older tools may not.
* **Suspend**: `systemctl suspend` keeps the volume key in RAM. Prefer
  hibernation to an encrypted swap, or `cryptsetup luksSuspend` (wipes the
  key, but cannot be used on the root device without a dedicated helper).
* **Single token**: enroll at least two tokens or token + recovery key.
* **Argon2id memory**: a keyslot created on a 64 GiB workstation may require
  more memory than a small rescue system has; cryptsetup caps memory cost at
  1 GiB by default, but check `luksDump` before moving disks to small
  hardware.

## Sources

1. LUKS2 On-Disk Format Specification, cryptsetup project, https://gitlab.com/cryptsetup/LUKS2-docs — consulted 2026-12-21.
2. cryptsetup(8) and cryptsetup-luksFormat(8) man pages, https://man7.org/linux/man-pages/man8/cryptsetup.8.html — consulted 2026-12-21.
3. systemd-cryptenroll(1), systemd project, https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html — consulted 2026-12-21.
4. crypttab(5), systemd project, https://www.freedesktop.org/software/systemd/man/latest/crypttab.html — consulted 2026-12-21.
5. Lennart Poettering, "Unlocking LUKS2 volumes with TPM2, FIDO2, PKCS#11 Security Hardware on systemd 248", https://0pointer.net/blog/unlocking-luks2-volumes-with-tpm2-fido2-pkcs11-security-hardware-on-systemd-248.html — consulted 2026-12-21.
6. Client to Authenticator Protocol (CTAP) 2.1, hmac-secret extension, FIDO Alliance, https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html — consulted 2026-12-21.
7. dracut documentation, https://github.com/dracut-ng/dracut-ng — consulted 2026-12-21.
8. ArchWiki, "dm-crypt/System configuration" and "Trusted Platform Module", https://wiki.archlinux.org/title/Dm-crypt/System_configuration — consulted 2026-12-21.
9. Clevis and Tang, https://github.com/latchset/clevis and https://github.com/latchset/tang — consulted 2026-12-21.
10. yubikey-luks, Debian package source, https://github.com/cornelinux/yubikey-luks — consulted 2026-12-21.
11. age-plugin-yubikey, https://github.com/str4d/age-plugin-yubikey — consulted 2026-12-21.
12. Red Hat Enterprise Linux 9, "Configuring automated unlocking of encrypted volumes using policy-based decryption", https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/configuring-automated-unlocking-of-encrypted-volumes-using-policy-based-decryption_security-hardening — consulted 2026-12-21.
