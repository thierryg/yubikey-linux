# TPM 2.0 on Linux

The **Trusted Platform Module** is a secure cryptoprocessor bound to one
motherboard. Where a security key proves "the user holds this token", a TPM
proves "this machine, booted in this state". Linux uses TPM 2.0 for measured
boot, disk unlocking, sealed service credentials, device identity
(PKCS#11/OpenSSL keys that cannot leave the machine) and remote attestation.
This chapter covers the hardware variants, the kernel interface, the TSS
software stack, the core objects (hierarchies, keys, PCRs, NV indices,
policies), hands-on tpm2-tools workflows, the PKCS#11 and OpenSSL
integrations, systemd's TPM features and Clevis, and ends with a comparison
between a TPM and a removable security key.

## Specifications and hardware variants

TPM 2.0 is specified by the Trusted Computing Group (TCG) in the **TPM 2.0
Library Specification** (Parts 1–4: architecture, structures, commands,
supporting routines), published in ISO/IEC 11889. Platform-specific
documents (PC Client Platform TPM Profile, PC Client Firmware Profile)
define which algorithms, PCR counts and interfaces a PC must provide.
TPM 1.2 (SHA-1 only, RSA only, single hierarchy) is obsolete and not covered.

| Variant | Where | Interface to CPU | Notes |
|---|---|---|---|
| Discrete TPM (dTPM) | Separate chip (Infineon SLB 9670/9672, Nuvoton NPCT75x, STMicro ST33) | LPC or SPI (`tpm_tis`, `tpm_tis_spi`), sometimes I2C | Certified chips (CC EAL4+, FIPS 140); bus can be sniffed |
| Firmware TPM (fTPM) | Runs in CPU security processor: Intel PTT (CSME), AMD fTPM (PSP) | ACPI CRB (`tpm_crb`) | No external bus; shares fate with CSME/PSP firmware |
| Microsoft Pluton | Security processor integrated in some AMD/Qualcomm/Intel SoCs | CRB variant (Linux support added in recent kernels — verify) | Firmware updated via Windows Update on many platforms |
| Virtual TPM (vTPM) | QEMU/KVM with `swtpm`, Hyper-V, cloud vTPMs (AWS NitroTPM, GCP Shielded VM, Azure Trusted Launch) | Emulated CRB/TIS | Trust = trust in the hypervisor |
| Software simulator | `swtpm`, Microsoft/IBM reference simulator (`tpm_server`) | TCP socket (TCTI `swtpm`, `mssim`) | Testing only |

Check what you have:

```bash
ls -l /dev/tpm*                                  # /dev/tpm0 and /dev/tpmrm0
cat /sys/class/tpm/tpm0/tpm_version_major        # 2
dmesg | grep -i tpm                              # driver: tpm_crb / tpm_tis
tpm2_getcap properties-fixed | grep -A1 -E 'MANUFACTURER|FIRMWARE_VERSION|FAMILY'
systemd-analyze has-tpm2                         # systemd 254+ summary
```

`TPM2_PT_MANUFACTURER` returns a 4-character vendor code (`IFX`, `NTC`,
`STM`, `INTC`, `AMD`, `MSFT` for Pluton/vTPM).

## Kernel interface

| Device | Purpose |
|---|---|
| `/dev/tpm0` | Raw character device. **One open at a time.** The caller must manage TPM object slots (transient handles) itself |
| `/dev/tpmrm0` | In-kernel **resource manager** (Linux 4.12+): each open file gets a virtual view; transient objects and sessions are swapped in and out (context save/load) and flushed on close |
| `/sys/class/tpm/tpm0/` | Version, PCR values (`pcr-sha256/N` on recent kernels), PPI (physical presence) interface |
| `/sys/kernel/security/tpm0/binary_bios_measurements` | TCG event log from firmware (measured boot) |
| `/sys/kernel/security/ima/` | IMA measurement list (PCR 10) |

Always use `/dev/tpmrm0` from applications. The `tss` group owns the
devices through udev rules shipped by tpm2-tss (roughly
`KERNEL=="tpmrm[0-9]*", TAG+="systemd", MODE="0660", GROUP="tss"`); add a
user to `tss` to grant TPM access — this grants access to **all** TPM
operations that are not protected by an authorization value.

Kernel features using the TPM directly:

* **hwrng**: `tpm-rng` feeds `/dev/hwrng` and the entropy pool.
* **Trusted keys** (`keyctl add trusted kmk "new 32" @u`): kernel keyring
  keys sealed by the TPM, usable by `encrypted` keys, EVM, dm-crypt.
* **IMA** (Integrity Measurement Architecture): measures executed files into
  PCR 10; with EVM/appraisal, enforces signatures.
* **TPM bus HMAC/encryption** (`CONFIG_TCG_TPM2_HMAC`, Linux 6.10+ — verify):
  the kernel uses salted sessions to protect its own TPM traffic against
  interposers on the bus.

## The TSS software stack

![TPM 2.0 software stack on Linux](diagrams/22-tpm-stack.svg)

| Layer | Package | Role |
|---|---|---|
| TCTI (TPM Command Transmission Interface) | `libtss2-tcti-*` | Transport: `device`, `tabrmd`, `mssim`, `swtpm`, `spi-helper`, `cmd` |
| SAPI | `libtss2-sys` | 1:1 marshalling of TPM2 commands |
| ESAPI | `libtss2-esys` | Sessions, HMAC calculation, parameter encryption, object metadata |
| FAPI | `libtss2-fapi` | High-level, path-based keys (`/HS/SRK/mykey`), JSON policies, profiles |
| Resource manager | kernel `/dev/tpmrm0` or `tpm2-abrmd` | Virtualizes object slots between processes |
| Tools | `tpm2-tools` | CLI for almost every TPM command (`tpm2_*` or `tpm2 <cmd>`) |
| PKCS#11 | `tpm2-pkcs11` | Cryptoki module backed by the TPM |
| OpenSSL 3 | `tpm2-openssl` | Provider `tpm2` (replaces the legacy `tpm2-tss-engine`) |

**tpm2-abrmd** (Access Broker and Resource Manager Daemon) is a D-Bus
userspace resource manager that predates `/dev/tpmrm0`. It is no longer
required on modern kernels; keep it only if a legacy tool insists on the
`tabrmd` TCTI.

Selecting the TCTI:

```bash
export TPM2TOOLS_TCTI="device:/dev/tpmrm0"        # tpm2-tools
export TSS2_FAPICONF=/etc/tpm2-tss/fapi-config.json
tpm2_getrandom --hex 16 -T device:/dev/tpmrm0
# Software TPM for experiments
swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm \
  --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear &
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
```

## Core concepts

### Hierarchies and seeds

A TPM 2.0 has four hierarchies, each rooted in a **primary seed** from which
primary keys are deterministically derived (same template = same key):

| Hierarchy | Handle | Controlled by | Seed lifetime | Typical use |
|---|---|---|---|---|
| Platform | `TPM_RH_PLATFORM` (0x4000000C) | Firmware | Changes on firmware decision | Firmware use only |
| Storage / owner | `TPM_RH_OWNER` (0x40000001) | Platform owner (OS) | Changes on `TPM2_Clear` | SRK, sealed secrets, application keys |
| Endorsement | `TPM_RH_ENDORSEMENT` (0x4000000B) | Privacy administrator | Lifetime of the TPM | EK, identity, attestation |
| Null | `TPM_RH_NULL` (0x40000007) | Anyone | Changes every reboot | Ephemeral keys |

The **lockout** authorization (`TPM_RH_LOCKOUT`) controls the
dictionary-attack logic and `TPM2_Clear`.

> **Warning.** `tpm2_clear` (or "Clear TPM" in the firmware setup) changes
> the storage primary seed: **every key and sealed secret derived from the
> owner hierarchy becomes unusable**, including LUKS TPM2 keyslots,
> tpm2-pkcs11 tokens and systemd credentials. Have recovery keys first.

### Keys

| Key | Purpose |
|---|---|
| **EK** (Endorsement Key) | Unique per TPM, RSA 2048 or ECC P-256, restricted decryption key; the manufacturer's **EK certificate** in NV (RSA at NV index 0x01C00002, ECC at 0x01C0000A) proves the TPM is genuine |
| **SRK** (Storage Root Key) | Primary storage key in the owner hierarchy; by TCG convention persisted at handle **0x81000001**; parent of application keys and sealed objects |
| **AK** (Attestation Key, formerly AIK) | Restricted signing key used to sign quotes of PCR values; tied to the EK through credential activation (`TPM2_ActivateCredential`) |
| Application keys | Children of the SRK: signing (RSA, ECDSA, ECDAA), decryption, HMAC, sealed data (keyedhash) |

Child keys are not stored inside the TPM: `TPM2_Create` returns a public
part and a private part **encrypted by the parent** (`key.pub`, `key.priv`).
The blob can live on disk; it is useless on another TPM. Only a few objects
are made **persistent** (`TPM2_EvictControl` into 0x81xxxxxx handles) because
NV space is small.

Key attributes control usage: `fixedTPM` / `fixedParent` (non-duplicable),
`sensitiveDataOrigin` (generated in the TPM), `userWithAuth` (password/HMAC
allowed), `adminWithPolicy`, `restricted`, `sign`, `decrypt`, `noDA`.

### PCRs

**Platform Configuration Registers** are hash accumulators. They cannot be
written, only **extended**: `PCR_new = H(PCR_old || measurement)`. They reset
only at power-on (static PCRs 0–15) or by explicit reset for debug/locality
PCRs (16, 23). A TPM typically has 24 PCRs per bank and several banks
(SHA-1, SHA-256, sometimes SHA-384); systemd and modern tools use the
**SHA-256** bank.

Conventional allocation on Linux UEFI systems (TCG PC Client firmware profile
for 0–7; the UAPI group's "Linux TPM PCR Registry" for the rest):

| PCR | Measured by | Content |
|---|---|---|
| 0 | Firmware | Core firmware code (changes with BIOS updates) |
| 1 | Firmware | Firmware configuration, CPU microcode, platform settings |
| 2 | Firmware | Option ROM code (GPU, NIC) |
| 3 | Firmware | Option ROM configuration |
| 4 | Firmware / boot loader | Boot loader and subsequent EFI images (shim, GRUB, kernel EFI stub) |
| 5 | Firmware | GPT/partition table, boot variables |
| 6 | Firmware | Manufacturer specific (resume from S4/S5 events) |
| 7 | Firmware, shim | **Secure Boot state**: PK, KEK, db, dbx, and the certificates that authorized each image |
| 8 | GRUB | GRUB commands, kernel command line |
| 9 | GRUB, Linux EFI stub | Files read by GRUB; initrd loaded by the kernel EFI stub |
| 10 | Kernel | IMA measurement list |
| 11 | systemd-stub, systemd-pcrphase | **UKI** sections (`.linux`, `.osrel`, `.cmdline`, `.initrd`, ...) and boot phase words |
| 12 | systemd-stub | Overridden kernel command line, credentials, confexts |
| 13 | systemd-stub | System extension images (sysexts) |
| 14 | shim | MOK list, MokListX (shim's own Secure Boot keys) |
| 15 | systemd | machine-id, root/`/var` file system identity (systemd-pcrfs), optionally volume keys (`tpm2-measure-pcr=yes`) |
| 16 | — | Debug, resettable |
| 23 | — | Application, resettable |

![Measured boot sequence and PCR extends](diagrams/22-measured-boot.svg)

Reading and replaying measurements:

```bash
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,11
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements | less
systemd-analyze pcrs                     # systemd 254+: named PCR view
sudo systemd-pcrlock log                 # event log annotated by component
```

**Measured boot vs Secure Boot**:

| | Secure Boot | Measured boot |
|---|---|---|
| Mechanism | Firmware verifies signatures before executing images | Each stage hashes the next into PCRs |
| Effect | Unsigned code does not run | Anything runs, but the TPM state reflects it |
| Enforcement point | Boot time | Later: unseal policies, remote attestation |
| Linux pieces | shim, MOK, signed kernels/UKIs, `sbctl`, `mokutil` | Firmware event log, systemd-stub, IMA, Keylime |

They complement each other: PCR 7 records *which* Secure Boot keys were
trusted, so sealing to PCR 7 means "unseal only if the same Secure Boot
policy is in force".

### NV indices

Non-volatile storage indices (handles 0x01xxxxxx) hold EK certificates,
counters, bit fields, extend-only indices (used by `systemd-pcrlock`) and
small secrets, with their own authorization policies:

```bash
tpm2_getcap handles-nv-index
tpm2_nvreadpublic
tpm2_nvread 0x01C0000A -C o | openssl x509 -inform DER -noout -text   # ECC EK cert
```

### Authorization and policies

Every object has an **authValue** (password/HMAC secret) and/or an
**authPolicy** (digest of an enhanced-authorization policy). Policies are
built by executing policy commands in a session and comparing the resulting
digest with the object's `authPolicy`:

| Policy command | Condition |
|---|---|
| `TPM2_PolicyPCR` | Selected PCRs equal given values |
| `TPM2_PolicyAuthValue` / `PolicyPassword` | Also require the object's authValue (PIN) |
| `TPM2_PolicySigned` | A signature from an external key (e.g. a smart card) over a nonce |
| `TPM2_PolicyAuthorize` | Any policy **signed** by a given key — enables updateable PCR policies |
| `TPM2_PolicyNV` | NV index content satisfies a comparison |
| `TPM2_PolicyAuthorizeNV` | Policy digest stored in an NV index (used by systemd-pcrlock) |
| `TPM2_PolicyOR` | One of up to eight branches |
| `TPM2_PolicyCounterTimer`, `PolicyLocality`, `PolicyCommandCode` | Time, locality, command restrictions |

`PolicyAuthorize` is the key to fragility: instead of sealing to raw PCR
values that change with every kernel update, the secret is sealed to "any PCR
policy signed by the OS vendor's key", and each new UKI ships a signed
expected-PCR-11 value.

### Dictionary-attack protection

Failed authorizations on objects without `noDA` increment a counter. Beyond
`maxTries` the TPM enters **lockout** for `recoveryTime` seconds per failure,
or until `lockoutRecovery` elapses / the lockout authorization resets it.
Defaults vary by vendor.

```bash
tpm2_getcap properties-variable | grep -E 'LOCKOUT|INLOCKOUT'
sudo tpm2_dictionarylockout --setup-parameters --max-tries=32 \
     --recovery-time=600 --lockout-recovery-time=86400
sudo tpm2_dictionarylockout --clear-lockout          # needs lockout auth
```

## Hands-on with tpm2-tools

### Random numbers, hashing, capabilities

```bash
tpm2_getrandom --hex 32
tpm2_getcap algorithms | grep -E '^[a-z]'
tpm2_getcap ecc-curves
tpm2_getcap handles-persistent
echo -n hello | tpm2_hash -g sha256 --hex
```

### Creating a primary and a signing key

```bash
tpm2_createprimary -C o -g sha256 -G ecc256 -c primary.ctx
tpm2_create -C primary.ctx -G ecc256:ecdsa-sha256 -u sig.pub -r sig.priv \
            -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign' -p 'keyPIN'
tpm2_load -C primary.ctx -u sig.pub -r sig.priv -c sig.ctx
echo 'release 1.0' > msg.txt
tpm2_sign -c sig.ctx -p 'keyPIN' -g sha256 -f plain -o msg.sig msg.txt
tpm2_readpublic -c sig.ctx -f pem -o sig.pem
openssl dgst -sha256 -verify sig.pem -signature msg.sig msg.txt   # Verified OK
# Persist (optional) and free
tpm2_evictcontrol -C o -c sig.ctx 0x81010002
tpm2_flushcontext -t
```

### Sealing a secret to PCRs

![Sealing and unsealing with a PCR policy](diagrams/22-seal-unseal.svg)

```bash
tpm2_createprimary -C o -G ecc256 -c primary.ctx
tpm2_pcrread -o pcr.bin sha256:0,7
tpm2_createpolicy --policy-pcr -l sha256:0,7 -f pcr.bin -L pcr.policy
head -c 32 /dev/urandom > secret.bin
tpm2_create -C primary.ctx -L pcr.policy -i secret.bin \
            -u seal.pub -r seal.priv \
            -a 'fixedtpm|fixedparent|noda|adminwithpolicy'
shred -u secret.bin

# Later (same TPM, same PCR 0 and 7 values)
tpm2_load -C primary.ctx -u seal.pub -r seal.priv -c seal.ctx
tpm2_unseal -c seal.ctx -p pcr:sha256:0,7 > secret.bin
```

Add a PIN by combining `PolicyPCR` with `PolicyAuthValue` (build the policy
in a trial session with `tpm2_startauthsession`, `tpm2_policypcr`,
`tpm2_policyauthvalue`, then pass `-p` at creation). The unsealed secret
transits from the TPM to the caller; use an encrypted (salted) session
(`tpm2_startauthsession --hmac-session -c primary.ctx`, passed with
`-S`) to protect it on the bus of a discrete TPM.

### Quotes and remote attestation

```bash
tpm2_createek -c ek.ctx -G ecc -u ek.pub
tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -u ak.pub -n ak.name
tpm2_quote -c ak.ctx -l sha256:0,1,2,3,4,5,6,7 -q $(openssl rand -hex 16) \
           -m quote.msg -s quote.sig -o quote.pcrs -g sha256
tpm2_checkquote -u ak.pub -m quote.msg -s quote.sig -f quote.pcrs -g sha256 -q <nonce>
```

A verifier checks that the AK belongs to a genuine TPM (EK certificate +
credential activation), that the quote is fresh (nonce), and that the event
log replays to the quoted PCRs. **Keylime** (CNCF) automates this for fleets,
including IMA runtime integrity.

## tpm2-pkcs11: the TPM as a PKCS#11 token

tpm2-pkcs11 exposes TPM keys through Cryptoki (chapter 11), so every
PKCS#11-aware application — OpenSSH, OpenSSL providers, p11-kit, Firefox/NSS,
OpenVPN, strongSwan, wpa_supplicant — can use a non-exportable machine key.
Metadata (wrapped key blobs, PIN-wrapped auth values) lives in a SQLite
store: `~/.tpm2_pkcs11/tpm2_pkcs11.sqlite3` by default, or the directory in
`TPM2_PKCS11_STORE`.

```bash
sudo apt install libtpm2-pkcs11-1 libtpm2-pkcs11-tools   # Debian/Ubuntu
# sudo dnf install tpm2-pkcs11 tpm2-pkcs11-tools          # Fedora/RHEL
tpm2_ptool init                                        # creates primary object, pid 1
tpm2_ptool addtoken --pid=1 --label=machine --sopin=SO-secret --userpin=123456
tpm2_ptool addkey --label=machine --userpin=123456 --algorithm=ecc256 --key-label=ssh
MOD=/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so
pkcs11-tool --module "$MOD" -L
pkcs11-tool --module "$MOD" -O --login --pin 123456

# SSH with a TPM-bound key
ssh-keygen -D "$MOD"                       # prints the public key
ssh -I "$MOD" admin@server                 # or PKCS11Provider in ~/.ssh/config
```

| Aspect | Note |
|---|---|
| PIN | Token PIN wraps the auth value of keys in the store; TPM dictionary-attack protection applies to the object auth |
| Backup | The store is useless on another TPM; losing the store file loses the keys (back it up, it contains only wrapped blobs) |
| Algorithms | RSA 2048 (3072 if the TPM supports it), ECC P-256 (P-384 if supported); no Ed25519 in TPM 2.0 |
| Speed | Tens of milliseconds per signature on dTPMs |
| Certificates | Import with `tpm2_ptool addcert` or `pkcs11-tool --write-object` |

**ssh-tpm-agent** is a dedicated alternative: an SSH agent that creates and
uses TPM-sealed keys directly (no PKCS#11), optionally with a PIN, and can
also act as a host key backend for sshd (verify current features).

## tpm2-openssl: the OpenSSL 3 provider

```bash
openssl list -providers -provider tpm2
# Generate a key inside the TPM; the PEM holds a "TSS2 PRIVATE KEY" blob
openssl genpkey -provider tpm2 -algorithm EC -pkeyopt group:P-256 -out host.tss.pem
openssl req -provider tpm2 -provider default -new -key host.tss.pem \
        -subj '/CN=host01.corp.example' -out host01.csr
openssl pkey -provider tpm2 -provider default -in host.tss.pem -pubout -out host.pub.pem
# Persistent keys can be addressed by handle
openssl pkeyutl -provider tpm2 -provider default -sign -inkey handle:0x81010002 \
        -in digest.bin -out sig.bin
# TLS client with a TPM key
openssl s_client -provider tpm2 -provider default -connect mtls.corp.example:443 \
        -cert host01.pem -key host.tss.pem
```

`TSS2 PRIVATE KEY` PEM files are the de facto interchange format (also used
by the kernel's asymmetric TPM keys, GnuTLS and the legacy
`tpm2-tss-engine`). They are useless without the originating TPM. Use
`-provider tpm2 -provider default` together: the TPM provider implements
key operations, the default provider handles everything else.

## systemd and the TPM

### systemd-cryptenroll

Covered in chapter 19. Summary of TPM-related flags:

```bash
sudo systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 --tpm2-with-pin=yes /dev/nvme0n1p3
sudo systemd-cryptenroll --tpm2-device=auto \
     --tpm2-public-key=/etc/systemd/tpm2-pcr-public-key.pem \
     --tpm2-public-key-pcrs=11 /dev/nvme0n1p3        # signed PCR policy (UKI)
sudo systemd-cryptenroll --tpm2-device=auto --tpm2-pcrlock=/var/lib/systemd/pcrlock.json /dev/nvme0n1p3
```

Signed policies require a **UKI** built with `ukify` (or `systemd-measure`)
and a PCR signing key pair: the build signs the expected PCR 11 values for
each boot phase and stores them in the UKI's `.pcrsig` section; systemd-stub
passes them to the initrd as `tpm2-pcr-signature.json`.

```bash
ukify build --linux=/boot/vmlinuz --initrd=/boot/initrd.img \
  --cmdline='root=UUID=... rw quiet' \
  --pcr-private-key=/etc/kernel/pcr-private.pem \
  --pcr-public-key=/etc/kernel/pcr-public.pem \
  --phases='enter-initrd' --output=/efi/EFI/Linux/linux.efi
```

### systemd-pcrlock

`systemd-pcrlock` (systemd 255+, initially marked experimental) predicts the
set of PCR values the next boots will produce, from component descriptions
(`.pcrlock` files: firmware code, Secure Boot policy, boot loader, UKI,
machine-id...), and writes a policy that accepts all valid combinations
into a TPM **NV index** (`PolicyAuthorizeNV`). LUKS keyslots bound with
`--tpm2-pcrlock=` then survive updates as long as the policy is re-made
before reboot.

```bash
sudo systemd-pcrlock                         # show the current analysis
sudo systemd-pcrlock lock-firmware-code
sudo systemd-pcrlock lock-firmware-config
sudo systemd-pcrlock lock-secureboot-policy
sudo systemd-pcrlock lock-secureboot-authority
sudo systemd-pcrlock lock-uki /efi/EFI/Linux/linux.efi
sudo systemd-pcrlock make-policy             # writes NV index + /var/lib/systemd/pcrlock.json
```

Check `man systemd-pcrlock` for the installed version: commands and
component names have evolved since 255.

### systemd-creds

Encrypted service credentials bound to the TPM (and optionally the host
key in `/var/lib/systemd/credential.secret`):

```bash
echo -n 's3cr3t-db-password' | sudo systemd-creds encrypt --with-key=tpm2 \
     --name=dbpass - /etc/credstore.encrypted/dbpass
# --with-key=host+tpm2 binds to both; --tpm2-pcrs=7 adds a PCR policy
```

```ini
# /etc/systemd/system/app.service.d/creds.conf
[Service]
LoadCredentialEncrypted=dbpass:/etc/credstore.encrypted/dbpass
# The app reads the clear value from the file under the CREDENTIALS_DIRECTORY path
```

The decrypted credential appears only in the service's private,
non-swappable credentials directory. This is the cleanest way to keep
service secrets (database passwords, WireGuard keys, API tokens) off disk
in clear text on a TPM-equipped server.

## Clevis with the TPM

Clevis (chapter 19) binds LUKS volumes and arbitrary data to "pins":

```bash
sudo clevis luks bind -d /dev/sda3 tpm2 '{"pcr_bank":"sha256","pcr_ids":"7"}'
echo 'secret' | clevis encrypt tpm2 '{}' > secret.jwe
clevis decrypt < secret.jwe
# Network + TPM: both required
sudo clevis luks bind -d /dev/sda3 sss \
  '{"t":2,"pins":{"tpm2":{"pcr_ids":"7"},"tang":[{"url":"http://tang.lan"}]}}'
```

Clevis stores its metadata in a LUKS2 token (`clevis` type, JWE) and unlocks
in the initramfs via `clevis-dracut` / `clevis-initramfs` (Debian). It is the
standard RHEL "Network-Bound Disk Encryption" (NBDE) solution.

## Security considerations and known attacks

| Issue | Scope | Lesson |
|---|---|---|
| **Bus sniffing** of dTPM traffic (LPC/SPI) to capture unsealed BitLocker/LUKS secrets (public demonstrations since 2019) | Discrete TPMs | Use PIN + encrypted sessions; prefer fTPM or kernel bus protection |
| **TPM-Fail** (2019): timing leakage of ECDSA nonces, CVE-2019-11090 (Intel PTT) and CVE-2019-16863 (STMicro ST33) | Specific firmware versions | Update TPM firmware |
| **ROCA** (CVE-2017-15361): weak RSA key generation in Infineon library | Infineon TPMs and smart cards of that era | Regenerate RSA keys after firmware update |
| **CVE-2023-1017 / CVE-2023-1018**: out-of-bounds write/read in TPM 2.0 reference code parameter decryption | Many implementations derived from the reference code | Firmware updates |
| **faulTPM** (2023): voltage fault injection on AMD PSP extracting fTPM state | AMD fTPM, physical access | fTPM is not tamper-resistant; add a PIN that is not stored in the TPM state alone |
| Reset attacks / PCR forgery via LPC reset or unmeasured code | Older platforms | Rely on PCR 7 + Secure Boot, keep firmware updated |
| Root on the running system | All | TPM keys are usable (not extractable) by root; non-exportability limits theft, not abuse |

Design rules:

* A TPM is **not an anti-tamper HSM**. Discrete TPMs are certified against
  moderate physical attacks (CC EAL4+ with AVA_VAN.4 for some chips — verify
  per product), fTPMs share the security of the CPU's management engine.
* Sealing without a PIN protects against *disk removal* and *boot-chain
  modification*, not against the thief who boots the whole laptop.
* PCR policies must be planned with update processes: firmware, Secure Boot
  DBX, kernel and initrd updates all move PCRs. Use signed policies or
  pcrlock rather than raw PCR 0/2/4 binding.
* Keep the event log: without it, a changed PCR is a mystery.

## TPM vs security key

| Criterion | TPM 2.0 | Security key (YubiKey, Nitrokey, SoloKey) |
|---|---|---|
| Bound to | The motherboard | The person carrying it |
| Proves | Machine identity and boot state | User possession (+ PIN/biometric = user verification) |
| Removable / portable | No | Yes; works on any machine |
| Presence check | None (no button) | Touch, PIN, biometric |
| Boot-state awareness | Yes (PCRs, quotes) | No |
| Unattended use | Yes (servers, boot unlock) | No by design |
| Algorithms | RSA, ECC NIST P-256/P-384, HMAC, AES (varies) | ECC P-256/P-384, Ed25519 (FIDO2/OpenPGP), RSA (PIV/OpenPGP) |
| Standards for apps | TSS, PKCS#11 (tpm2-pkcs11), OpenSSL provider | FIDO2/WebAuthn, PIV, OpenPGP card, OTP, PKCS#11 |
| Phishing-resistant web login | Platform authenticators (Windows Hello, some Linux passkey managers) via TPM, indirectly | Native (FIDO2) |
| Backup | Not possible (keys bound); duplication only with special policies | Enroll a second key |
| Typical Linux uses | LUKS unlock, systemd-creds, device certs for 802.1X/mTLS, IMA, attestation | sudo/login (pam_u2f), SSH, Git signing, GPG, VPN, web logins |
| Cost | Included in the platform | Tens of euros/dollars per key |

The strongest designs combine both: the TPM vouches for the machine (device
certificate, boot integrity, disk unlock), the security key vouches for the
user (login, privileged operations, signatures). For example, 802.1X with a
TPM-held machine certificate at boot (chapter 20), then user SSH and sudo
with a FIDO2 key.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `/dev/tpm0` missing | TPM disabled in firmware, or driver not loaded | Enable "Security Device Support"/PTT/fTPM in setup; `modprobe tpm_crb` / `tpm_tis` |
| `ERROR: Could not open device` | Permissions | Add user to `tss`; check udev rules |
| `TPM_RC_LOCKOUT` | Dictionary-attack lockout | Wait `recoveryTime`, or clear with lockout auth |
| `TPM_RC_POLICY_FAIL` on unseal | PCR values changed | Compare `tpm2_pcrread` with expected; re-seal; read event log |
| `TPM_RC_OBJECT_MEMORY` | Too many transient objects (raw `/dev/tpm0`) | Use `/dev/tpmrm0`; `tpm2_flushcontext -t` |
| `TPM_RC_HIERARCHY` / auth failures on owner | Owner auth set by another tool (e.g. Windows) | Know the owner password or clear the TPM (destroys keys) |
| tpm2-pkcs11 token missing | Wrong store path (`TPM2_PKCS11_STORE`) or different user | Check store location and permissions |
| AMD fTPM stutter (older firmware) | Known firmware issue with fTPM-backed hwrng | Update AGESA/BIOS (kernel also stopped using AMD fTPM RNG on affected versions) |

## Sources

1. Trusted Computing Group, "TPM 2.0 Library Specification", https://trustedcomputinggroup.org/resource/tpm-library-specification/ — consulted 2026-12-21.
2. Trusted Computing Group, "TCG PC Client Platform Firmware Profile Specification", https://trustedcomputinggroup.org/resource/pc-client-specific-platform-firmware-profile-specification/ — consulted 2026-12-21.
3. UAPI Group, "Linux TPM PCR Registry", https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/ — consulted 2026-12-21.
4. tpm2-software project (tpm2-tss, tpm2-tools, tpm2-abrmd, tpm2-pkcs11, tpm2-openssl), https://tpm2-software.github.io/ — consulted 2026-12-21.
5. Linux kernel documentation, "TPM" and "Trusted and Encrypted Keys", https://docs.kernel.org/security/tpm/index.html — consulted 2026-12-21.
6. systemd-cryptenroll(1), systemd-pcrlock(8), systemd-creds(1), ukify(1), systemd project, https://www.freedesktop.org/software/systemd/man/latest/ — consulted 2026-12-21.
7. Lennart Poettering, "Brave New Trusted Boot World", https://0pointer.net/blog/brave-new-trusted-boot-world.html — consulted 2026-12-21.
8. Clevis, https://github.com/latchset/clevis — consulted 2026-12-21.
9. Keylime, https://keylime.dev/ — consulted 2026-12-21.
10. Moghimi et al., "TPM-FAIL: TPM meets Timing and Lattice Attacks", USENIX Security 2020, https://tpm.fail/ — consulted 2026-12-21.
11. Nemec et al., "The Return of Coppersmith's Attack" (ROCA), ACM CCS 2017, https://crocs.fi.muni.cz/public/papers/rsa_ccs17 — consulted 2026-12-21.
12. CERT/CC VU#782720, TPM 2.0 reference library vulnerabilities (CVE-2023-1017, CVE-2023-1018), https://kb.cert.org/vuls/id/782720 — consulted 2026-12-21.
13. Jacob, Werling, Buhren, Seifert, "faulTPM: Exposing AMD fTPMs' Deepest Secrets", IEEE EuroS&P 2023, https://arxiv.org/abs/2304.14717 — consulted 2026-12-21.
14. swtpm, https://github.com/stefanberger/swtpm — consulted 2026-12-21.
15. ssh-tpm-agent, https://github.com/Foxboron/ssh-tpm-agent — consulted 2026-12-21.
