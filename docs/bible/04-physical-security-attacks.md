# Physical Security and Attacks

A cryptographic device is only useful if its keys remain secret while an
adversary holds, measures, perturbs or even dissects it. This chapter
classifies the attacks that have been demonstrated against smart cards,
security keys, TPMs, enclaves and HSMs; explains the countermeasures that
chip and module designers apply; maps them to the FIPS 140-3 physical
security levels; and analyzes the real incidents that every engineer
deploying YubiKeys, TPMs or HSMs should know.

## A classification of physical attacks

Attacks are classified along two axes:

* **Passive vs active**: a passive attacker only *observes* (power, timing,
  electromagnetic emanation); an active attacker *perturbs* the device
  (faults) or modifies it.
* **Non-invasive, semi-invasive, invasive** (Skorobogatov's classification):
  non-invasive attacks leave the package intact; semi-invasive attacks remove
  the package but do not make electrical contact with the die (optical and
  laser attacks through the backside); invasive attacks contact or modify the
  circuit (microprobing, focused ion beam edits).

| Class | Passive | Active |
|---|---|---|
| Non-invasive | Timing, power (SPA/DPA/CPA), EM (far field), acoustic, cache/micro-architectural | Voltage glitch, clock glitch, temperature, EMFI (sometimes considered semi-invasive), software-induced faults (Rowhammer, Plundervolt) |
| Semi-invasive | Near-field EM on decapsulated die, photonic emission | Laser fault injection, UV erasure of fuses, body-bias injection (BBI) |
| Invasive | Microprobing of buses, imaging of ROM/NVM | FIB circuit edit, reconnection of test fuses, shield bypass |

The **attack potential** concept used by Common Criteria (chapter 8) scores
an attack by elapsed time, expertise, knowledge of the target, window of
opportunity and equipment. A rating of **AVA_VAN.5 ("high attack
potential")** means the device resists attackers scoring at least 25 points
on this scale (the JIL "Application of Attack Potential to Smartcards"
document provides the tables).

## Side-channel attacks

### Timing attacks

Paul Kocher showed in 1996 that the execution time of modular exponentiation
leaks the exponent bits when the implementation branches on them. Timing
leaks remain the most common side channel because they can be exploited
remotely:

* **Non-constant-time modular inversion** or scalar multiplication leaks
  the bit length of ECDSA nonces (Minerva, TPM-Fail).
* **Padding oracles** (Bleichenbacher 1998 against PKCS#1 v1.5; Vaudenay 2002
  against CBC padding) are timing or error-message side channels at protocol
  level; Bardou et al. (CRYPTO 2012, "Efficient padding oracle attacks on
  cryptographic hardware") applied them to PKCS#11 `C_UnwrapKey` on commercial
  tokens and smart cards, recovering wrapped keys in minutes.
* **PIN comparison**: a `memcmp` that returns at the first differing byte
  leaks the PIN byte by byte; constant-time comparison and decrementing the
  retry counter *before* comparison are mandatory.

### Simple and differential power analysis

Kocher, Jaffe and Jun (CRYPTO 1999) introduced **Simple Power Analysis**
(SPA) and **Differential Power Analysis** (DPA).

* **SPA** reads the secret from one or a few traces: a square-and-multiply
  RSA implementation shows distinct patterns for squaring and multiplication.
* **DPA** uses many traces and statistics. For AES, the attacker predicts an
  intermediate value such as `SBox(p XOR k)` for each key byte hypothesis
  `k`, partitions traces by a predicted bit, and looks for a difference of
  means peak at the right hypothesis.
* **CPA** (Correlation Power Analysis, Brier, Clavier, Olivier, 2004) uses a
  leakage model, typically the **Hamming weight** of the intermediate value,
  and Pearson correlation:

```text
rho(k, t) = corr( HW(SBox(p_i XOR k)) , T_i[t] )   over traces i = 1..N
```

The correct key byte maximizes `|rho|`. The number of traces needed scales
roughly as `N ≈ c / rho^2`, so a countermeasure that divides the correlation
by 10 multiplies the trace count by 100.

* **Template attacks** (Chari, Rao, Rohatgi, 2002) profile an identical
  device first (multivariate Gaussian templates), then recover keys from very
  few traces of the target. Modern deep-learning side-channel analysis (since
  about 2016) is a generalization of profiling attacks and defeats
  misaligned traces and some masking orders.

A minimal CPA on a simulated unprotected AES first round shows the principle:

```python
import numpy as np

SBOX = np.array(AES_SBOX, dtype=np.uint8)     # AES_SBOX: the 256-entry S-box
HW = np.array([bin(x).count("1") for x in range(256)])

def cpa_byte(plaintexts, traces, byte_index):
    """plaintexts: (N,16) uint8, traces: (N,T) float. Returns best key byte."""
    t_centered = traces - traces.mean(axis=0)
    t_norm = np.sqrt((t_centered ** 2).sum(axis=0))
    best = (0, -1.0)
    for k in range(256):
        h = HW[SBOX[plaintexts[:, byte_index] ^ k]].astype(float)
        h -= h.mean()
        rho = (h @ t_centered) / (np.sqrt((h ** 2).sum()) * t_norm)
        peak = np.abs(rho).max()
        if peak > best[1]:
            best = (k, peak)
    return best
```

### Electromagnetic analysis

EM probes (small loop or near-field probes positioned over the die) capture
**localized** leakage of a single block (for example the public-key
coprocessor) with a better signal-to-noise ratio than global power
measurement. EM analysis is the technique used in both NinjaLab attacks on
FIDO keys (Titan 2021, EUCLEAK 2024). It usually requires removing the
plastic casing of the token, but not the chip package.

### Micro-architectural and cache side channels

On shared processors (TEEs, fTPMs, cloud HSM hosts), attackers use cache
timing (Flush+Reload, Prime+Probe), branch predictors (Spectre variants),
transient execution (Meltdown, Foreshadow, ZombieLoad, ÆPIC Leak) and
frequency scaling (Hertzbleed, 2022). These attacks are *remote* in the sense
that they need only co-located code, which is why TEEs rank below SEs in the
assurance ladder of chapter 2.

## Fault injection attacks

Fault attacks make the device compute incorrectly and exploit the wrong
result or skipped instruction.

### Fault models and exploitation

| Fault model | Example exploitation |
|---|---|
| Instruction skip | Skip the PIN retry counter decrement or the signature check of firmware |
| Bit flip / set / reset in a register | Corrupt an RSA-CRT half, a loop counter, an AES round state |
| Data corruption in NVM read | Read a lock bit as "unlocked" (STM32 RDP downgrade, Trezor/Kraken 2019) |
| Round reduction | Reduce AES to one round, then solve for the key |

**The Bellcore attack** (Boneh, DeMillo, Lipton, 1997) is the canonical
example. RSA with CRT computes `s_p = m^d mod p` and `s_q = m^d mod q` then
recombines. If one half is faulty, producing `s'`, then:

```text
gcd( s'^e - m mod N , N ) = q     (if the fault hit s_p)
```

A single faulty signature factors the modulus. Countermeasures: verify the
signature with the public exponent before releasing it (Shamir's trick or a
full verification), infective computation.

**Differential Fault Analysis** of AES (Piret–Quisquater 2003) recovers the
key from two faulty ciphertexts with a fault in the 8th round state.

### Injection techniques

| Technique | Principle | Cost / skill | Notes |
|---|---|---|---|
| Voltage glitching | Short dips or spikes on VCC (crowbar MOSFET, ChipWhisperer) | Hundreds of EUR | Defeats unprotected MCUs (STM32, nRF52, LPC); used against many hardware wallets |
| Clock glitching | Shortened clock cycle on an external clock | Low | Ineffective on chips with internal oscillators (most SEs) |
| Electromagnetic fault injection (EMFI) | Pulsed magnetic field near the die (ChipSHOUTER) | Thousands of EUR | No decapsulation needed; local effect |
| Laser fault injection | Focused laser pulse (near-infrared through the backside) flips individual cells | Tens to hundreds of kEUR | Precise in space and time; the reference threat for EAL6+ SEs |
| Body-bias injection (BBI) | Voltage pulse applied to the substrate through the backside | Thousands of EUR | Intermediate precision |
| Temperature | Operate outside spec; cold-boot of DRAM | Low | Halderman et al. 2008 cold boot attack on DRAM keys |
| Software-induced | Rowhammer (DRAM), Plundervolt (CPU undervolting via MSR), CLKSCREW (DVFS on ARM) | Software only | Relevant to TEEs and fTPMs, not to SEs |

## Invasive attacks

* **Decapsulation**: fuming nitric acid (front side) or mechanical
  polishing (backside) exposes the die.
* **Imaging and reverse engineering**: delayering, scanning electron
  microscopy, automated netlist extraction; mask ROM contents can be read
  optically.
* **Microprobing**: tungsten needles placed on buses after cutting
  passivation; defeated by encrypted buses, active shields and tiny
  feature sizes (below about 90 nm probing becomes very hard).
* **Focused Ion Beam (FIB)**: cut and reconnect metal tracks, reconnect a
  blown test fuse, bypass a shield line. Tarnovsky's 2010 Black Hat
  presentation on the Infineon SLE 66 (TPM) showed a full FIB attack chain
  over about six months.

## Countermeasures

### Against side channels

| Countermeasure | Principle | Limits |
|---|---|---|
| Constant-time code | No secret-dependent branches, memory indices or variable-latency instructions | Compiler may undo it; hardware may have variable latency (division, multiplication on some cores) |
| Masking (Boolean, arithmetic) | Split each sensitive variable `x` into `d+1` random shares, `x = x0 XOR x1 XOR ... XOR xd`; operate on shares | Cost grows quadratically with order `d`; higher-order attacks; glitches in hardware break naive masking (threshold implementations address it) |
| Blinding (RSA, ECC) | Message blinding `m * r^e`, exponent blinding `d + k*phi(N)`, scalar blinding `k + r*n`, randomized projective coordinates | Must cover inversions too (EUCLEAK hit an unprotected inversion) |
| Hiding: noise, jitter, shuffling, dummy operations | Reduce SNR, desynchronize traces | Averaging and alignment (or deep learning) reduce effect |
| Dual-rail precharge logic (WDDL, SABL) | Constant Hamming weight transitions | Area x2–x4; imbalance in routing leaks |
| Power filtering / internal regulators | Decouple external supply from internal current | Partial |
| Regular algorithms | Montgomery ladder, always-double-and-add | Must be combined with blinding |

### Against faults

| Countermeasure | Principle |
|---|---|
| Sensors | Voltage, frequency, light, temperature, glitch detectors trigger a reset or alarm |
| Redundant computation | Compute twice (time redundancy) or in two cores (Integrity Guard dual-CPU) and compare |
| Verify-after-sign | RSA/ECDSA signatures verified before release |
| Infective computation | A fault randomizes the output instead of producing an exploitable result |
| Error-detecting codes | Parity / CRC on registers and memory |
| Control-flow integrity | Signed or counted control flow, double checks of security decisions (`if (pin_ok && pin_ok_copy == MAGIC)`) |
| Counter-first PIN logic | Decrement retry counter in NVM *before* comparing, restore on success |
| Active shields | Detect cut or forced lines on top metal |
| Detection response | Permanent kill (terminate state), key erasure, or just a reset |

### A note on firmware updatability

Field-upgradable firmware allows fixing EUCLEAK-like flaws, but introduces a
signature-verification path that can be glitched and a supply-chain risk on
signing keys. YubiKeys are deliberately not updatable; Nitrokey 3 and SoloKeys
are updatable with signed firmware; HSMs are updatable only with vendor-signed
images and (on most products) under SO authentication.

## Tamper evidence, resistance, detection and response

| Term | Definition | Example |
|---|---|---|
| Tamper evident | Tampering leaves visible traces | Holographic seals, frangible labels, opaque coatings |
| Tamper resistant | Tampering is hard (time, cost, skill) | Hard potting, steel enclosure, SE countermeasures |
| Tamper detection | The device notices tampering | Lid switches, wire meshes, light sensors |
| Tamper response | The device acts on detection, normally zeroizing keys | Battery-backed SRAM erased within microseconds |

### Mapping to FIPS 140-3 physical security levels

FIPS 140-3 (ISO/IEC 19790:2012, clause 7.7) defines physical security per
embodiment (single-chip, multi-chip embedded, multi-chip standalone).

| Level | Requirements (summary) | Typical device |
|---|---|---|
| 1 | Production-grade components, no specific physical protection | Software libraries on a PC, OpenSSL FIPS provider |
| 2 | Tamper evidence: opaque coatings or enclosures, tamper-evident seals or pick-resistant locks | Many USB tokens, some security keys in FIPS mode |
| 3 | Tamper resistance: hard opaque potting or strong enclosure; for doors/covers, **tamper detection and response with zeroization**; environmental failure protection (EFP) or environmental failure testing (EFT) for temperature and voltage (verify exact level split in the current SP 800-140 series) | Network/PCIe HSMs, YubiHSM 2 FIPS (single-chip at Level 3 physical, verify), smart cards |
| 4 | Complete envelope of protection with detection and immediate zeroization on any penetration; mandatory EFP; protection against fault induction | IBM 4769, a few network HSMs (verify which models currently hold Level 4) |

FIPS 140-3 also introduced **non-invasive security** (clause 7.8) requiring
Level 3 and 4 modules to document mitigation of non-invasive attacks (SPA,
DPA, timing) and, at Level 3/4, to be tested against ISO/IEC 17825 metrics.
The CMVP has phased these test requirements in progressively; verify the
current status in SP 800-140F and the CMVP FAQ.

## Secure boot and firmware update chains

### Device-level secure boot

A secure device boots as a chain of verifications:

1. **Immutable boot ROM** holds the hash of the vendor public key (or the key
   itself) in fuses/OTP.
2. ROM verifies the signature of the first mutable stage (bootloader).
3. Bootloader verifies the application firmware and checks an **anti-rollback
   counter** (monotonic, in OTP or secure NVM).
4. Firmware measures itself into attestation evidence (DICE, TCG Device
   Identifier Composition Engine, derives a Compound Device Identifier
   `CDI = KDF(UDS, H(firmware))` so that keys change if firmware changes).

Update chains add: signed update packages, A/B slots with rollback
protection, staged activation, and for HSMs, *validated* vs *non-validated*
firmware lists maintained by the CMVP. CNSA 2.0 requires **LMS or XMSS**
signatures for firmware signing with a preference timeline starting 2025
(chapter 6).

### Platform secure boot on Linux PCs

UEFI Secure Boot (PK → KEK → db/dbx) verifies shim (signed by Microsoft's
UEFI CA), shim verifies GRUB or systemd-boot with the distribution key or a
Machine Owner Key (MOK), and the bootloader verifies the kernel. Notable
failures:

| Incident | Year | Issue |
|---|---|---|
| BootHole (CVE-2020-10713) | 2020 | GRUB2 buffer overflow in config parsing; required mass dbx revocation |
| BlackLotus (CVE-2022-21894) | 2023 | First in-the-wild UEFI bootkit bypassing Secure Boot via a vulnerable, still-trusted Windows boot manager |
| PKfail | 2024 | AMI test Platform Keys ("DO NOT TRUST") shipped in production firmware of many vendors |
| LogoFAIL | 2023 | Image parser vulnerabilities in UEFI firmware |
| Microsoft UEFI CA 2011 expiry | 2026 | Certificates expiring in 2026 require a db update to the 2023 CA (verify the impact for your distribution's shim) |

The TPM complements secure boot by **measured boot**: even if verification is
bypassed, PCR values change, and sealed secrets (LUKS keys) are not released.

## Case studies

### ROCA — Infineon RSA key generation (CVE-2017-15361)

* **Published**: October 2017, Nemec, Sys, Švenda, Klinec, Matyáš (Masaryk
  University), ACM CCS 2017.
* **Flaw**: Infineon's RSALib generated primes of the special form
  `p = k * M + (65537^a mod M)` where `M` is a primorial (product of the first
  n primes). This speeds up generation but reduces entropy so that a variant
  of **Coppersmith's method** factors the modulus.
* **Cost** (published worst-case estimates): 512-bit: about 2 CPU-hours;
  1024-bit: about 97 CPU-days; 2048-bit: about 140 CPU-years (feasible on
  cloud for tens of thousands of USD); 4096-bit: not practical, but those keys
  remain *fingerprintable*.
* **Fingerprint**: the modulus `N` satisfies `N mod p_i` ∈ subgroup generated
  by 65537 for small primes `p_i`. Detection is instant (the `roca-detect`
  tool, and online checkers).
* **Affected**: Infineon TPM firmware (BitLocker, Chromebooks), Estonian eID
  (about 750,000 cards), Slovak eID, Gemalto IDPrime.NET, **YubiKey 4/4 Nano/4C
  firmware 4.2.6–4.3.4** for PIV and OpenPGP *on-device generated* RSA keys
  (YSA-2017-01). Imported keys and ECC keys were not affected.
* **Lessons**: CC-certified (EAL5+) libraries can contain mathematical
  weaknesses not covered by evaluation; on-device generation is only as good
  as the device's generator; always test generated public keys.

```bash
# Check an RSA public key for the ROCA fingerprint (pip install roca-detect)
roca-detect --pem public.pem
```

### YubiKey FIPS reduced randomness (YSA-2019-02)

* **Published**: June 2019 by Yubico.
* **Affected**: YubiKey FIPS Series (YubiKey 4 based) firmware **4.4.2 and
  4.4.4**, only when operating in FIPS mode.
* **Flaw**: after power-up, a buffer used by the random number generator
  contained predictable content for the first operations, reducing the
  randomness of some ECDSA keys and signatures (and RSA keys) generated
  immediately after power-up (verify exact affected operations in the
  advisory). Predictable ECDSA nonce bits can lead to private key recovery.
* **Response**: free replacement program; firmware 4.4.5.
* **Lesson**: entropy at boot is a classic failure point; the FIPS 140-3
  entropy validation (ESV, SP 800-90B) addresses exactly this class of issue.

### Google Titan / NXP A700X EM side channel (CVE-2021-3011)

* **Published**: January 2021, Roche, Lomné, Mutschler, Imbert (NinjaLab),
  "A Side Journey to Titan", USENIX Security 2021.
* **Target**: ECDSA P-256 in the NXP A700X secure element (cryptographic
  library of the NXP P5x family), used in the Google Titan Security Key and
  also present in the **YubiKey NEO** and some Feitian keys (verify the
  product list).
* **Method**: open the plastic casing (hot air, scalpel), place an EM probe
  over the chip, capture about 6,000 ECDSA signature traces (several hours),
  exploit a non-constant-time leak in the scalar multiplication combined with
  a lattice attack on partial nonce information, then reseal the device.
* **Cost**: equipment around 12,000 EUR; total about 10 hours for an expert
  (verify).
* **Impact**: cloning one FIDO U2F credential of a stolen key; mitigated
  operationally by the short window (owner notices loss) and by the
  signature counter (clone causes counter conflicts).

### EUCLEAK — Infineon ECDSA on YubiKey 5 (YSA-2024-03)

* **Published**: 3 September 2024, Thomas Roche (NinjaLab).
* **Flaw**: the **modular inversion** in Infineon's cryptographic library
  (used for ECDSA nonce inversion `k^-1 mod n`) used a non-constant-time
  extended Euclidean algorithm not protected by blinding. The EM trace
  reveals the number of iterations and branches, which leaks information on
  the ephemeral nonce; combined with a lattice/HNP attack this recovers the
  ECDSA private key.
* **Affected**: per Yubico, YubiKey 5 Series, YubiKey 5 FIPS Series, YubiKey
  Bio Series, Security Key Series with firmware **before 5.7** (before 5.7.2
  for Bio, verify), and YubiHSM 2 / YubiHSM 2 FIPS before 2.4.0. The flaw was
  present in Infineon's library for about 14 years and affected many other
  Infineon-based products (TPMs, eID, crypto wallets — verify per vendor).
* **Attack conditions**: physical possession, opening the device, EM
  equipment (about 11,000 USD reported), an acquisition phase of several
  minutes for one ECDSA operation set, and knowledge of the PIN or a
  PIN-less operation for applets that require one (FIDO credentials without
  user verification). Yubico rated the CVSS as moderate (4.9).
* **Response**: firmware 5.7 (May 2024) replaced Infineon's library with
  Yubico's own; existing keys cannot be updated, so replacement is the only
  fix. Affected deployments should require PIN/UV for FIDO, monitor
  signature counters, and plan replacement for high-value users.

![Workflow of an EUCLEAK-style EM side-channel attack](diagrams/04-eucleak-attack.svg)

```bash
# Determine the firmware version of a YubiKey
ykman info | grep -i firmware
# Firmware version: 5.4.3   -> vulnerable to EUCLEAK (< 5.7)
```

### TPM-Fail (CVE-2019-11090, CVE-2019-16863)

* **Published**: November 2019, Moghimi, Sunar, Eisenbarth, Heninger; USENIX
  Security 2020.
* **Flaw**: timing of ECDSA (and ECSchnorr) signature generation depended on
  the nonce's bit length in **Intel PTT** (fTPM) and the **STMicroelectronics
  ST33TPHF2ESPI** discrete TPM — the latter CC EAL4+ and FIPS 140-2
  certified.
* **Exploitation**: local adversary recovered keys in 4–20 minutes; a remote
  attack against a strongSwan IPsec VPN using a TPM-held key recovered the
  key in about 5 hours over the network.
* **Lesson**: certification did not include timing analysis of this kind;
  firmware updates for TPMs exist but are rarely applied.

### Minerva (2019)

* **Published**: October 2019, Jančár, Sedláček, Švenda, Sýs (Masaryk
  University), TCHES 2020.
* **Flaw**: bit-length leakage of ECDSA nonces through timing in several
  implementations: **Athena IDProtect** smart cards (CVE-2019-15809, CC
  certified), libgcrypt (CVE-2019-13627), wolfSSL, MatrixSSL, Crypto++,
  SunEC/OpenJDK.
* **Method**: collect thousands of signatures with timing; select those with
  shortest computation (short nonces); solve a **Hidden Number Problem** with
  lattice reduction (LLL/BKZ).

### faulTPM — AMD firmware TPM (2023)

* **Published**: April 2023, Jacob, Werling, Buhren, Seifert (TU Berlin).
* **Method**: voltage fault injection on the AMD Secure Processor (via the
  SVI2 voltage regulator interface) to extract the chip-unique secret and
  decrypt the fTPM's NV state; total access in about 2–3 hours with
  equipment around 200 USD.
* **Impact**: full TPM state extraction, defeating TPM-only BitLocker and any
  TPM-sealed secret; demonstrates that fTPMs inherit the attack surface of the
  SoC security processor.

### Intel SGX: Foreshadow and Plundervolt

* **Foreshadow** (CVE-2018-3615, L1 Terminal Fault, Van Bulck et al.,
  USENIX Security 2018): transient execution reads enclave data from L1 cache,
  including attestation keys, breaking SGX remote attestation.
* **Plundervolt** (CVE-2019-11157, Murdock et al., IEEE S&P 2020):
  privileged software undervolts the CPU through MSR 0x150 to induce faults in
  enclave computations (RSA-CRT, AES-NI). Intel disabled undervolting access
  by microcode. The hardware variant **VoltPillager** (2021) injects on the
  SVID bus and cannot be fixed by microcode.
* Others: SGAxe and CacheOut (2020), ÆPIC Leak (2022), Downfall (2023).

### Other instructive cases

| Case | Year | Lesson |
|---|---|---|
| RSA SecurID seed theft | 2011 | Vendor-side seed databases are part of the threat model |
| Bardou et al. PKCS#11 padding oracles | 2012 | API mechanisms (PKCS#1 v1.5 unwrap) can be oracles |
| Trezor One / STM32 glitch (wallet.fail, Kraken) | 2018–2020 | General-purpose MCUs are not SEs |
| Taiwan Citizen Digital Certificate weak RSA keys (Bernstein et al., "Factoring RSA keys from certified smart cards") | 2013 | Faulty on-card RNG produced shared primes in certified cards |
| Infineon TPM ROCA firmware updates | 2017–2018 | TPM firmware update logistics across OEMs |
| TPM bus sniffing on BitLocker | 2019–2024 | dTPM bus is outside the boundary |
| Ledger Recover controversy | 2023 | Firmware updatability means the vendor can change key export policy |

## Attack classes versus countermeasures

| Attack class | Examples | Primary countermeasures | FIPS 140-3 / CC hook |
|---|---|---|---|
| Timing (local/remote) | TPM-Fail, Minerva, Bleichenbacher | Constant-time code, blinding, uniform errors | Non-invasive security (7.8); AVA_VAN |
| SPA/DPA/CPA (power) | Classic smart card attacks | Masking, hiding, dual-rail, regulators | 7.8 / ISO 17825; PP-0084 |
| EM analysis | Titan A700X, EUCLEAK | Masking/blinding of *all* secret-dependent ops incl. inversion, shielding | AVA_VAN.5 |
| Micro-architectural | Foreshadow, Spectre, Hertzbleed | Isolation, flushing, microcode, avoid shared hardware | Out of scope of most HSM certs |
| Voltage/clock glitch | STM32 RDP, wallet glitches | Sensors, internal clock, redundancy | EFP/EFT (7.7) |
| EMFI / laser / BBI | Lab attacks on SEs | Light sensors, redundancy, infective computation, shields | AVA_VAN.5, PP-0084 |
| Software-induced faults | Rowhammer, Plundervolt, CLKSCREW | Lock voltage interfaces, ECC memory, verify-after-compute | n/a |
| Invasive (probing, FIB) | Tarnovsky SLE 66 | Active shields, encrypted buses, small geometry, glue logic | Physical security L3/L4 |
| Enclosure penetration | Drilling an HSM | Tamper-responsive mesh, zeroization | Physical security L3/L4 |
| Bus sniffing | dTPM LPC/SPI sniffing | Parameter encryption, PIN, fTPM | n/a (outside TPM boundary) |
| Weak key generation / RNG | ROCA, YSA-2019-02, Taiwan cards | Validated DRBG, entropy assessment, key tests | ESV (SP 800-90B), CAVP |
| API / logical | Bond–Anderson, PKCS#11 wrap attacks | Attribute policies, trusted wrapping keys, mechanism allow-lists | Security policy, PP EN 419 221-5 |
| Supply chain / firmware | PKfail, BlackLotus | Signed firmware, revocation, attestation, DICE | Life cycle (ALC) |

## Practical guidance

1. Record firmware versions of every token in inventory (`ykman list
   --serials`, `ykman info`), and map them against advisories.
2. Prefer devices with ECDSA implementations published as constant-time and
   masked (Yubico firmware 5.7+, Nitrokey 3 with SE050, verify).
3. Require PIN/UV for high-value FIDO credentials so a stolen key cannot be
   used as a signature oracle without the PIN.
4. Use counters: relying parties should reject or flag counter regressions.
5. On TPM-based disk encryption, prefer TPM + PIN; avoid TPM-only on laptops
   with discrete TPMs exposed to bus sniffing.
6. For CA keys, use HSMs at FIPS 140-3 Level 3 or higher, with quorum, and
   test generated keys for known weaknesses (ROCA, shared primes).

## Sources

1. Kocher, "Timing Attacks on Implementations of Diffie-Hellman, RSA, DSS, and Other Systems", CRYPTO 1996, <https://www.paulkocher.com/doc/TimingAttacks.pdf>, consulted 2026-12-21.
2. Kocher, Jaffe, Jun, "Differential Power Analysis", CRYPTO 1999, <https://www.rambus.com/wp-content/uploads/2015/08/DPA.pdf>, consulted 2026-12-21.
3. Boneh, DeMillo, Lipton, "On the Importance of Checking Cryptographic Protocols for Faults", EUROCRYPT 1997, <https://doi.org/10.1007/3-540-69053-0_4>, consulted 2026-12-21.
4. Skorobogatov, "Semi-invasive attacks — A new approach to hardware security analysis", Cambridge UCAM-CL-TR-630, 2005, <https://www.cl.cam.ac.uk/techreports/UCAM-CL-TR-630.pdf>, consulted 2026-12-21.
5. Nemec et al., "The Return of Coppersmith's Attack: Practical Factorization of Widely Used RSA Moduli" (ROCA), ACM CCS 2017, <https://crocs.fi.muni.cz/public/papers/rsa_ccs17>, consulted 2026-12-21.
6. NVD, CVE-2017-15361, <https://nvd.nist.gov/vuln/detail/CVE-2017-15361>, consulted 2026-12-21.
7. Yubico, YSA-2017-01 "Infineon weak RSA key generation", <https://www.yubico.com/support/security-advisories/ysa-2017-01/>, consulted 2026-12-21.
8. Yubico, YSA-2019-02 "Security advisory for YubiKey FIPS Series", <https://www.yubico.com/support/security-advisories/ysa-2019-02/>, consulted 2026-12-21.
9. Yubico, YSA-2024-03 "Infineon ECDSA private key recovery", <https://www.yubico.com/support/security-advisories/ysa-2024-03/>, consulted 2026-12-21.
10. Roche (NinjaLab), "EUCLEAK", September 2024, <https://ninjalab.io/eucleak/>, consulted 2026-12-21.
11. Roche, Lomné, Mutschler, Imbert, "A Side Journey to Titan", USENIX Security 2021, <https://ninjalab.io/a-side-journey-to-titan/>, consulted 2026-12-21.
12. Moghimi, Sunar, Eisenbarth, Heninger, "TPM-FAIL: TPM meets Timing and Lattice Attacks", USENIX Security 2020, <https://tpm.fail/>, consulted 2026-12-21.
13. Jančár et al., "Minerva: The curse of ECDSA nonces", TCHES 2020, <https://minerva.crocs.fi.muni.cz/>, consulted 2026-12-21.
14. Jacob, Werling, Buhren, Seifert, "faulTPM: Exposing AMD fTPMs' Deepest Secrets", IEEE EuroS&P 2023, <https://arxiv.org/abs/2304.14717>, consulted 2026-12-21.
15. Van Bulck et al., "Foreshadow", USENIX Security 2018, <https://foreshadowattack.eu/>, consulted 2026-12-21.
16. Murdock et al., "Plundervolt", IEEE S&P 2020, <https://plundervolt.com/>, consulted 2026-12-21.
17. Bardou et al., "Efficient Padding Oracle Attacks on Cryptographic Hardware", CRYPTO 2012, <https://hal.inria.fr/hal-00691958>, consulted 2026-12-21.
18. Bernstein et al., "Factoring RSA keys from certified smart cards: Coppersmith in the wild", ASIACRYPT 2013, <https://smartfacts.cr.yp.to/>, consulted 2026-12-21.
19. NIST, FIPS 140-3 and SP 800-140 series, <https://csrc.nist.gov/projects/cryptographic-module-validation-program>, consulted 2026-12-21.
20. JIL (SOG-IS), "Application of Attack Potential to Smartcards and Similar Devices", <https://www.sogis.eu/uk/supporting_doc_en.html>, consulted 2026-12-21.
21. Trusted Computing Group, "DICE Layering Architecture", <https://trustedcomputinggroup.org/work-groups/dice-architectures/>, consulted 2026-12-21.
