# Security model

This document states what arduino-hsm protects, against whom, and where
its limits are. Read it before trusting the device with real keys.

## Assets

| Asset | Where it lives | Protection |
|---|---|---|
| FIDO discoverable credential keys, OpenPGP keys, PIV keys | SE050C2 objects | Generated inside the SE; private keys never exported |
| FIDO non-discoverable credential keys | Re-derived per use from a seed inside the encrypted credential ID, imported into an SE transient object, then erased | Credential ID encrypted and authenticated with keys derived in the SE; private key briefly in MCU RAM and on the I2C bus |
| Imported keys (OpenPGP, PIV key import) | SE050C2 objects | Cross the USB link and the I2C bus once, at import |
| OATH seeds, OTP AES keys and HMAC secrets | STM32 flash, sealed records | AES-256-CBC + HMAC-SHA256 with keys derived in the SE050 |
| PIN verifiers and retry counters | STM32 flash, sealed records | Salted HMAC; counter persisted before comparison |
| Device master key | SE050C2 HMAC object | Never leaves the SE |

## Attackers considered

| Attacker | Capability | Outcome |
|---|---|---|
| Malware on the host | Sends any USB request | Needs the PIN for PIN-protected operations and a physical touch for every user-presence operation. Cannot extract SE keys. Can use the device while the user touches it (same as any security key). |
| Thief without the PIN | Has the device | PIN retry limits (FIDO 8, OpenPGP 3, PIV 3) then blocking; OATH password if set. FIDO credentials without PIN (UP only) are usable by the thief, as on any key. |
| Flash dump (e.g. debug port, RDP not set) | Reads the STM32 flash | Gets sealed records only: useless without the SE050 master key. |
| Probe on the I2C bus (PB6/PB7) | Physical access, logic analyzer | Sees SE050 traffic in clear: transient FIDO keys, imported keys, HMAC inputs/outputs. **Mitigation: NXP Platform SCP03 (not enabled in v0.1).** |
| Malicious firmware | Flashed through the bootloader (double-tap reset) | Can use every key in the SE through the normal API. **Mitigation: secure boot / read-out protection on the STM32 (not configured in v0.1).** |
| Lab attacker on the SE050 | Decapsulation, fault injection | Out of scope; the SE050 has Common Criteria EAL6+ certification for the chip. |

## Known limitations of v0.1

1. **No firmware authenticity.** The stock Arduino bootloader accepts any
   firmware over USB DFU. Whoever flashes the device controls it. A
   production design would lock the STM32 (RDP level 2, secure boot) and
   sign firmware updates.
2. **Unencrypted SE050 link.** SCP03 is not enabled; see above.
3. **Software symmetric crypto.** AES/DES in the MCU use secret-indexed
   S-box lookups (cache timing is only exploitable by code already running
   on the MCU).
4. **Not certified.** The SE050 certificate covers the chip only. The
   device has no FIPS 140-3, Common Criteria or FIDO certification and no
   batch attestation: relying parties cannot tell it apart from any
   self-attested authenticator.
5. **Debug serial port.** The default build keeps the Arduino CDC serial
   interface for diagnostics; it never prints secrets, but a release build
   should remove it (`AHSM_USB_NO_CDC`, see `docs/porting/portenta-h7.md`).
6. **Not tested on hardware yet.** The firmware compiles with the real
   Arduino toolchain without warnings and the core passes the real host
   tools through the simulator (`make test-interop`), but it has not run
   on a board.

## Good practice for users

* Change every default PIN on first use (FIDO PIN, OpenPGP PW1/PW3,
  PIV PIN/PUK and management key, OATH password).
* Keep a backup authenticator registered with every account.
* Prefer keys generated on the device over imported keys.
* Treat the simulator (`ahsm-sim`) as a development tool only: it stores
  keys in clear on disk.
