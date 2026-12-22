# Devices

The `devices` package answers two questions: *which security devices are
plugged in*, and *what can each of them do right now*. The first answer
comes from sysfs and a static knowledge base, without any privilege or
external tool. The second comes from pluggable providers that wrap the
vendor and standard tools. The two are merged under a strict rule: the
configurator never claims a capability the hardware does not provide.

## Data model

![Device data model](diagrams/05-device-model.svg)

| Class | Role |
|---|---|
| `UsbInterface` | One interface descriptor: class, subclass, protocol, bound driver, and whether its HID report descriptor declares the FIDO usage page. `kind` maps it to a transport label |
| `UsbDevice` | Facts read from sysfs for one USB device; immutable; `id` is `usb:VID:PID:SERIAL`, or `usb:VID:PID:BUSPATH` when the device has no serial |
| `KnownDevice` | One entry of the knowledge base |
| `Capability`, `CapabilitySet` | Capability with state, source and detail; merge semantics (chapter 3) |
| `ProviderReport` | What one provider learned: properties, capabilities, objects (keys, certificates, slots), errors |
| `SecurityDevice` | Aggregate view used by every upper layer: identity, category, transport (`usb` or `tpm`; `pcsc` is reserved), confidence, firmware, serial, capabilities, provider reports, notes |

### Interface kinds

| `bInterfaceClass` | Condition | `kind` |
|---|---|---|
| `0x0B` | | `ccid` (smart card: PIV, OpenPGP, OATH, PKCS#11) |
| `0x03` | report descriptor declares usage page `0xF1D0` | `fido` (CTAPHID) |
| `0x03` | subclass 1, protocol 1 (boot keyboard) | `otp` (Yubico OTP, static password) |
| `0x03` | otherwise | `hid` |
| `0x08` | | `mass_storage` |
| `0xFF` | | `vendor` (YubiHSM 2, vendor protocols) |
| other | | `class_XX` |

`SecurityDevice.is_security_device` is false for category `unknown`: such
devices are kept only for the `lsusb`-like view (`devices --all`).

## USB enumeration from sysfs

`UsbEnumerator(root="/sys/bus/usb/devices").list()` reads every entry whose
name matches `^\d+-[\d.]+$` (devices such as `1-4` or `3-1.2`; interfaces
contain a colon and root hubs `usbN` are skipped):

1. `idVendor`, `idProduct` (lower-cased; entries without them are ignored),
   `manufacturer`, `product`, `serial`, `speed`, `bDeviceClass`, `busnum`,
   `devnum`;
2. `bcdDevice`, converted from BCD-like `0543` to `5.4.3` (many vendors,
   Yubico included, encode the firmware version there);
3. for each interface directory (`1-4:1.0`...): class, subclass, protocol,
   number and the name of the bound driver (`driver` symlink);
4. for HID interfaces, every child `BUS:VID:PID.N` directory: the
   `report_descriptor` file is parsed for the FIDO usage page and the
   `hidraw/hidrawN` names are collected as `/dev/hidrawN` nodes.

Devices are sorted by bus and device number. Reading sysfs needs no
privilege, works inside containers (an absent directory yields an empty
list and a warning) and is trivially testable against a fake directory
tree (`root` parameter).

## HID report descriptor parsing

The CTAPHID specification requires a top-level collection with usage page
`0xF1D0` (FIDO Alliance) and usage `0x01`. `devices/hid.py` implements the
minimum needed to detect it:

* `iter_items(desc)` walks short items: the prefix byte gives the size
  (`0`, `1`, `2` or `4` bytes in its two low bits) and the tag and type (the
  six high bits); the value is little-endian. Long items (prefix `0xFE`) are
  skipped. A truncated item ends the iteration instead of raising, because
  sysfs may expose partial data.
* `usage_pages(desc)` collects the values of Usage Page items (tag `0x04`).
* `is_fido(desc)` is true when `0xF1D0` is among them.

```text
06 D0 F1    Usage Page (0xF1D0, FIDO Alliance)   -> 2-byte item, tag 0x04
09 01       Usage (0x01, CTAPHID)
A1 01       Collection (Application)
```

This makes FIDO detection vendor-independent: any authenticator is
recognized as `fido` even when its VID and PID are unknown.

## Knowledge base

`data/devices.json` describes known devices; `KnowledgeBase.load` validates
it at start-up (duplicated ids, unknown categories, capability names
outside `CAPABILITIES` and invalid regular expressions raise `ValueError`).

### Schema

```json
{
  "schema_version": 1,
  "comment": "...",
  "vendors": {"1050": "Yubico", "20a0": "Nitrokey", "...": "..."},
  "categories": {"security_key": "Multi-function hardware security key", "...": "..."},
  "devices": [
    {
      "id": "yubikey-4-5-all",
      "vendor": "Yubico",
      "model": "YubiKey 4/5 (OTP+FIDO+CCID)",
      "category": "security_key",
      "match": {"vid": "1050", "pid": "0407"},
      "usb_interfaces": ["otp", "fido", "ccid"],
      "capabilities": ["otp_yubico", "challenge_response", "static_password",
                       "fido_u2f", "fido2", "openpgp", "piv",
                       "oath_totp", "oath_hotp", "pkcs11"],
      "confidence": "vidpid"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Unique identifier (`known_id` of the device) |
| `vendor`, `model` | Display names |
| `category` | One of `authentication_device`, `cryptographic_token`, `security_key`, `hsm`, `trusted_platform`, `secret_manager`, `smartcard_reader`, `unknown` |
| `match` | Any of `vid`, `pid` (hex, case-insensitive), `product_regex` (on the USB product string), `atr_regex` (on the hexadecimal ATR) |
| `usb_interfaces` | Transports the USB configuration exposes; drives the udev rule generation (`vendor`) |
| `capabilities` | What the model *may* offer; confirmed at run time by providers |
| `confidence` | How the entry was established: `vidpid`, `product`, `atr`, `vendor` |
| `notes` | Free text shown in device details (for example "accessed through yubihsm-connector") |

The 1.0.0 knowledge base holds 38 entries for 10 vendor IDs: 30 VID/PID
entries (YubiKey generations and USB modes, YubiHSM 2, Nitrokey Pro,
Storage, Start, HSM, FIDO U2F, FIDO2 and 3, SoloKeys v1 and v2, Google
Titan, OnlyKey), 2 vendor-only entries (Feitian, Thales SafeNet), 3
product-string entries (Thales Luna, Swissbit iShield, an RP2040 + SE050
open-hardware HSM) and 3 ATR entries (SmartCard-HSM, YubiKey CCID,
generic OpenPGP card).

> **Limitation.** `KnowledgeBase.by_atr` is implemented and tested, but
> 1.0.0 does not enumerate PC/SC readers, so ATR entries are never matched
> at run time; a smart card in a reader is seen as the reader's USB device
> (CCID, category `smartcard_reader` when unknown).

## Identification chain

`IdentificationChain` runs four identifiers, from the most to the least
precise; the first non-`None` answer wins.

| Order | Identifier | Rule | Confidence | Vendor and model |
|---|---|---|---|---|
| 1 | `VidPidIdentifier` | exact `vid` and `pid` match | `vidpid` | from the entry |
| 2 | `ProductStringIdentifier` | `product_regex` matches the USB product string | `product` | from the entry |
| 3 | `VendorIdentifier` | entry with a `vid` and no `pid` | `vendor` | entry vendor; USB product string (or entry model) |
| 4 | `InterfaceClassIdentifier` | FIDO and CCID interfaces: `security_key`; FIDO only: `authentication_device`; CCID only: `smartcard_reader` | `class` | vendor table name, else USB manufacturer, else `vendor VID`; product string, else `VID:PID` |
| fallback | | none of the above | `none` | category `unknown` |

`DeviceInventory.build(usb)` then seeds the capability set:

1. the knowledge-base capabilities of a known entry, all `available`, with
   source `knowledge-base:CONFIDENCE`;
2. `fido_u2f` as `available` (source `usb-interface`) for any device with a
   `fido` interface that does not already list it;
3. the firmware from `bcdDevice` for Yubico devices only (other vendors do
   not encode the firmware there reliably);
4. the serial from sysfs and the entry notes.

![Identification and probing of one device](diagrams/05-identification.svg)

## Providers

![Discovery components: inventory, chain, providers](diagrams/05-discovery.svg)

A provider wraps one tool (Adapter) and implements three methods:

* `available()`: every program in `programs` is installed;
* `applies_to(device)`: the provider has something to say about the device;
* `probe(device)`: query without modifying the device and without
  prompting (every command gets `input_text=""` so a tool waiting for a PIN
  reads end-of-file instead of blocking).

`safe_probe` converts a `YklError` into a report error ("ykman probe
failed"), and any other exception into "internal error: ..." with a logged
traceback.

### Built-in providers

| Provider (`name`) | Applies to | Commands | What it parses and reports |
|---|---|---|---|
| `YkmanProvider` (`ykman`) | USB VID `1050` except the YubiHSM 2 | `ykman list --serials`; `ykman [--device S] info`; `ykman [--device S] piv info` when PIV is available | Device type (replaces the model), serial, firmware, form factor, enabled USB interfaces, NFC; per application (Yubico OTP, FIDO U2F, FIDO2, OATH, PIV, OpenPGP) the USB state `Enabled`, `Disabled` or `Not available` mapped to `available`, `unavailable`, `unsupported`; `eddsa` (`requires_firmware` below 5.2.3 when FIDO2 is present); firmware advisories; PIV PIN tries, management key algorithm, version and one `piv-slot` object per populated slot |
| `GpgCardProvider` (`gpg-card`) | CCID devices whose `openpgp` state is `available` or `unknown` | `gpg --batch --card-status --with-colons` | Reader, AID, OpenPGP version, vendor, serial, cardholder name, key attributes of the three slots, fingerprints, PIN retry counters, signature counter, forced PIN, KDF; one `openpgp-key` object per populated slot; rejects the answer when gpg is attached to another card (serial comparison in decimal and hexadecimal) |
| `Fido2Provider` (`fido2`) | devices with a `fido` interface and at least one hidraw node | `fido2-token -I /dev/hidrawN` on each node until one answers | Versions (`U2F_V2`, `FIDO_2_0`, `FIDO_2_1`...), extensions, transports, options, PIN protocols, algorithms, AAGUID, firmware, PIN and UV retries; `fido_u2f`, `fido2`, `eddsa` states; PIN state `set`, `not-set` or `unsupported` from the `clientPin` option; resident key support (`rk`) |
| `Pkcs11Provider` (`pkcs11`) | CCID devices | `pkcs11-tool [--module M] -L`, with the first existing module among ykcs11, OpenSC and p11-kit-client | Slots with token label, manufacturer, model, serial, flags; the slots whose reader name contains the first word of the product string (else all); `pkcs11` is `available` when a token is present, else `unknown` |
| `YubiHsmProvider` (`yubihsm`) | `known_id == "yubihsm2"` | HTTP `GET http://127.0.0.1:12345/connector/status` (2 s timeout); glob for `yubihsm_pkcs11.so` | Connector status, version and serial; `hsm_native` `available` when the status is `OK`, `unavailable` with "yubihsm-connector is not running" otherwise; `pkcs11` from the presence of the module |

When several YubiKeys are plugged, `YkmanProvider._resolve_info` selects the
right `ykman info`: the USB serial when sysfs exposes it and `ykman` lists
it; otherwise each listed serial is tried and the one whose firmware equals
the device's `bcdDevice` is preferred, the first readable one being the
fallback.

### Probe order and merge

`DeviceInventory.probe(device)` iterates the providers in registry order
(`ykman`, `gpg-card`, `fido2`, `pkcs11`, `yubihsm`, then entry-point
plugins):

* a provider that does not apply is skipped;
* a provider that applies but whose tool is missing adds
  `[NAME: tool not installed]` to the notes;
* otherwise its report is appended and its capabilities are merged with
  `authoritative = not report.errors`;
* the first provider reporting a `firmware` or `serial` fills the empty
  fields; a `device_type` property replaces the model name.

The order matters: `ykman` runs first, so when it reports OpenPGP as
`unsupported` (`Not available` on the key), `gpg-card` no longer applies
and `gpg` is not started.

### Capability merge examples

| Knowledge base | Provider result | Final state | Why |
|---|---|---|---|
| `openpgp` available | `ykman`: OpenPGP `Disabled` | `unavailable` (USB: Disabled) | Successful probe is authoritative |
| `fido2` available | `fido2-token` versions `U2F_V2` only | `fido2` `unsupported` | Successful probe is authoritative |
| `openpgp` available | `gpg-card` failed (pcscd stopped): report error, `openpgp` `unknown` | `available` (knowledge base) | A failed probe is not authoritative and `unknown` ranks lower |
| (absent) | `ykman` firmware 5.1.2 with FIDO2 | `eddsa` `requires_firmware` | Added by the provider |
| (absent) | none | `state("x")` is `unsupported` | Absent means unsupported |

## Firmware advisories

`YkmanProvider` attaches `advisories` (a list of `{id, title}`) to its
report properties, computed by `advisories_for(firmware)` from a static
table of published Yubico security advisories:

| Advisory | Affected firmware | Issue |
|---|---|---|
| `YSA-2024-03` | 5.0.0 to 5.6.x | EUCLEAK: ECDSA side channel in the Infineon cryptographic library (FIDO, PIV and OpenPGP ECDSA keys); fixed in 5.7.0 |
| `YSA-2019-02` | 4.4.2 and 4.4.4 (FIPS series) | Reduced initial randomness |
| `YSA-2017-01` | 4.2.6 to 4.3.4 | ROCA (CVE-2017-15361): weak on-device RSA key generation in PIV and OpenPGP |

The CLI prints matching advisories under the device table, the GUI colors
the model red, and the audit check `keys.advisories` fails with severity
high. Because YubiKey firmware cannot be updated, the remediation text is
"replace the key, or avoid the affected algorithms". The table is part of
the code (no network lookup), so new advisories require a release.

## Inventory and cache

`DeviceInventory.scan(probe=True, include_all=False, refresh=False)`:

1. enumerates USB devices and builds each one (identification only);
2. drops non-security devices unless `include_all`;
3. for security devices, when `probe` is true, returns the cached probed
   device for the same id, or probes and caches it (`refresh` ignores the
   cache);
4. appends the TPM devices;
5. evicts from the cache every id that is no longer present.

Probes spawn several tools that talk to the device and may take seconds, so
the cache keeps their results for as long as the device stays plugged (the
cache key contains the serial, so re-plugging the same key between two
scans keeps the cached data). The GUI's refresh button and
`Application.devices(refresh=True)` force a new probe. The cache is guarded
by a re-entrant lock because the API serves requests concurrently.

`find(device_id)` scans with `include_all` and matches the full id, the
serial or the known id, then a unique id prefix.

## Hot-plug monitoring

![Hot-plug notification](diagrams/05-hotplug.svg)

`DeviceMonitor` polls sysfs (cheap: no tool is spawned) every
`Settings.refresh_interval` seconds (default 2) in a daemon thread:

* `prime()` takes the initial snapshot without events (called by `start`);
* `poll_once()` computes the added and removed ids, builds an identification
  for each (without probing) and publishes `device.added` or
  `device.removed` for security devices only, then one
  `devices.refreshed` when anything changed;
* exceptions in a poll are logged and the loop continues;
* `stop(timeout)` sets an event and joins the thread.

Polling was chosen over a netlink/udev monitor to keep the core
dependency-free and container-friendly; the cost is a detection latency of
up to one interval.

## TPM detection

`TpmDetector(root="/sys/class/tpm", dev_root="/dev").list()` returns one
`SecurityDevice` per `tpmN` entry (the `tpmrmN` resource-manager entries
are skipped):

| Field | Source |
|---|---|
| `id` | `tpm:tpmN` |
| version | `tpm_version_major`: `2` gives 2.0, `1` gives 1.2, else unknown |
| `vendor` | `device/description` (else "TPM") |
| `model` | `TPM VERSION` plus `device/hid` or `device/modalias` |
| `firmware` | `device/firmware_version` |
| capability | `tpm2` `available` for 2.0, `unsupported` otherwise (source `sysfs`) |
| `notes` | device node `/dev/tpmrmN` (or `/dev/tpmN`) and, when the user cannot open it, "add user to group 'tss'" |

Category is `trusted_platform`, transport `tpm`, confidence `sysfs`. The
TPM is listed with the other devices and used by the `platform.tpm` audit
check; 1.0.0 has no TPM usage (LUKS unlocking uses FIDO2).

## Extending with a provider

A provider is a `DeviceProvider` subclass with a unique `name`, the
`programs` it needs, `applies_to` and `probe`:

```python
from yubikey_linux.core.capability import Capability, CapabilityState
from yubikey_linux.core.runner import CommandSpec
from yubikey_linux.devices.model import ProviderReport
from yubikey_linux.devices.providers.base import DeviceProvider


class AcmeProvider(DeviceProvider):
    name = "acme"
    programs = ("acme-tool",)

    def applies_to(self, device):
        return bool(device.usb and device.usb.vid == "abcd")

    def probe(self, device):
        rep = ProviderReport(self.name)
        r = self.runner.run(CommandSpec(["acme-tool", "info"], timeout=15, input_text=""))
        if not r.ok:
            rep.errors.append("acme-tool cannot read the device")
            return rep
        rep.properties["firmware"] = r.stdout.split()[-1]
        rep.capabilities.set(Capability("fido2", CapabilityState.AVAILABLE, self.name))
        return rep
```

Register it either in `default_registry()` (built-in) or, without touching
the package, as an entry point of a separate distribution:

```toml
[project.entry-points."yubikey_linux.providers"]
acme = "acme_ykl.provider:AcmeProvider"
```

`Application` calls `load_entry_points()` at start-up; a plugin that fails
to import is logged as a warning and skipped. Provider rules:

* never modify the device and never prompt (pass `input_text=""`);
* use the injected runner only (testability, dry run, redaction);
* report problems in `errors` rather than raising, so the merge treats the
  result as non-authoritative;
* add matching knowledge-base entries if the vendor ID is new, so the udev
  rules cover it (chapter 4).
