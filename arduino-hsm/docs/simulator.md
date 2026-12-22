# Linux simulator (`ahsm-sim`)

`ahsm-sim` runs the firmware core on a Linux PC, with an OpenSSL secure
element and file storage, and exposes it to the real host software. It is
the fastest way to try the device with real tools before the hardware is
ready.

> **Warning.** The simulator stores keys **in clear** in its state
> directory. Never put a real secret in it.

## Build

```sh
make build            # produces build/ahsm-sim
build/ahsm-sim --help
```

## FIDO over `/dev/uhid`

The simulator creates a HID device with the FIDO usage page through the
kernel `uhid` driver, so `libfido2`, OpenSSH and browsers see a security
key. `/dev/uhid` is root-only by default; either run the simulator with
`sudo`, or grant your user access for the session:

```sh
sudo setfacl -m u:$USER:rw /dev/uhid
build/ahsm-sim --touch prompt --no-vpcd
fido2-token -L                       # lists the simulated key
fido2-token -I /dev/hidrawN          # CTAP getInfo
ssh-keygen -t ed25519-sk -O resident # press Enter in the simulator terminal
```

The hidraw node itself must also be accessible to your user (a udev rule
with `TAG+="uaccess"` for the FIDO usage page, as installed by
`yubikey-linux`, or `sudo chmod`).

## Smart card over vpcd

Install the vsmartcard virtual reader (`vsmartcard-vpcd`, or build it from
https://github.com/frankmorgner/vsmartcard), restart `pcscd`, then:

```sh
build/ahsm-sim --no-uhid --touch auto
pcsc_scan                                  # shows the virtual reader and the ATR
ykman --reader "Virtual PCD" oath accounts list
ykman --reader "Virtual PCD" piv info
gpg --card-status
```

`ykman` only picks readers whose name contains "yubico" by default, hence
`--reader`.

## Options

| Option | Meaning |
|---|---|
| `--state DIR` | State directory (default `./.ahsm-sim`): SE objects and storage records |
| `--touch auto\|prompt\|deny` | User presence: confirm immediately, ask for Enter, or always time out |
| `--no-uhid`, `--no-vpcd` | Disable one interface |
| `--vpcd HOST:PORT` | vpcd address (default `127.0.0.1:35963`) |

## Tests

`tests/sim/test_sim_vpcd.py` starts the simulator against a minimal vpcd
stand-in and checks the ATR, every applet's SELECT, an OATH code against
RFC 4226 and the serial number reported by PIV and Management:

```sh
make build && python3 -B -m pytest -p no:cacheprovider tests/sim
```

## Interoperability tests with the real tools

`tests/sim/interop/` drives the simulator with the tools a user really
runs, on a fresh state each time:

| Tool | Checks |
|---|---|
| `fido2-token`, `fido2-cred`, `fido2-assert` (libfido2) | CTAP2 getInfo and AAGUID, make credential with attestation verified, assertion verified with the credential key |
| OpenSSH `ssh-keygen` | `ecdsa-sk` key generation, `-Y sign` / `-Y verify` |
| `opensc-tool` (PC/SC) | virtual reader, card present, ATR |
| `ykman` | Management info, OATH HOTP (RFC 4226 code 755224), PIV ECCP256 key and self-signed certificate |
| GnuPG | `gpg --card-status` on the OpenPGP 3.4 applet |

```sh
make sim-setup       # once, with sudo: vsmartcard-vpcd, /dev/uhid ACL, udev rule for the sim's hidraw
make test-interop    # as your user
make sim-teardown    # undo (ARGS=--purge also removes vsmartcard)
```

The tools target the simulator explicitly (its hidraw node, the
"Virtual PCD" reader), so a real key plugged in at the same time is not
touched. The PINs and keys used are the public factory defaults and RFC
test vectors. A missing tool makes its tests skip; any failure makes the
script exit with status 1.
