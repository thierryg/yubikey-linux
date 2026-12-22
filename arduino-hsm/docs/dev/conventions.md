# Coding conventions

These rules apply to every source file of arduino-hsm. They exist because the
same core sources are compiled for an STM32H747 (Arduino mbed core, GCC for
Arm, C++14, no exceptions) and for the Linux host (unit tests, simulator).

## Layout

| Path | Content |
|---|---|
| `firmware/arduino-hsm/arduino-hsm.ino` | Arduino sketch entry point (setup/loop) |
| `firmware/arduino-hsm/src/ahsm/` | Portable core: compiled by arduino-cli (the `src/` folder of a sketch is compiled recursively) and by CMake on the host |
| `firmware/arduino-hsm/src/ahsm/<module>/` | One module per protocol: `common`, `crypto`, `se`, `storage`, `platform`, `apdu`, `ccid`, `fido`, `oath`, `openpgp`, `piv`, `otp`, `mgmt`, `device` |
| `firmware/arduino-hsm/src/portenta/` | Board code (SE050, USB, flash, button, LED); compiled only when `ARDUINO_PORTENTA_H7_M7` is defined |
| `host/lib/` | Host-only services: `SoftSecureElement` (OpenSSL), file storage |
| `host/sim/` | Linux simulator (uhid for FIDO, vpcd for CCID) |
| `tests/unit/` | GoogleTest suites, `test_<module>_<topic>.cpp`; shared doubles in `fakes.h` |
| `hardware/` | Schematic sources and generator, BOM, cost estimate |
| `docs/` | Markdown sources of the documentation and the generated PDFs |

## Language rules (core)

* C++14 only (`-std=c++14`). No C++17 features (`std::optional`,
  `std::string_view`, `if constexpr`, structured bindings, inline variables).
* No exceptions, no RTTI, no `dynamic_cast`, no `typeid`.
* No heap in the core: no `new`, `malloc`, `std::vector`, `std::string`,
  `std::map`, `std::function`. Use fixed-size arrays, `FixedBuffer<N>`,
  `SecretBuffer<N>` and caller-provided buffers. Host code (`host/`, `tests/`)
  may use the standard library freely.
* Every fallible function returns `ahsm::Status` (or an ISO status word /
  CTAP status byte at a protocol boundary). Use `AHSM_TRY`.
* Parse untrusted input only through `ByteReader`, `TlvReader`, the CBOR
  decoder; write through `ByteWriter` / `TlvWriter`. Never index a buffer
  with a length that came from the wire without a bounds check.
* Secrets (PINs, keys, seeds, derived keys) live in `SecretBuffer` or are
  wiped with `secureZero`/`Wipe` before the function returns, including the
  error paths. Compare secrets with `ctEqual`.
* Includes inside the core are relative (`#include "../common/bytes.h"`),
  because the Arduino builder does not add `src/` to the include path.
* Includes in tests and host code use the `ahsm/` prefix
  (`#include "ahsm/fido/ctap2.h"`).
* Large buffers are class members or `static`, never big stack arrays in
  deep call chains (the M7 main stack is small); a few hundred bytes on the
  stack is fine.
* Warnings: the host build uses `-Wall -Wextra -Wpedantic -Wshadow
  -Wconversion -Werror` (sign conversion excluded). Code must compile cleanly.
  Use explicit `static_cast` for narrowing.

## Documentation

* US technical English everywhere (code, comments, docs).
* Every header starts with `// SPDX-License-Identifier: MIT` and a Doxygen
  `@file` block that states the role of the module and the specification it
  implements, with section numbers where useful.
* Every public class and function has a Doxygen comment: what it does, the
  meaning of each parameter when not obvious, the returned Status values.

## Tests

* GoogleTest; one or more `tests/unit/test_<module>_<topic>.cpp` per module.
* Use `ahsm::test::TestEnv` (fakes.h) for the secure element, storage,
  clock and button. Never sleep in a test; use `FakeClock::advance`.
* Prefer official test vectors (FIPS, RFC, specification examples). Cover
  error paths: malformed input, truncated buffers, wrong PIN, blocked PIN,
  missing user presence, storage full, secure element failures
  (`SoftSecureElement::failNext`, `RamStorage::failPutAfter`).
* Build and run: `make test` (Ninja, `-Werror`) and `make test-asan`.
  To use the local GoogleTest tree:
  `make test GTEST_SOURCE_DIR=$HOME/.local/share/linuxmaine/android-toolchain/android-sdk/ndk/27.1.12297006/sources/third_party/googletest`.

## Compatibility and naming

* The device implements public protocols (CTAP, U2F, YKOATH, OpenPGP card,
  PIV with the Yubico extensions, Yubico OTP) so that existing tools work
  (`fido2-token`, `ssh-keygen -t ed25519-sk`, `pam_u2f`, `gpg`, `ykman`
  protocol-level commands, `yubico-piv-tool`, OpenSC, Yubico Authenticator).
* It never claims to be a YubiKey: no Yubico USB vendor ID, no Yubico name in
  USB strings or ATR historical bytes. AIDs defined by public specifications
  (including Yubico's published AIDs for YKOATH, OTP and Management) are used
  as specified, because host tools select them.
