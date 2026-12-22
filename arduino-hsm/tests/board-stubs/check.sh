#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Host syntax check of the Portenta H7 board layer
# (firmware/arduino-hsm/src/portenta/*.cpp).
#
# The headers in this directory are API STUBS: declarations copied from the
# real Arduino mbed core, mbed-os and Arduino_SE05X headers, reduced to what
# the board layer uses. They exist only so that a host compiler can check
# syntax, types and warnings without the ARM toolchain. Nothing here is
# linked or executed, and a clean run does NOT prove the firmware builds
# for the board (use `make firmware` with arduino-cli for that).
#
# Usage: tests/board-stubs/check.sh            (uses $CXX, default g++)
# Exit status: 0 when every file of every configuration compiles cleanly.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
src="$root/firmware/arduino-hsm/src"
cxx="${CXX:-g++}"

# Same warning set as the host build (docs/dev/conventions.md); the stubs are
# system headers so their own style does not matter.
flags=(-std=gnu++14 -fsyntax-only -fno-exceptions -fno-rtti
       -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion -Werror
       -DARDUINO_PORTENTA_H7_M7 -isystem "$here" -I "$src")

configs=(
  ""                                                   # default: CDC kept, switch on D1
  "-DAHSM_USB_NO_CDC"                                  # release USB layout
  "-DAHSM_BUTTON_ACTIVE_HIGH"                          # TTP223 variant
  "-DCONFIG_PLUGANDTRUST_APDU_BUFFER_SIZE=1024"        # RSA-4096 capable APDU buffer
)

status=0
for cfg in "${configs[@]}"; do
  for f in "$src"/portenta/*.cpp; do
    # shellcheck disable=SC2086
    if ! "$cxx" "${flags[@]}" $cfg "$f"; then
      echo "FAIL [${cfg:-default}] ${f#"$root"/}" >&2
      status=1
    fi
  done
  # The sketch itself, compiled as C++ the way the Arduino builder does
  # (Arduino.h is included first).
  # shellcheck disable=SC2086
  if ! "$cxx" "${flags[@]}" $cfg -x c++ -include Arduino.h "$root/firmware/arduino-hsm/arduino-hsm.ino"; then
    echo "FAIL [${cfg:-default}] firmware/arduino-hsm/arduino-hsm.ino" >&2
    status=1
  fi
  echo "checked [${cfg:-default}]"
done

# Every portenta file must compile to nothing outside the Portenta build
# (the host CMake build never sees them, arduino-cli compiles all of src/).
for f in "$src"/portenta/*.cpp; do
  if ! "$cxx" -std=gnu++14 -fsyntax-only -I "$src" "$f"; then
    echo "FAIL [no ARDUINO_PORTENTA_H7_M7 guard] ${f#"$root"/}" >&2
    status=1
  fi
done
echo "checked [guard]"

[ "$status" -eq 0 ] && echo "board-stubs: all portenta sources OK"
exit "$status"
