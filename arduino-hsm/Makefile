# SPDX-License-Identifier: MIT
#
# arduino-hsm developer entry points. Run `make help` for the list.

BUILD_DIR      ?= build
ASAN_DIR       ?= build-asan
COV_DIR        ?= build-cov
JOBS           ?= $(shell nproc 2>/dev/null || echo 4)
PYTHON         ?= python3
ARDUINO_CLI    ?= arduino-cli
FQBN           ?= arduino:mbed_portenta:envie_m7
PORT           ?= /dev/ttyACM0
SKETCH_DIR     := firmware/arduino-hsm
FW_BUILD_DIR   ?= $(BUILD_DIR)/firmware
# Optional local GoogleTest tree (otherwise system package or FetchContent).
GTEST_SOURCE_DIR ?=
CMAKE_FLAGS    ?= -DAHSM_WERROR=ON $(if $(GTEST_SOURCE_DIR),-DGTEST_SOURCE_DIR=$(GTEST_SOURCE_DIR))

export PYTHONDONTWRITEBYTECODE := 1

# run-as-root SCRIPT[,ARGS]: run a repository script with sudo from a local
# temporary copy. Needed when the repository sits on a FUSE mount (sshfs)
# without allow_other, which root cannot read ("command not found").
define run-as-root
	@tmp=$$(mktemp /tmp/ahsm-root.XXXXXX) && cp $(1) "$$tmp" && chmod 700 "$$tmp" && \
	  sudo bash "$$tmp" $(2); rc=$$?; rm -f "$$tmp"; exit $$rc
endef

.PHONY: help all configure build test test-asan test-sim test-interop sim-setup sim-teardown test-hardware check-board coverage sim firmware upload \
        firmware-deps hardware docs check clean distclean

help: ## Show this help.
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[1m%-14s\033[0m %s\n", $$1, $$2}'

all: build ## Build the host core, simulator and tests.

configure:
	cmake -S . -B $(BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Debug $(CMAKE_FLAGS)

build: configure ## Compile the host build.
	cmake --build $(BUILD_DIR) -j $(JOBS)

test: build ## Run the unit tests.
	ctest --test-dir $(BUILD_DIR) --output-on-failure -j $(JOBS)

test-asan: ## Run the unit tests under AddressSanitizer + UBSan.
	cmake -S . -B $(ASAN_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Debug -DAHSM_SANITIZE=ON $(CMAKE_FLAGS)
	cmake --build $(ASAN_DIR) -j $(JOBS)
	ctest --test-dir $(ASAN_DIR) --output-on-failure -j $(JOBS)

coverage: ## Line coverage of the core (needs gcovr).
	cmake -S . -B $(COV_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Debug -DAHSM_COVERAGE=ON $(CMAKE_FLAGS)
	cmake --build $(COV_DIR) -j $(JOBS)
	ctest --test-dir $(COV_DIR) -j $(JOBS)
	gcovr -r . --filter 'firmware/arduino-hsm/src/' $(COV_DIR)

sim: build ## Run the Linux simulator (ARGS="--touch prompt ..."; see docs/simulator.md).
	$(BUILD_DIR)/ahsm-sim $(ARGS)

firmware-deps: ## Install the Arduino core and libraries for the Portenta H7.
	$(ARDUINO_CLI) core update-index
	$(ARDUINO_CLI) core install arduino:mbed_portenta
	$(ARDUINO_CLI) lib install Arduino_SE05X

firmware: ## Compile the device firmware with arduino-cli (all warnings).
	$(ARDUINO_CLI) compile --fqbn $(FQBN) --build-path $(FW_BUILD_DIR) \
	  --warnings all $(SKETCH_DIR)

upload: firmware ## Flash the Portenta H7 (double-tap reset for bootloader).
	$(ARDUINO_CLI) upload --fqbn $(FQBN) --input-dir $(FW_BUILD_DIR) -p $(PORT) $(SKETCH_DIR)

hardware: ## Render the schematic and BOM documents (PDF).
	$(PYTHON) -B hardware/tools/make_hardware.py

docs: ## Rebuild the project book (alias of hardware: one PDF holds every document).
	$(PYTHON) -B hardware/tools/make_book.py

test-sim: build ## End-to-end test of the simulator (vpcd protocol).
	AHSM_SIM=$(BUILD_DIR)/ahsm-sim $(PYTHON) -B -m pytest -q -p no:cacheprovider tests/sim

test-hardware: ## BOM, schematic and book checks.
	$(PYTHON) -B -m pytest -q -p no:cacheprovider tests/hardware

sim-setup: ## One-time host setup for test-interop (sudo: vpcd, /dev/uhid ACL, udev rule).
	$(call run-as-root,tests/sim/interop/setup-host.sh)

sim-teardown: ## Undo sim-setup (add ARGS=--purge to also remove vsmartcard).
	$(call run-as-root,tests/sim/interop/teardown-host.sh,$(ARGS))

test-interop: build ## Simulator against the real tools (libfido2, OpenSSH, PC/SC, ykman, GnuPG).
	AHSM_SIM=$(BUILD_DIR)/ahsm-sim tests/sim/interop/run-interop.sh

check-board: ## Syntax check of the Portenta board layer against API stubs.
	tests/board-stubs/check.sh

check: test test-asan test-sim test-hardware check-board ## Everything that runs without the board.

clean: ## Remove build trees.
	rm -rf $(BUILD_DIR) $(ASAN_DIR) $(COV_DIR)

distclean: clean
	find . -name __pycache__ -prune -exec rm -rf {} +
