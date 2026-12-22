# yubikey-linux -- developer and packaging entry points.
#   make test         unit tests (no bytecode written)
#   make lint         ruff + compileall check
#   make run ARGS=... run the CLI from the source tree
#   make docs         architecture + bible PDFs (needs pandoc, graphviz, chrome|weasyprint)
#   make docker-test  validation in Docker for every supported distribution
#   make install      system install (scripts/install.sh), make uninstall
#   make hsm-check    arduino-hsm companion: everything that runs without the board
#   make hsm-TARGET   any arduino-hsm target, e.g. make hsm-test, make hsm-firmware
PYTHON  ?= python3
PREFIX  ?= /opt/yubikey-linux
export PYTHONDONTWRITEBYTECODE := 1
export PYTHONPATH := $(CURDIR)/src

.PHONY: all test coverage lint run doctor docs docs-arch docs-bible docker-test install uninstall dist clean help hsm-check

all: lint test

help:
	@sed -n 's/^#   //p' Makefile

test:
	$(PYTHON) -B -m pytest -q -p no:cacheprovider tests/unit

coverage:
	$(PYTHON) -B -m pytest -q -p no:cacheprovider --cov=yubikey_linux --cov-report=term-missing tests/unit

lint:
	@if $(PYTHON) -m ruff --version >/dev/null 2>&1; then $(PYTHON) -m ruff check src tests; \
	 else echo "ruff not installed: syntax check only"; fi
	$(PYTHON) -B -c "import compileall,sys; sys.exit(0 if compileall.compile_dir('src', quiet=1, legacy=False, workers=0, optimize=0, force=True, ddir='src') else 1)" >/dev/null
	@find src tests -name __pycache__ -type d -prune -exec rm -rf {} +
	bash -n scripts/install.sh scripts/uninstall.sh tests/docker/run.sh

run:
	$(PYTHON) -B -m yubikey_linux $(ARGS)

doctor:
	$(PYTHON) -B -m yubikey_linux doctor

docs: docs-arch docs-bible

docs-arch:
	$(PYTHON) -B docs/tools/md2pdf.py docs/architecture

docs-bible:
	$(PYTHON) -B docs/tools/md2pdf.py docs/bible

docker-test:
	tests/docker/run.sh

install:
	sudo scripts/install.sh

uninstall:
	sudo scripts/uninstall.sh

dist:
	$(PYTHON) -m build --sdist --wheel

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf build dist *.egg-info src/*.egg-info .pytest_cache docs/*/build tests/docker/results

# arduino-hsm: the open-hardware security key in arduino-hsm/ has its own
# Makefile (C++ firmware, simulator, schematic book); forward hsm-<target>.
hsm-check:
	$(MAKE) -C arduino-hsm check

hsm-%:
	$(MAKE) -C arduino-hsm $*
