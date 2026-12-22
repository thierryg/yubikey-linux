"""Allow ``python3 -m yubikey_linux``: dispatches to the command-line interface."""

import sys

from yubikey_linux.cli.main import main

if __name__ == "__main__":
    sys.exit(main())
