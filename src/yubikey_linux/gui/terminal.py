"""Terminal emulator discovery: interactive steps (PIN, touch, passwords) run in a real terminal."""

from __future__ import annotations

import shutil
from typing import Callable, List, Optional, Sequence

#: (program, argv prefix before the command)
TERMINALS = [
    ("x-terminal-emulator", ["-e"]),
    ("gnome-terminal", ["--wait", "--"]),
    ("konsole", ["--nofork", "-e"]),
    ("xfce4-terminal", ["--disable-server", "-x"]),
    ("mate-terminal", ["-x"]),
    ("tilix", ["-e"]),
    ("kitty", []),
    ("alacritty", ["-e"]),
    ("foot", []),
    ("xterm", ["-e"]),
]


def hold(cmd: Sequence[str]) -> List[str]:
    """Wrap ``cmd`` so the window stays open until Enter (the user can read the result)."""
    import shlex
    line = " ".join(shlex.quote(c) for c in cmd)
    return ["sh", "-c", f'{line}; rc=$?; echo; echo "[exit $rc] Press Enter to close"; read _; exit $rc']


def terminal_argv(cmd: Sequence[str], which: Callable[[str], Optional[str]] = shutil.which) -> Optional[List[str]]:
    """argv opening ``cmd`` in the first terminal found, or ``None``."""
    for prog, prefix in TERMINALS:
        path = which(prog)
        if path:
            return [path] + prefix + hold(cmd)
    return None
