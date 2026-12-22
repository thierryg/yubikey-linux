"""Reversible change sets (Command + Memento patterns).

A usage never mutates the system directly. It builds a :class:`Plan`: an
ordered list of :class:`Change` objects (each knows how to *apply*,
*describe* and *roll back* itself) plus manual steps and warnings. A
:class:`Transaction` applies the changes in order; if one fails, the ones
already applied are rolled back in reverse order. Successful transactions are
recorded in a :class:`Journal` so ``yubikey-linux usage revert`` and the
uninstaller can undo them later, even from another process.
"""

from __future__ import annotations

import abc
import contextlib
import difflib
import fcntl
import hashlib
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import managed_block
from .errors import CommandError, TransactionError, YklError
from .fsutil import atomic_write, backup_file, read_text
from .runner import CommandRunner, CommandSpec

log = logging.getLogger(__name__)


class Change(abc.ABC):
    """One reversible modification of the system."""

    #: Whether applying the change needs root privileges.
    requires_root: bool = False

    @abc.abstractmethod
    def describe(self) -> str:
        """One-line human description (US English)."""

    def preview(self) -> str:
        """Detailed preview (a unified diff for file changes)."""
        return self.describe()

    @abc.abstractmethod
    def apply(self, runner: CommandRunner) -> None:
        """Perform the change. Must store whatever :meth:`rollback` needs."""

    @abc.abstractmethod
    def rollback(self, runner: CommandRunner) -> None:
        """Undo :meth:`apply`. Must be idempotent."""

    @abc.abstractmethod
    def to_record(self) -> Dict[str, Any]:
        """Serializable memento for the journal (see :func:`change_from_record`)."""


def _unified(path: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                        f"a{path}", f"b{path}")) or f"(no change to {path})\n"


def _file_mode(path: str) -> Optional[int]:
    """Permission bits of ``path`` or ``None`` when it does not exist."""
    try:
        return os.stat(path).st_mode & 0o7777
    except OSError:
        return None


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class FileContentChange(Change):
    """Replace a whole file (used for files the configurator owns).

    The previous content (or its absence) is kept as a memento.
    """

    def __init__(self, path: str, content: str, mode: Optional[int] = None,
                 requires_root: bool = False, previous: Optional[str] = None,
                 existed: Optional[bool] = None, previous_mode: Optional[int] = None) -> None:
        self.path = str(path)
        self.content = content
        self.mode = mode
        self.requires_root = requires_root
        self._previous = previous
        self._existed = existed
        self._previous_mode = previous_mode

    def describe(self) -> str:
        return f"write {self.path}"

    def preview(self) -> str:
        return _unified(self.path, read_text(self.path, "") or "", self.content)

    def apply(self, runner: CommandRunner) -> None:
        old = read_text(self.path)
        self._existed = old is not None
        self._previous = old
        self._previous_mode = _file_mode(self.path)
        if old is not None:
            backup_file(self.path)
        atomic_write(self.path, self.content, self.mode)

    def rollback(self, runner: CommandRunner) -> None:
        if self._existed is None:
            return
        if self._existed:
            atomic_write(self.path, self._previous or "", self._previous_mode)
        else:
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass

    def to_record(self) -> Dict[str, Any]:
        return {"type": "file", "path": self.path, "existed": self._existed,
                "previous": self._previous, "previous_mode": self._previous_mode,
                "requires_root": self.requires_root}


class ManagedBlockChange(Change):
    """Insert/replace (``body`` set) or remove (``body=None``) a managed block."""

    def __init__(self, path: str, block_id: str, body: Optional[str], comment: str = "#",
                 position: str = "end", anchor: Optional[str] = None, mode: Optional[int] = None,
                 requires_root: bool = False) -> None:
        self.path = str(path)
        self.block_id = block_id
        self.body = body
        self.comment = comment
        self.position = position
        self.anchor = anchor
        self.mode = mode
        self.requires_root = requires_root
        self._previous_body: Optional[str] = None
        self._applied = False
        self._file_existed: Optional[bool] = None
        self._previous_mode: Optional[int] = None
        # Exact memento: restored verbatim when the file is unchanged since we wrote it.
        self._previous_text: Optional[str] = None
        self._written_digest: Optional[str] = None

    def _render(self, text: str) -> str:
        if self.body is None:
            return managed_block.remove_block(text, self.block_id, self.comment)
        return managed_block.upsert_block(text, self.block_id, self.body, self.comment,
                                          self.position, self.anchor)

    def describe(self) -> str:
        verb = "remove" if self.body is None else "update"
        return f"{verb} block '{self.block_id}' in {self.path}"

    def preview(self) -> str:
        old = read_text(self.path, "") or ""
        return _unified(self.path, old, self._render(old))

    def apply(self, runner: CommandRunner) -> None:
        old = read_text(self.path)
        self._file_existed = old is not None
        text = old or ""
        self._previous_body = managed_block.get_block(text, self.block_id, self.comment)
        self._previous_mode = _file_mode(self.path)
        new = self._render(text)
        if new != text:
            if old is not None:
                backup_file(self.path)
            atomic_write(self.path, new, self.mode)
        self._previous_text = text
        self._written_digest = _digest(new)
        self._applied = True

    def rollback(self, runner: CommandRunner) -> None:
        if not self._applied:
            return
        text = read_text(self.path, "") or ""
        if self._previous_text is not None and self._written_digest == _digest(text):
            # Nobody touched the file since: restore it byte for byte (content, block position, mode).
            if not self._file_existed:
                try:
                    os.unlink(self.path)
                except FileNotFoundError:
                    pass
            else:
                atomic_write(self.path, self._previous_text, self._previous_mode)
            return
        if self._previous_body is None:
            new = managed_block.remove_block(text, self.block_id, self.comment)
            if not new.strip() and not self._file_existed:
                try:
                    os.unlink(self.path)
                except FileNotFoundError:
                    pass
                return
        else:
            new = managed_block.upsert_block(text, self.block_id, self._previous_body,
                                             self.comment, self.position, self.anchor)
        atomic_write(self.path, new, self._previous_mode)

    def to_record(self) -> Dict[str, Any]:
        return {"type": "block", "path": self.path, "block_id": self.block_id,
                "comment": self.comment, "previous_body": self._previous_body,
                "file_existed": self._file_existed, "previous_mode": self._previous_mode,
                "position": self.position, "anchor": self.anchor,
                "previous_text": self._previous_text, "written_digest": self._written_digest,
                "requires_root": self.requires_root}


class CommandChange(Change):
    """Run a command; roll back with an explicit inverse command (optional).

    :param undo: argv executed on rollback, or ``None`` when the command has
        no automatic inverse (the plan should then explain the manual undo).
    :param undo_factory: computes ``undo`` at apply time (e.g. to capture the
        previous value of ``git config`` before changing it).
    """

    def __init__(self, argv: Sequence[str], undo: Optional[Sequence[str]] = None,
                 description: str = "", requires_root: bool = False, interactive: bool = False,
                 timeout: float = 120.0, secrets: Sequence[str] = (),
                 undo_factory: Optional[Callable[[CommandRunner], Optional[List[str]]]] = None,
                 input_text: Optional[str] = None) -> None:
        self.argv = list(argv)
        self.undo = list(undo) if undo else None
        self.description = description
        self.requires_root = requires_root
        self.interactive = interactive
        self.timeout = timeout
        self.secrets = tuple(secrets)
        self.undo_factory = undo_factory
        self.input_text = input_text
        self._applied = False

    def describe(self) -> str:
        from .runner import redact
        cmd = " ".join(redact(self.argv, self.secrets))
        return f"{self.description}: {cmd}" if self.description else f"run {cmd}"

    def apply(self, runner: CommandRunner) -> None:
        if self.undo_factory is not None:
            self.undo = self.undo_factory(runner)
        runner.run(CommandSpec(self.argv, secrets=self.secrets, timeout=self.timeout,
                               check=True, interactive=self.interactive,
                               input_text=self.input_text))
        self._applied = True

    def rollback(self, runner: CommandRunner) -> None:
        if self._applied and self.undo:
            runner.run(CommandSpec(self.undo, timeout=self.timeout, check=False))

    def to_record(self) -> Dict[str, Any]:
        from .runner import redact
        return {"type": "command", "argv": redact(self.argv, self.secrets), "undo": self.undo,
                "requires_root": self.requires_root}


def change_from_record(rec: Dict[str, Any]) -> Change:
    """Rebuild a change from a journal record so it can be rolled back later."""
    kind = rec.get("type")
    if kind == "file":
        c = FileContentChange(rec["path"], "", requires_root=rec.get("requires_root", False),
                              previous=rec.get("previous"), existed=rec.get("existed"),
                              previous_mode=rec.get("previous_mode"))
        return c
    if kind == "block":
        c = ManagedBlockChange(rec["path"], rec["block_id"], "", rec.get("comment", "#"),
                               position=rec.get("position", "end"), anchor=rec.get("anchor"),
                               requires_root=rec.get("requires_root", False))
        c._previous_body = rec.get("previous_body")
        c._file_existed = rec.get("file_existed")
        c._previous_mode = rec.get("previous_mode")
        c._previous_text = rec.get("previous_text")
        c._written_digest = rec.get("written_digest")
        c._applied = True
        return c
    if kind == "command":
        c = CommandChange(rec["argv"], rec.get("undo"), requires_root=rec.get("requires_root", False))
        c._applied = True
        return c
    raise ValueError(f"unknown change record type: {kind!r}")


@dataclass
class Plan:
    """What a usage intends to do; reviewed by the operator before applying."""

    usage_id: str
    summary: str
    changes: List[Change] = field(default_factory=list)
    manual_steps: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)

    @property
    def requires_root(self) -> bool:
        """``True`` if any change needs root."""
        return any(c.requires_root for c in self.changes)

    @property
    def empty(self) -> bool:
        """``True`` when there is nothing to apply automatically."""
        return not self.changes

    def render(self) -> str:
        """Human-readable plan including previews."""
        out = [f"Plan for '{self.usage_id}': {self.summary}"]
        if self.warnings:
            out.append("Warnings:")
            out += [f"  ! {w}" for w in self.warnings]
        if self.changes:
            out.append("Changes:")
            for i, c in enumerate(self.changes, 1):
                root = " [root]" if c.requires_root else ""
                out.append(f"  {i}. {c.describe()}{root}")
        if self.manual_steps:
            out.append("Manual steps:")
            out += [f"  - {s}" for s in self.manual_steps]
        return "\n".join(out)

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation (used by the CLI ``--json`` mode and the API)."""
        return {"usage": self.usage_id, "summary": self.summary,
                "requires_root": self.requires_root,
                "changes": [{"description": c.describe(), "requires_root": c.requires_root,
                             "preview": c.preview()} for c in self.changes],
                "manual_steps": list(self.manual_steps), "warnings": list(self.warnings),
                "options": {k: v for k, v in self.options.items() if "pin" not in k.lower()}}


class Journal:
    """Append-only JSON journal of applied transactions."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> List[Dict[str, Any]]:
        """All entries, oldest first (empty list when absent or unreadable)."""
        text = read_text(self.path)
        if not text:
            return []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            log.warning("journal %s is corrupted; ignoring it", self.path)
            return []
        return data if isinstance(data, list) else []

    @contextlib.contextmanager
    def _locked(self):
        """Exclusive advisory lock: concurrent CLI/GUI/API writers never lose an entry."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _update(self, fn: Callable[[List[Dict[str, Any]]], None]) -> None:
        with self._locked():
            entries = self.load()
            fn(entries)
            atomic_write(self.path, json.dumps(entries, indent=2) + "\n", 0o600)

    def append(self, entry: Dict[str, Any]) -> None:
        """Add one entry (locked atomic rewrite, mode 0600)."""
        self._update(lambda entries: entries.append(entry))

    def mark_reverted(self, tx_id: str) -> None:
        """Flag entry ``tx_id`` as reverted."""
        def fn(entries):
            for e in entries:
                if e.get("id") == tx_id:
                    e["reverted"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                    e.pop("revert_errors", None)
        self._update(fn)

    def mark_revert_failed(self, tx_id: str, errors: List[str]) -> None:
        """Keep ``tx_id`` active (so the revert can be retried) and record why it failed."""
        def fn(entries):
            for e in entries:
                if e.get("id") == tx_id:
                    e["revert_errors"] = list(errors)
        self._update(fn)

    def active(self, usage_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Entries not yet reverted, optionally filtered by usage."""
        return [e for e in self.load() if not e.get("reverted")
                and (usage_id is None or e.get("usage") == usage_id)]


class Transaction:
    """Applies a :class:`Plan` atomically (all changes or none)."""

    def __init__(self, plan: Plan, runner: CommandRunner, journal: Optional[Journal] = None,
                 on_event: Optional[Callable[[str, Dict[str, Any]], None]] = None) -> None:
        self.plan = plan
        self.runner = runner
        self.journal = journal
        self.on_event = on_event
        self.id = uuid.uuid4().hex[:12]
        self.applied: List[Change] = []

    def execute(self) -> str:
        """Apply every change; roll back on failure.

        :returns: the transaction id.
        :raises TransactionError: with ``rolled_back`` telling whether the
            previous state was fully restored.
        """
        for change in self.plan.changes:
            log.info("[%s] %s", self.id, change.describe())
            try:
                change.apply(self.runner)
            except BaseException as exc:  # noqa: BLE001 - any failure (even a bug or Ctrl-C) must roll back
                log.error("[%s] failed: %s", self.id, exc)
                ok = self._rollback()
                if self.on_event:
                    self.on_event("transaction.rolled_back", {"id": self.id, "error": str(exc)})
                if not isinstance(exc, Exception):
                    raise
                if not isinstance(exc, (YklError, OSError)):
                    log.exception("[%s] unexpected error in '%s'", self.id, change.describe())
                detail = exc.stderr if isinstance(exc, CommandError) and exc.stderr else ""
                raise TransactionError(f"'{change.describe()}' failed: {exc}"
                                       + (f" -- {detail.strip()}" if detail else ""),
                                       rolled_back=ok) from exc
            self.applied.append(change)
        if self.journal is not None:
            self.journal.append({"id": self.id, "usage": self.plan.usage_id,
                                 "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                 "summary": self.plan.summary,
                                 "changes": [c.to_record() for c in self.applied]})
        if self.on_event:
            self.on_event("transaction.applied", {"id": self.id, "usage": self.plan.usage_id})
        return self.id

    def _rollback(self) -> bool:
        ok = True
        for change in reversed(self.applied):
            try:
                change.rollback(self.runner)
            except Exception as exc:  # noqa: BLE001 - keep rolling back the rest
                ok = False
                log.error("[%s] rollback of '%s' failed: %s", self.id, change.describe(), exc)
        self.applied.clear()
        return ok


def revert_entry(entry: Dict[str, Any], runner: CommandRunner) -> List[str]:
    """Roll back a journal entry; return the list of errors (empty on success)."""
    errors = []
    for rec in reversed(entry.get("changes", [])):
        try:
            change_from_record(rec).rollback(runner)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{rec.get('type')} {rec.get('path') or rec.get('argv')}: {exc}")
    return errors


class CaptureToFileChange(Change):
    """Run a command and store its standard output in a file (e.g. export a public key).

    Rolling back restores the previous file content or deletes the file.
    """

    def __init__(self, argv: Sequence[str], path: str, mode: int = 0o644,
                 description: str = "", requires_root: bool = False, timeout: float = 60.0) -> None:
        self.argv = list(argv)
        self.inner = FileContentChange(path, "", mode, requires_root)
        self.description = description
        self.requires_root = requires_root
        self.timeout = timeout

    def describe(self) -> str:
        return (self.description or "save output") + f": {' '.join(self.argv)} > {self.inner.path}"

    def apply(self, runner: CommandRunner) -> None:
        result = runner.run(CommandSpec(self.argv, timeout=self.timeout, check=True))
        if not result.stdout.strip():
            raise CommandError(f"'{' '.join(self.argv)}' produced no output", argv=self.argv, returncode=0)
        self.inner.content = result.stdout
        self.inner.apply(runner)

    def rollback(self, runner: CommandRunner) -> None:
        self.inner.rollback(runner)

    def to_record(self) -> Dict[str, Any]:
        return self.inner.to_record()
