# Core Services

The `core` package holds the cross-cutting services every other layer uses:
the error hierarchy, the capability model, the command runner, the event bus,
file helpers, managed blocks, transactions with their journal, settings and
logging. None of these modules imports from the upper layers, and none of
them needs a third-party library.

## Errors and exit codes

Every expected error derives from `YklError(message, hint=None)`. Front ends
catch this single base class, print the message and the hint, and map the
class to a stable exit code through the `exit_code` class attribute
(`cli/main.py: main`). Unexpected exceptions are bugs and keep their
traceback.

| Class | Exit code | Raised when | Typical raiser |
|---|---|---|---|
| `YklError` | 1 | Generic expected error | base class |
| `ValidationError` | 2 | An option, path or identifier is invalid; unknown usage or option | `usages.base.coerce`, `Usage.parse_options`, usage `validate` hooks, `UsageRegistry.get` |
| `DependencyError` | 3 | A required program, library or module is missing | `CommandRunner.require`, `SubprocessRunner.run` (program not found) |
| `CommandError` | 4 | An external command failed or timed out; carries the redacted `argv`, `returncode` (`None` on timeout) and truncated `stderr` | `SubprocessRunner.run`, `ScriptedRunner.run`, `CaptureToFileChange` |
| `PermissionDeniedError` | 5 | Root is needed and no elevation helper exists | `Cli._apply` |
| `DeviceError` | 6 | A device is absent, busy or locked | reserved for providers and usages |
| `UnsupportedError` | 7 | Unsupported distribution, device or firmware | `package_manager_for` |
| `ConfigurationError` | 8 | A configuration file is malformed (corrupted managed block) | `managed_block.find_block` |
| `TransactionError` | 9 | Applying a plan failed; `rolled_back` tells whether the previous state was restored | `Transaction.execute` |
| `SafetyError` | 10 | A safety guard refused a change that could lock the operator out | PAM, OpenPGP, `sshd-hardening`, `device-hardening` usages |

The CLI adds 130 for `KeyboardInterrupt`. `CommandError.__str__` appends the
hint, for example "command timed out after 20s: ykman info (hint: the device
may be waiting for a touch or a PIN)".

## Capabilities

A capability is a function a device *may* offer. The canonical identifiers
live in `CAPABILITIES` (`core/capability.py`):

| Identifier | Meaning |
|---|---|
| `fido_u2f` | FIDO U2F (CTAP1) second factor |
| `fido2` | FIDO2 / WebAuthn (CTAP2) authenticator |
| `otp_yubico` | Yubico OTP (44-character one-time password) |
| `oath_totp`, `oath_hotp` | OATH TOTP (RFC 6238) and HOTP (RFC 4226) secrets on the device |
| `challenge_response` | HMAC-SHA1 challenge-response slot |
| `static_password` | Static password typed as a keyboard |
| `piv` | PIV smart card (NIST SP 800-73) with X.509 keys |
| `openpgp` | OpenPGP card application |
| `pkcs11` | PKCS#11 access through a module |
| `hsm_native` | Native HSM command set (vendor SDK) |
| `smartcard_hsm` | SmartCard-HSM applet |
| `tpm2` | TPM 2.0 platform module |
| `rsa`, `ecc`, `eddsa`, `aes`, `hmac` | Algorithm families |

### States

| `CapabilityState` | Meaning | Merge rank |
|---|---|---|
| `available` | Confirmed usable (probed, or implied by the USB interface) | 1 |
| `unavailable` | Supported by the model but disabled, locked or missing a tool | 2 |
| `unsupported` | The hardware does not implement it | 2 |
| `requires_firmware` | Needs a newer or different firmware | 2 |
| `unknown` | Could not be determined | 0 |

A `Capability` is `(name, state, source, detail)`: the source tells who
established it (`knowledge-base:vidpid`, `usb-interface`, `ykman`,
`gpg-card`, `fido2`, `pkcs11`, `yubihsm`, `sysfs`), the detail explains a
non-available state (for example "USB: Disabled, NFC: Enabled" or
"Ed25519 (ed25519-sk, OpenPGP) requires firmware >= 5.2.3").

### CapabilitySet merge rules

`CapabilitySet.set(cap, authoritative=True)` replaces the current value when
the new one is authoritative, or when it is strictly more informative
according to the rank above. `merge(other, authoritative)` applies `set` to
every capability of `other`. The device inventory merges each provider
report with `authoritative = not report.errors`: a provider that probed the
device successfully overrides the knowledge base, while a provider that
failed can only fill in `unknown` values. `state(name)` returns
`unsupported` for an absent capability, and `has(name)` is true only for
`available`.

## Command runner

![Command runner strategies and the event bus](diagrams/03-runner-events.svg)

### CommandSpec

| Field | Default | Meaning |
|---|---|---|
| `argv` | required | Program and arguments; never interpreted by a shell |
| `input_text` | `None` | Text written to standard input (PINs, seeds, card-edit scripts) |
| `secrets` | `()` | Values to redact from logs, results and errors |
| `timeout` | 60 s | Kill delay; a timeout raises `CommandError` with a touch/PIN hint |
| `env` | `{}` | Extra environment variables |
| `check` | `False` | Raise `CommandError` on a non-zero status |
| `interactive` | `False` | Inherit the terminal (no capture) for tools that prompt |
| `cwd` | `None` | Working directory |
| `run_as` | `None` | Login name to run the command as when the configurator runs as root (user keyrings, agent sockets, files in `HOME`) |

### SubprocessRunner

`SubprocessRunner.run` enforces the safety rules of every external
execution:

1. **No shell.** The program is resolved with `which` (the `PATH` plus
   `/usr/sbin` and `/sbin`, plus optional extra directories) and executed by
   absolute path with `subprocess.run` and a list argv.
2. **Stable parsing.** For non-interactive commands the environment gets
   `LC_ALL=C` and `LANG=C`, so the parsers always see English output.
   Interactive commands keep the user's locale so prompts are translated.
3. **Timeouts.** `TimeoutExpired` becomes `CommandError(returncode=None)`
   with the hint "the device may be waiting for a touch or a PIN".
4. **Redaction.** The command line shown in logs and stored in
   `CommandResult.argv` is `redact(argv, secrets)`: every occurrence of a
   secret inside an argument is replaced by `***`. Standard error is scrubbed
   the same way; standard output is returned unchanged (it is parsed, never
   logged). On failure with `check=True`, the error keeps the last 2,000
   characters of standard error.
5. **Logging.** `exec: ...` and `exit N in T s: ...` are logged at debug
   level with the redacted command line.
6. **User-scoped commands.** When `run_as` names a user other than root
   and the process runs as root, the command is executed as
   `runuser -u USER -- env HOME=HOME_OF_USER USER=USER LOGNAME=USER PROGRAM ARGS`.
   `WireGuardKeyChange` and `GpgEncryptedSecretChange` use it for `gpg`
   and `wg`, so an elevated mixed plan encrypts with the operator's keyring
   and agent rather than root's.

```python
>>> redact(["ykman", "piv", "--pin", "123456"], ["123456"])
['ykman', 'piv', '--pin', '***']
```

> **Note.** Redaction is a safety net, not the primary protection: usages
> pass secrets on standard input (`input_text`) so they never appear in the
> process table (`/proc/PID/cmdline`) in the first place. Chapter 12 lists
> the exceptions.

### DryRunRunner and ScriptedRunner

`DryRunRunner` records the redacted argv of every command in `recorded`
and returns status 0 with empty output; `which` is delegated to the real
runner so the availability logic still reflects the host. In dry-run mode
`Application.apply` does not execute the plan at all: it walks the changes,
sends each change that carries an `argv` (commands) to the dry runner, and
records every other change as `["#", change.describe()]`. Nothing is
executed, no file is written and no journal entry is created; the CLI
prints `recorded` (`$ ...` lines, `# write ...` and
`# update block ...` for file changes) and the returned id is `dry-run`. `ScriptedRunner` returns the
response registered for the longest matching argv prefix, `127` with
"not scripted" otherwise, honors `check=True`, and keeps every received
`CommandSpec` in `calls` so tests can assert on the exact commands, inputs
and secrets.

## Events

`core/events.py` implements a thread-safe, synchronous, topic-based bus.

| Topic constant | Value | Producer | Payload |
|---|---|---|---|
| `DEVICE_ADDED` | `device.added` | `DeviceMonitor.poll_once` | `id`, `line` (lsusb format), `model`, `vendor` |
| `DEVICE_REMOVED` | `device.removed` | `DeviceMonitor.poll_once` | `id`, `line`, `model`, `vendor` |
| `DEVICES_REFRESHED` | `devices.refreshed` | `DeviceMonitor.poll_once` (only when something changed) | `added`, `removed` (lists of ids) |
| `TRANSACTION_APPLIED` | `transaction.applied` | `Transaction.execute` through `Application.apply` | `id`, `usage` |
| `TRANSACTION_ROLLED_BACK` | `transaction.rolled_back` | `Transaction.execute` through `Application.apply` | `id`, `error` |
| `HEALTH_CHANGED` | `health.changed` | none in 1.0.0 (reserved) | |
| `ANY` | `*` | | subscribers receive every topic |

Delivery is synchronous in the publisher's thread; handlers are copied under
the lock and called outside it, so a handler may subscribe or unsubscribe
without deadlock. A handler that raises is logged with its traceback and
does not prevent delivery to the others.

## File helpers

`core/fsutil.py` centralizes every write the configurator performs.

| Function | Behavior |
|---|---|
| `read_text(path, default=None)` | UTF-8 read with replacement of invalid bytes; `default` when the file does not exist (other errors propagate) |
| `operator_owner(path)` | `(uid, gid)` of the invoking user (`SUDO_USER`, else `PKEXEC_UID`) when the process runs as root and `path` lies strictly inside that user's home (resolved with `realpath`); `None` otherwise, and for root itself |
| `atomic_write(path, content, mode=None)` | Creates missing parent directories (giving them to `operator_owner(path)` when set); writes to `.NAME.XXXX.tmp` in the same directory; `flush` and `fsync`; applies `mode`, or copies the permission bits of the existing file; when running as root copies the owner and group of the existing file, or gives a new file to `operator_owner(path)`; `os.replace`; the temporary file is removed on any failure |
| `backup_file(path, backup_dir=None)` | Copies an existing file to `NAME.ykl-YYYYmmddHHMMSS.bak` (suffix `-N` on collision) next to it, with `shutil.copy2` (metadata preserved); when running as root, gives the backup the owner and group of the original; returns `None` when the file does not exist |
| `is_writable(path)` | Whether the nearest existing ancestor is writable |
| `xdg_dir(kind, home=None)` | `config`, `state`, `data`, `cache` base directories honoring `XDG_*_HOME` |

Because the temporary file lives in the target directory, `os.replace` is an
atomic rename on the same file system: a reader (for example PAM opening
`/etc/pam.d/sudo`) sees either the old or the new file, never a partial one.

Mixed root/user plans rely on these rules: when the elevated CLI creates a
*new* file in the operator's home (for example a per-user `u2f_keys` written
by an elevated PAM plan, or the WireGuard files), the file and any directory
created for it belong to the operator, not to root; an existing file keeps
its owner; files outside the operator's home (`/etc`) are untouched by
`operator_owner` and belong to root.

## Managed blocks

`core/managed_block.py` is a set of pure functions (text in, text out).

### Format

```text
# BEGIN yubikey-linux:BLOCK_ID
...body lines...
# END yubikey-linux:BLOCK_ID
```

* The comment prefix is configurable (`#` by default; every file edited in
  1.0.0 uses `#`).
* `BLOCK_ID` must match `[A-Za-z0-9_.-]+`; it identifies the owner, for
  example `pam-u2f`, `pam-yubico`, `ssh-support`, `gpg-agent-ssh`,
  `ssh-ALIAS`, `scdaemon`, `git-NAME.pub`, `ansible-vault`, `sops`,
  `rpm-signing`, `deb-signing`, `openvpn-pkcs11`, `usbguard`.
* Marker lines are matched after stripping surrounding whitespace.

### Operations

| Function | Behavior |
|---|---|
| `find_block(text, id)` | `(begin, end)` line indexes or `None`; raises on corruption |
| `get_block(text, id)` | Body without markers, or `None` |
| `upsert_block(text, id, body, position, anchor)` | Replaces an existing block in place; otherwise inserts at `end`, `start` (after the leading comment and blank lines, keeping headers and shebangs), `before` or `after` the first line matching the `anchor` regular expression, or `after_last` match; appends when the anchor is not found; always returns text ending with a newline |
| `remove_block(text, id)` | Removes the block and its markers; returns the text unchanged when absent; returns an empty string when nothing else remains |
| `list_blocks(text)` | Ids of every block present |

### Corruption handling

`find_block` raises `ConfigurationError("corrupted managed block 'ID' (N
begin / M end markers)", hint="remove the yubikey-linux markers manually")`
when there is not exactly one BEGIN and one END marker, or when END comes
before BEGIN. The tool never guesses which half of a damaged block to keep:
an operator who edited the markers by hand must repair the file. Since the
error is raised while the plan is applied, the transaction rolls back the
changes already made and reports exit code 9.

## Transactions

![Change hierarchy, plan, transaction and journal](diagrams/03-change-hierarchy.svg)

### Change types

| Class | Apply | Rollback | Journal record |
|---|---|---|---|
| `FileContentChange(path, content, mode, requires_root)` | Reads the previous content and permission bits (memento), backs up an existing file, writes atomically | Rewrites the previous content with its previous mode, or deletes the file when it did not exist | `{"type": "file", "path", "existed", "previous", "previous_mode", "requires_root"}` |
| `ManagedBlockChange(path, block_id, body, comment, position, anchor, mode, requires_root)` | Saves the previous block body, the whole previous text and mode; upserts (or removes when `body` is `None`); backs up and writes only when the text changes; stores the SHA-256 digest of the text it wrote | If the file still has the written digest, restores the previous text byte for byte (block position included) with its previous mode, or deletes a file the tool created; otherwise (the file changed since) removes the block when it did not exist before (deleting the file if the tool created it and it is now empty), or re-inserts the previous body at the recorded `position`/`anchor` | `{"type": "block", "path", "block_id", "comment", "previous_body", "file_existed", "previous_mode", "position", "anchor", "previous_text", "written_digest", "requires_root"}` |
| `CommandChange(argv, undo, description, requires_root, interactive, timeout, secrets, undo_factory, input_text)` | Computes `undo` with `undo_factory` if given, then runs `argv` with `check=True` | Runs `undo` (with `check=False`) if the command was applied and an undo exists | `{"type": "command", "argv" (redacted), "undo", "requires_root"}` |
| `CaptureToFileChange(argv, path, mode, ...)` | Runs `argv`, refuses empty output, writes it through an inner `FileContentChange` | Rolls back the inner file change | the inner file record |

Usages add three domain-specific changes built on the same contract:
`U2fEnrollChange` (PAM), `WireGuardKeyChange` (WireGuard) and
`GpgEncryptedSecretChange` (Ansible Vault), described in chapter 6.

`describe()` returns one line (secrets redacted); `preview()` returns a
unified diff (`a/path`, `b/path`) for file and block changes, which the CLI
and the GUI show during review.

### Plan

`Plan(usage_id, summary, changes, manual_steps, warnings, options)`:

* `requires_root` is true when any change requires root;
* `empty` is true when there is no automatic change (manual steps only);
* `render()` produces the text shown by the CLI: summary, warnings
  (`! ...`), numbered changes with a `[root]` tag, manual steps;
* `to_dict()` is the JSON form used by `--json` and the API; it includes each
  change's description and preview, and drops options whose name contains
  `pin` (in addition to `Usage.plan`, which already removed every option of
  kind `secret`).

### Transaction.execute

![Applying a plan with a failure and rollback](diagrams/03-transaction.svg)

1. The transaction gets a random 12-hex-digit id (`uuid4().hex[:12]`).
2. Each change is logged (`[id] description`) and applied with the
   transaction's runner. A change that applied successfully is appended to
   `applied`.
3. If a change raises *any* exception (`BaseException`), the transaction
   rolls back `applied` in reverse order. A rollback step that raises is
   logged and the others continue; the result `ok` is false if any step
   failed. The `transaction.rolled_back` event is published, then:
   * for `KeyboardInterrupt` and `SystemExit` (not `Exception`
     subclasses), the original exception propagates after the rollback;
   * for any other exception,
     `TransactionError("'DESCRIPTION' failed: ERROR -- STDERR", rolled_back=ok)`
     is raised (standard error is appended for command failures). An
     exception that is neither a `YklError` nor an `OSError` (a
     `ValueError` or `KeyError` raised by a buggy change) is also logged
     with its traceback, since it denotes a programming error.
4. If every change succeeded and a journal is configured, one entry is
   appended; then `transaction.applied` is published and the id is
   returned. A dry run never reaches the transaction (see "DryRunRunner
   and ScriptedRunner").

### Journal

The journal is a JSON array, rewritten atomically with mode 0600 on every
append or status change. Each rewrite (`append`, `mark_reverted`,
`mark_revert_failed`) is a load-modify-write performed under an exclusive
`fcntl.flock` on the sibling file `journal.json.lock` (created 0600), so
concurrent writers (the CLI, the GUI and the API of the same user) are
serialized and never lose an entry. Its location depends on the effective
user:

| Process | Journal |
|---|---|
| root (elevated CLI) | `/var/lib/yubikey-linux/journal.json` |
| user (CLI, GUI, API) | `~/.local/state/yubikey-linux/journal.json` (or `XDG_STATE_HOME`) |

Example entry (PAM, two-factor with fallback on `sudo`, without enrollment):

```json
[
  {
    "id": "3f9c0d2a71be",
    "usage": "pam",
    "time": "2026-12-21T10:42:07",
    "summary": "two-factor authentication (with password fallback) for sudo using pam_u2f",
    "changes": [
      {
        "type": "block",
        "path": "/etc/pam.d/sudo",
        "block_id": "pam-u2f",
        "comment": "#",
        "previous_body": null,
        "file_existed": true,
        "previous_mode": 420,
        "position": "after_last",
        "anchor": "^\\s*(-?auth\\s|@include\\s+common-auth\\b)",
        "previous_text": "#%PAM-1.0\n...previous content of /etc/pam.d/sudo...\n",
        "written_digest": "9b1e...c07d",
        "requires_root": true
      }
    ]
  },
  {
    "id": "a07e55c19d42",
    "usage": "oath",
    "time": "2026-12-21T10:51:30",
    "summary": "store the TOTP account 'Example:alice' on the device",
    "changes": [
      {
        "type": "command",
        "argv": ["ykman", "oath", "accounts", "add", "--oath-type", "TOTP",
                 "--digits", "6", "--algorithm", "SHA1", "--period", "30",
                 "--issuer", "Example", "alice"],
        "undo": ["ykman", "oath", "accounts", "delete", "--force", "Example:alice"],
        "requires_root": false
      }
    ],
    "reverted": "2026-12-21T11:02:13"
  }
]
```

| Method | Behavior |
|---|---|
| `load()` | All entries, oldest first; an absent, empty or corrupted file gives `[]` (corruption is logged as a warning) |
| `append(entry)` | Locked load, append, atomic rewrite |
| `mark_reverted(tx_id)` | Locked; adds `"reverted": "YYYY-mm-ddTHH:MM:SS"` to the entry and drops any `revert_errors` |
| `mark_revert_failed(tx_id, errors)` | Locked; stores `"revert_errors": [...]` in the entry, which stays active so the revert can be retried |
| `active(usage_id=None)` | Entries without `reverted`, optionally for one usage |

> **Security.** A `file` record stores the *previous content* of the file
> (`previous`) and a `block` record the whole previous text
> (`previous_text`): these mementos are needed for a byte-exact revert. For
> the files the usages own this is configuration, public keys or encrypted
> data, but an operator who lets a usage overwrite an existing file that
> contained a secret (for example a pre-existing `/etc/wireguard/wg0.conf`
> with a `PrivateKey` line) gets that secret copied into the journal file,
> protected by its 0600 mode and the directory permissions
> (`/var/lib/yubikey-linux` is 0700). The journal is never served whole:
> `GET /v1/journal` removes `previous`, `previous_text`, `previous_body` and
> `written_digest` from every change (chapter 9). Chapter 12 lists this
> residual risk.

### Revert

![Reverting journal entries](diagrams/03-revert.svg)

`Application.revert(usage_id=None, tx_id=None)` walks the active entries
newest first (optionally filtered by usage or transaction id). For each one,
`revert_entry` rebuilds the changes from their records in reverse order with
`change_from_record` and calls `rollback`; it collects the errors instead of
stopping. Outside dry run, the entry is marked reverted only when every
undo step succeeded; otherwise `Journal.mark_revert_failed` records the
errors in `revert_errors` and the entry stays active, so the operator can
fix the cause and run the revert again. The errors are returned per
transaction id and the CLI exits with status 1 if any list is non-empty.

A failed revert leaves the entry in this state until a later revert
succeeds (which removes `revert_errors` and adds `reverted`):

```json
{
  "id": "3f9c0d2a71be",
  "usage": "pam",
  "time": "2026-12-21T10:42:07",
  "summary": "two-factor authentication (with password fallback) for sudo using pam_u2f",
  "changes": ["..."],
  "revert_errors": ["block /etc/pam.d/sudo: [Errno 13] Permission denied: '/etc/pam.d/sudo'"]
}
```

Properties of a revert from the journal:

* a `file` record restores the exact previous content with its previous
  mode (`previous_mode`), or deletes a file the transaction created;
* a `block` record first compares the SHA-256 digest of the current file
  with `written_digest`: when nobody touched the file since the
  transaction, it restores `previous_text` byte for byte with
  `previous_mode` (or deletes a file the transaction created); when the
  file changed in the meantime, it falls back to a block-level undo that
  preserves the foreign edits: it removes the block (deleting the file when
  the tool had created it and it is now empty), or re-inserts the previous
  body with the recorded `position` and `anchor` rule, so a block that the
  transaction had *removed* returns to the same place relative to its
  anchor (not to the end of the file); the previous mode is restored;
* a `command` record runs the stored `undo` argv, already resolved at apply
  time (for example the previous `git config` value captured by
  `undo_factory`); commands without an undo are skipped;
* the backups `NAME.ykl-*.bak` created at apply time are left in place.

## Settings

`~/.config/yubikey-linux/settings.json` (mode 0600), loaded by
`SettingsStore`:

| Field | Default | Validation | Used by |
|---|---|---|---|
| `language` | `""` (follow the locale) | | `Translator` |
| `refresh_interval` | `2.0` | 0.5 to 60 seconds | `DeviceMonitor` |
| `notifications` | `true` | | tray |
| `autostart_tray` | `false` | | mirrors the XDG autostart entry |
| `api_port` | `8765` | 1024 to 65535 | `api serve` |
| `pam_authfile` | `/etc/Yubico/u2f_keys` | | PAM usage default |
| `advanced_mode` | `false` | | wizards show advanced options |
| `extra` | `{}` | | free-form, forward compatibility |

Unknown keys are ignored (forward compatibility). A missing, corrupted,
non-object or out-of-range file yields the defaults with a warning, never a
crash. `save` validates first and raises `ValidationError` on an invalid
value.

> **Note.** Under `sudo`, the settings path is resolved from the root
> process's home directory (`Path.home()`), not the operator's; an elevated
> CLI therefore uses root's settings (in practice the defaults).

## Logging

`setup_logging(verbosity)` configures the root logger with two handlers:

* the console (standard error) at warning (`0`), info (`-v`) or debug
  (`-vv`) level;
* a rotating file `~/.local/state/yubikey-linux/yubikey-linux.log` (1 MB,
  three backups) at debug level; file logging is skipped silently when the
  directory is not writable.

Both handlers carry a `RedactingFilter` that formats the record and masks
the value following any of `pin`, `puk`, `password`, `passphrase`,
`secret`, `token` or `management key` (case-insensitive, separated by `=`,
`:` or whitespace):

```text
INFO: unlocking with pin=123456 and management-key: 0102...  ->
INFO: unlocking with pin=*** and management-key: ***
```

This filter complements the argv redaction of the runner: a secret that
reaches a log message through an unexpected path is still masked when it is
introduced by one of the keywords.
