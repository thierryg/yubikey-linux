# Security Architecture

A configurator for authentication devices is itself security-critical: it
edits PAM, `sudoers` and `sshd`, handles PINs and keys, and runs as root.
This chapter gathers the threat model, the controls that the previous
chapters describe in context, and the residual risks of release 1.0.0.

## Assets

| Asset | Where | Why it matters |
|---|---|---|
| Authentication configuration | `/etc/pam.d/*`, `/etc/sudoers.d/`, `/etc/ssh/sshd_config.d/`, `u2f_keys` | A wrong edit locks users out or weakens login |
| Private keys | On the device (FIDO, PIV, OpenPGP, OATH, HSM) | Never handled by the tool; generated on the device |
| Secrets in transit | PINs, management keys, OATH seeds, WireGuard and Ansible Vault secrets | Pass through the tool's memory and tool pipes |
| Secrets at rest | `*.gpg` files encrypted to the card | Protected by the card |
| Journal | `/var/lib/yubikey-linux/journal.json`, `~/.local/state/yubikey-linux/journal.json` (plus `journal.json.lock`) | Holds previous file contents (mementos, not exposed by the API); drives reverts as root |
| API token | `~/.config/yubikey-linux/api-token` | Grants the API's capabilities |
| Installed code | `/opt/yubikey-linux`, launchers in `/usr/local/bin` | Executed as root by the elevated CLI |

## Trust boundaries

![Trust boundaries](diagrams/12-trust-boundaries.svg)

| Boundary | Crossed by | Control |
|---|---|---|
| Web content to local API | HTTP requests from a browser | Loopback bind, `Origin` rejection, `Host` check, bearer token (chapter 9) |
| Other local users to the operator | API, files | Token and state files 0600, state directories 0700, udev `uaccess` limited to the active seat |
| Operator to root | `sudo` or `pkexec` re-execution of the root launcher | Operator authentication by `sudo` or polkit (`auth_admin`; password, or the key once PAM is configured), plan displayed and confirmed again by the elevated process |
| Tool to device | `ykman`, `gpg`, `fido2-token`, `pkcs11-tool` | The device enforces PIN, touch and retry counters; the tool never sees private keys |
| Tool to external commands | `subprocess` | Argument vectors without shell, timeouts, secrets on standard input, redaction (chapter 3) |

## Threat model (STRIDE)

| Threat | Example | Mitigation | Residual risk |
|---|---|---|---|
| **S**poofing | A web page or another local user drives the API | Loopback only, token (256 bits, `compare_digest`), `Origin` and `Host` checks | A process of the same user that reads the token has full API access (by design: same trust zone) |
| **S**poofing | A malicious USB device claims a YubiKey VID and PID | Identification only affects display and proposed usages; probing tools talk to the real protocol; capabilities are confirmed by successful probes | A fake device could present misleading information in the dashboard |
| **T**ampering | Concurrent edit of `/etc/pam.d/sudo` by another tool | Managed blocks with markers, atomic writes, backups, corruption detection (unbalanced markers are refused) | Changes made outside the blocks by others are preserved, not validated |
| **T**ampering | Modified journal used to "revert" arbitrary content as root | Root journal in `/var/lib/yubikey-linux` (0700, file 0600): only root can write it | A user journal is reverted with the user's rights only |
| **T**ampering | `PATH` hijacking of a tool run as root | `sudo` resets `PATH` to `secure_path`; argument vectors (no shell) | Commands are resolved by name, not absolute path |
| **R**epudiation | Who changed the PAM stack and when | Journal entries with time, usage, summary and changes; `audit-rules` usage adds auditd watches on the edited files; `sudo-hardening` sets a sudo log file | The journal is a local file, not a tamper-evident log |
| **I**nformation disclosure | PIN visible in `ps` or logs | Secrets on standard input, `CommandSpec.secrets` redaction in results, errors and logs, a logging filter, plans and journal without secret options | Options passed with `-o` on the CLI are visible in `/proc` (the CLI warns; see below) |
| **I**nformation disclosure | Secrets left in files | WireGuard and Ansible Vault secrets are generated in memory and written only encrypted | Journal copies of replaced files, kept in 0600 files and stripped from `GET /v1/journal` (see below) |
| **D**enial of service | Lock-out after a PAM change | Lock-out guards, fallback by default, backup key reminders, byte-exact revert (chapter 6) | An operator can still force a strict policy (`force=yes`) |
| **D**enial of service | API flooding | Body limit, daemon threads, loopback only | No rate limit; probes are synchronous |
| **E**levation of privilege | API used to change system files | Root plans refused (403); interactive plans refused (409) | None known |
| **E**levation of privilege | Writable code executed as root | Installed code owned by root (0644 files, 0755 directories) under `/opt`; launchers in `/usr/local/bin` | Running from a user-writable source tree with `sudo` executes user-writable code as root (development setups only) |

## Privilege model

* **Unprivileged by default.** Discovery reads sysfs, audits read world-
  readable files and `/proc/sys`, and device access relies on udev
  `uaccess` tags. The GUI, the tray and the API never run as root.
* **Elevation per plan.** Only a plan containing a change flagged
  `requires_root` triggers elevation, and only after it has been displayed.
  The elevated process recomputes and redisplays the plan and asks again,
  so what is applied as root is what the operator saw in the root process.
* **No resident privileged component.** No setuid binary, no root daemon,
  no D-Bus system service. The polkit policy (`auth_admin`, no retained
  authorization) covers the root launcher, which `pkexec` runs when `sudo`
  is not installed (chapter 4).
* **Target account explicit.** The elevated process configures the
  invoking user (`SUDO_USER` or `PKEXEC_UID`) or the account given with
  `--user`, never root's account by accident.
* **User artifacts stay the user's.** In a mixed root/user plan, files and
  directories created in the operator's home are given to the operator
  (`fsutil.operator_owner`), backups keep the original owner, and
  user-scoped tools (`gpg`, `wg`) run as the operator through `runuser`
  (`CommandSpec.run_as`), so the operator's keyring and agent are used.

## Secret handling rules

| Rule | Enforcement |
|---|---|
| Secrets are not put on command lines of external tools | Usages pass PINs, seeds and keys with `input_text` (standard input); for example `ykman oath accounts add` reads the seed, `gpg --command-fd 0` reads the card-edit script |
| Secrets are redacted wherever a command is reported | `CommandSpec.secrets`; `redact()` on `argv` in `CommandResult`, `CommandError`, `DryRunRunner.recorded`, debug logs; a `logging.Filter` masks registered secrets in any message |
| Secrets are not stored by the tool | `OptionSpec(kind="secret")` values are removed from `Plan.options`; `Plan.to_dict` also drops options whose name contains `pin`; `CommandChange.to_record` stores the redacted argv; `input_text` is never journaled |
| Secrets are prompted, not echoed | `getpass` in the CLI for required and optional secret options, password fields in the GUI, `YKL_NAME` environment variables for automation; a warning when a secret is passed with `-o`; a non-interactive run without the variable for a required secret fails with exit code 2 |
| Generated secrets exist only in memory and encrypted on disk | `WireGuardKeyChange`, `GpgEncryptedSecretChange` |
| Private keys are generated on the device | FIDO (`ssh-keygen -t ed25519-sk`), PIV (`ykman piv keys generate`), OpenPGP (`gpg --card-edit` generate), cosign (`piv-tool generate-key`), SSH CA, Secure Boot MOK |
| Files holding sensitive data are private | `atomic_write` with explicit modes: 0600 for user configuration, keys, token, journal, settings; 0440 for sudoers; 0640 for audit rules |

## Lock-out prevention

The most damaging failure of an authentication configurator is to lock its
operator out. The controls, from chapter 6, are layered:

1. **Defaults are forgiving:** PAM two-factor with password fallback on
   `sudo` only; sshd keeps password login unless explicitly disabled; USB
   applications are disabled one by one.
2. **Guards refuse dangerous plans:** a strict PAM policy without an
   enrolled credential, FIDO-only sshd without an `sk-` key in
   `authorized_keys`, disabling every YubiKey application, a lock-on-removal
   rule without a plugged key.
3. **Validation before activation:** `visudo -c` and `sshd -t` run inside
   the transaction, before the reload; a failure rolls back.
4. **Atomicity and rollback:** every file is written atomically; a failed
   step restores everything already applied, in reverse order.
5. **Warnings and manual steps:** keep a root shell open, enroll a backup
   key, test with `pamtester` before closing the session.
6. **Revert:** each transaction can be reverted from the journal; the Docker
   bench checks byte-exact restoration of `/etc/pam.d/sudo`.
7. **Uninstall keeps configuration:** removing the tool never silently
   changes authentication (chapter 11).

## Supply chain

* **No third-party Python dependencies** in the core, CLI and API; PyQt for
  the GUI comes from the distribution's packages.
* **System tools from the distribution repositories** (plus EPEL on the
  RHEL family, enabled explicitly by the installer). The installer never
  downloads scripts or binaries from other sources; the only URL it uses is
  the official `epel-release` package on RHEL proper.
* **No network access at run time.** The only network connection is the
  loopback request to `yubihsm-connector`; firmware advisories and the
  device knowledge base are bundled data.
* **No bytecode in the installed tree** (`-B`, `PYTHONDONTWRITEBYTECODE`,
  `tar --exclude`), so the installed files are exactly the reviewed
  sources, and no root-run Python writes `__pycache__` directories.
* **Plugins** are loaded from the `yubikey_linux.providers` entry point
  group of the installed Python environment: whoever can install packages
  there can run code in the tool (the usual Python trust model). Plugins
  are providers only (read-only probing by contract), but nothing enforces
  the contract.

## Residual risks and known limitations

The following points were found while documenting release 1.0.0. They are
listed here so that operators can take them into account and so that
maintainers can track them.

| Issue | Impact | Mitigation available today |
|---|---|---|
| **Journal keeps previous file contents (mementos).** `FileContentChange` records the replaced content (`previous`) and `ManagedBlockChange` the whole previous text (`previous_text`) so a revert is byte-exact | A secret contained in a file the tool overwrites (for example a pre-existing `/etc/wireguard/wg0.conf`) is copied into the journal file | Journal files are 0600 in 0700 directories (the root journal under `/var/lib/yubikey-linux`); `GET /v1/journal` strips the mementos; move such files away before applying; `uninstall.sh --purge` deletes the journals |
| **Secrets given with `-o` are visible in `/proc/PID/cmdline`.** | Another local user can read them while the command runs | The CLI prints a warning and prompts every secret option (required ones, and optional ones such as OATH `uri` and `secret` in interactive `plan` and `apply`) or reads `YKL_NAME` environment variables |
| **`wg genkey` output is not registered as a secret.** Its standard output is the private key | Present in memory only; would appear in a `CommandError` only if the command failed after printing | None needed in practice |
| **`.bak` backups are left in place.** | Backups accumulate next to the edited files (they are not pruned) | Backups keep the owner and mode of the original; remove old ones manually |
| **Some audit inputs bypass `AuditEnv`.** | `glob` listings and the Secure Boot EFI variable are read from the real file system | Tests use temporary directories |
| **Provider plugins are not type-checked.** | The plugin loader instantiates whatever the `yubikey_linux.providers` entry point returns, without checking that it is a `DeviceProvider` | Install only trusted plugins (see "Supply chain") |

The following limitations of the first 1.0.0 builds are fixed in the code
and are no longer residual risks: root re-execution losing `PYTHONPATH`
(now `root_command`, chapter 4), side effects of `--dry-run` (nothing is
executed or written, chapter 3), root-owned files in the operator's home
after a mixed plan (`operator_owner` and `CommandSpec.run_as`, chapter 3),
lost journal entries under concurrent writers (`fcntl` lock), revert
marking partially failed entries as reverted (`revert_errors`), block
position lost on revert (`position`, `anchor`, `previous_text`), rollback
limited to `YklError` and `OSError` (any exception now rolls back),
x86_64-only PKCS#11 paths (`MULTIARCH_LIB`), pkexec not using the polkit
launcher, and the API unit unable to write the home directory.

## Sources

Consulted on 2026-12-21.

* FIDO Alliance, *Client to Authenticator Protocol (CTAP) 2.1*, section
  CTAPHID (usage page `0xF1D0`):
  <https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html>
* Yubico security advisories YSA-2024-03 (EUCLEAK), YSA-2019-02, YSA-2017-01
  (ROCA): <https://www.yubico.com/support/security-advisories/>
* Linux-PAM `pam.conf(5)` control syntax (`[success=done ...]`):
  <https://man7.org/linux/man-pages/man5/pam.conf.5.html>
* pam-u2f documentation (`authfile`, `origin`, `appid`, `cue`,
  `pinverification`, `nouserok`): <https://developers.yubico.com/pam-u2f/>
* `sudoers(5)`, environment handling (`env_reset`, unsafe variables) and
  `secure_path`: <https://www.sudo.ws/docs/man/sudoers.man/>
* `systemd.exec(5)` and `systemd.resource-control(5)` (sandboxing and IP
  filtering directives): <https://www.freedesktop.org/software/systemd/man/>
* Microsoft, *The STRIDE Threat Model*:
  <https://learn.microsoft.com/en-us/previous-versions/commerce-server/ee823878(v=cs.20)>
