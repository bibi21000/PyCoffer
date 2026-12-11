# Security audit — pycoffer

Scope: all of `pycoffer/` **except the fido module** (experimental, not security-audited; it only received lint and bug fixes).
Method: code review, probes run against the real code (dependencies: cofferfile 1.0.1,
aesfile 1.0.0, naclfile 1.0.1, pyzstd 0.20), then automated tests.
Threat model: the attacker can read, copy and modify the coffer file and its backups
**without the keys**; a received coffer can be hostile; the machine is shared (other users,
`/tmp`, logs).

The `xfail(strict=True)` tests in `tests/test_security.py` describe each open point (S1, S3, S4, S5, S6, S7, S8, S9, S10, S11 and S12 are closed: their tests are now regular tests): they fail
on purpose today and will turn the suite red when the protection is added, then remove the marker.
See also [SECURITY.md](SECURITY.md) for the policy and the usage recommendations.

## 1. Fixed during the audit

| Id | Finding | Fix |
|----|---------|-----|
| C1 | **Data loss**: if the write failed (full disk, interruption) the coffer was truncated to 0 bytes (and with `close()` removing the clear directory, nothing could be recovered). | Atomic write: temporary file `0600` in the same directory, `fsync`, `os.replace`, `fsync` of the directory. The previous coffer survives any failure. |
| C2 | `CofferStore` opened in mode `a`/`w`: `read`, `readlines`, `pickle_load` and `extract` failed (compression option `CParameter` refused when reading by pyzstd >= 0.18). | Compression options are only given when writing. |
| C3 | A new coffer was created with mode `0644`. | Created with `0600`; the mode of an existing coffer is kept. |
| C5 | **Lost update**: closing a coffer released the lock and *then* removed the `.lock` file. A process already waiting got the lock of the removed file while another one created a new file and locked it: two writers at once, one overwrote the other (reproduced deterministically; seen on a loaded CI machine as a missing file after 4 processes appended in turn). | The lock file is removed **before** the lock is released, only by the process which holds it, and after each acquisition the lock is checked to be on the file which is at the path (otherwise it is released and taken again on the new file). |
| C4 | Backup (`backup`): a window without any coffer between the move and the write. | Hard link to the previous version, then atomic replacement. |
| S4 | `pickle`/`dill` of the plugins loaded without restriction: code execution (demonstrated). | `pycoffer.safepickle`: restricted `Unpickler` with an allow-list (builtin types, `datetime`, `OrderedDict`, `Decimal`, and the classes declared by the plugin in `FilePlugin.store_classes`). Anything else raises `UnsafePickleError` before being called. Dump uses the standard `pickle` (no more `dill`: what it dumps could not be loaded back). `Password.store_load` also validates the structure. |
| S11 | `CofferMarket`: public names/sizes/dates and unauthenticated container (a file can be removed without the key). | **Documented, not fixed**: `CofferMarket` and `CofferNull` are declared *for tests only, never for real-world data* in their docstrings and in the README, and emit an `InsecureCofferWarning` when opened. Use Bank or Store for real data. The limits are pinned by tests. |
| S1 | After a crash the **clear** content stayed in `/tmp/.coff_*` (demonstrated). | The clear directory is in RAM by default (`$XDG_RUNTIME_DIR` if private, else `/dev/shm`; override with `temp_dir=` or `PYCOFFER_TMPDIR`). It is named `.coff_<pid>_<random>` and the process holds a `flock` on it: the next coffer opened in the same place removes the directories whose owner is dead (`clean_orphans`), and never one which is alive (works across pid namespaces and pid reuse; POSIX only). `atexit`, `SIGTERM` and `SIGHUP` wipe the directory (the handlers are installed only if the application has none; a forked child never touches its parent's). **Residual**: nothing can run after `kill -9`; the data stay (in RAM, not on disk) until the next open or the reboot. |
| S3 | Names and sizes visible in the temporary directory. | The files in the clear directory have random names and the directory is flat. The index name -> file lives only in the memory of the process (an index on disk would only help to recover a crashed session, which is what we don't want). The format of the coffer file is unchanged. **Residual**: sizes, number of files and dates are still visible (padding would be needed). |
| S5 | File names logged at DEBUG. | `CofferInfo.__repr__` shows a keyed hash of the name (`mask_name`), the logs only count the members, and the errors of the API don't contain the name. |
| S10 | An exception in the `with` block still wrote the coffer. | `__exit__` closes **without writing** when the block fails (`commit_on_error=True` restores the old behavior; `close()` always writes). **Semantics**: only what is not yet written is discarded. There is no rollback of what was already flushed: with `auto_flush=True` (CofferBank) each change is written when it's made. |
| S12 | Extracted files followed the umask. | `extract`/`extractall` create files `0600` and new directories `0700` whatever the umask (an existing file is restricted to `0600`; an existing directory is left alone). Same for `Crypt.decrypt`. |
| S6 | The configuration file holds the keys in clear; `check_perms()` was never called. | `Config.coffer()` (so every CLI command and `main_lib.open_coffer`) refuses, before reading any key, a file which the group or the others can access (`PermissionError`, with the `chmod 600` to run). 600 and 400 are accepted. `Config(..., chkmode=False)` still opts out. Not checked where the system has no posix rights. **Not done**: keys in a keyring / environment / derived from a password. **Breaking**: an existing `~/.pycofferrc` in 644 must be `chmod 600`. |
| S7 | A coffer in the legacy chunk format (no protection against a removed or reordered chunk: it can be truncated silently) was accepted, and `allow_legacy` of the dependencies was swallowed by `**kwargs`. | `allow_legacy` is a real option of every coffer, **False by default**: a legacy container (Store, Bank) or legacy encrypted file (Bank, Market, `crypt` plugin) raises `LegacyFormatError` with the way out. It is also a key of the configuration (`allow_legacy: true`) and an argument of `main_lib.open_coffer`. `Coffer.upgrade()` / `pycoffer upgrade` re-encrypt the legacy files (dates kept) and rewrite the container in the current format, in a single write (so the `backup` keeps the legacy file); `--check` / `dry_run` only look (exit code 1 if an upgrade is needed). `read_format_info` is re-exported. **Breaking**: a coffer written by an old version must be upgraded once (or `allow_legacy: true`). |
| S8 | `--password` on the command line (visible with `ps`, shell history). | `password add` asks for it (hidden, with confirmation) when `--password` is omitted. The option still works (scripts) but prints a warning. `password clip` clears the clipboard after `--clear-after` seconds (30 by default, 0 to keep), only if it still holds the password, also on Ctrl+C; the coffer is closed before waiting. `show` and `clip` open the coffer read-only (they rewrote it for nothing). |
| S9 | `generate` printed the keys on stdout. | `generate --output FILE` creates the file atomically in `0600` (never overwrites, never follows a symlink); `--append` adds the coffer to an existing configuration (which must be 600, text and comments kept, duplicate refused). Without `--output` it still prints, with a warning on a terminal. |

### Plugin system hardening (with S4)

- `Plugin.collect`: a plugin which fails to import is logged and skipped when listing (the command line, built from all plugins, no longer breaks); it raises `PluginError` when asked by name. The group now matches `group` and `group.*` only (not any group starting with the same letters).
- `Coffer.plugin`: the entry point must be a `Plugin` subclass with a known category, else a clear `PluginError` (before: obscure `RuntimeError`, or running any class). Not found / ambiguous: `PluginNotFoundError` (still an `IndexError`).
- `PluginInfo.to_dict` returns a copy.

## 2. Open points, by priority

| Id | Severity | Finding (verified) | Proposed improvement |
|----|----------|--------------------|----------------------|
| **S2** | High | Store and Null keep the files **in clear** (compressed only) in the temporary directory (in RAM by default since S1, with opaque names since S3). Bank/Market keep them encrypted there (tested). | Use the per-file encryption of Bank everywhere, or tmpfs plus wiping; don't present Store/Null as safe against another user or forensics. |

## 3. Verified and sound

- Integrity of Bank/Store: truncation, removal, duplication, swap of chunks (even from another
  coffer with the same keys), version downgrade, bit-flips, forged headers: everything is refused,
  with no leak of a clear directory or of a lock.
- Hostile coffer (valid key, malicious content): `..`, absolute paths, symbolic links, devices and
  setuid bits are neutralized (`data` filter of tarfile); the API refuses names leaving the coffer
  (including through a symbolic link put in the clear directory).
- No key or password in `repr`, error messages or logs; a wrong or too short key is refused and
  never writes in clear.
- Temporary directory `0700`, removed after `close`, exception, `KeyboardInterrupt`, wrong key.
- Lock: a second writer is blocked; the lock of a dead process blocks nothing.

## 4. Known limits (no simple fix)

- **Rollback**: an attacker can replace the coffer with an old valid version; this cannot be detected
  without an authenticated counter/timestamp stored elsewhere.
- Keys stay in Python memory (no `mlock`, no guaranteed zeroing); swap and core dumps may expose them.
- No limit on the decompressed size (compression bomb) when opening a coffer.
- Wiping files (`shred`) is not reliable on SSD/journaled file systems: prefer tmpfs (S1).
- The check of the lock (C5) reads the descriptor held by `filelock`, an internal of that library; a test fails if a new version hides it (the check would otherwise be skipped silently).
- Legacy coffers: while `allow_legacy` is true, the legacy format has no protection against truncation. `upgrade` is not reversible. Mixed coffers (current container, legacy files, e.g. a Bank half-upgraded by hand) are refused until their files are re-encrypted. `read_format_info` reads headers only: it is not an integrity check.
- The keys stay in clear in the configuration file (S6 only protects it from the other users). A password typed at the prompt is still a Python string in memory.
- `password clip`: the clipboard is not cleared if the process is killed during the delay; clipboard managers with a history can keep a copy.
- A process stopped by `SIGKILL` (or a power loss) can't clean its clear directory: it is removed by the next coffer opened in the same place (S1). Directories `.coff_*` left by versions before this one have no pid in their name and are not touched: remove them by hand.
- Sizes, number and dates of the files stay visible in the clear directory (S3): only padding would hide them.
- `commit_on_error=False` doesn't roll back what was flushed before the exception (S10). A real transaction would need to keep a copy of the coffer opened for writing.
- A directory in RAM is limited (`/dev/shm` is 64 MB in a default Docker container): use `temp_dir=` or `PYCOFFER_TMPDIR` for a big coffer.
- After a `fork`, the `filelock` of the coffer is shared with the child: the child must not close the coffer (pycoffer protects the clear directory and the coffer file, not this lock).
- The `.lock` file is removed on close: on POSIX a waiting process may then lock another inode.
  Replace it with a persistent lock.
