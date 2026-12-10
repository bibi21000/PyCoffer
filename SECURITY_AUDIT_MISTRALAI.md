# Security and Robustness Audit Report — pycoffer

**Date:** 2025-12-10
**Scope:** library core (`__init__.py`), coffers (`bank.py`, `store.py`, `market.py`,
`null.py`), configuration (`config.py`), plugins (`password.py`, `crypt.py`,
`rsync.py`, `fido.py`) and CLI interfaces.
**Findings:** HIGH ×3, MEDIUM ×4, LOW ×7 (excluding unaudited dependencies).

---

## 1. Executive summary

pycoffer implements an encrypted "vault"-style storage: tar container encrypted
(AES and/or NaCl) + zstd compression, files extracted in the clear into a temporary
directory while open, plugins (passwords, file encryption, rsync, FIDO2 keys).

The mechanisms protecting **coffer integrity** (atomic write with fsync, hardlink
backup, path-traversal protection, locking) are well designed. On the other hand,
several weaknesses directly affect **confidentiality**: keys in plaintext in a config
file whose permission check is never executed, secrets on the command line, and
pickle/dill deserialization of coffer contents.

---

## 2. Findings

### 2.1 Critical

#### C1 — The 600 permission check on the config file is never executed

- **File:** `config.py:22` (constructor), `config.py:35` (`check_perms`)
- **Observation:** `Config.__init__(filename, chkmode=True)` never stores `chkmode`
  and never calls `check_perms()`. The `coffer_key` / `secure_key` keys are stored
  in plaintext in the YAML (`config.py:96-104`), and a `~/.pycofferrc` in mode 644 is
  silently accepted.
- **Impact:** local leak of encryption keys to any process/account able to read the
  home directory. The documented protection ("user read/write only") is dead code.
- **Fix:** call `self.check_perms()` in `__init__` when `chkmode=True`; create the
  file with 600 if it does not exist; refuse keys in config when permissions are wrong.

#### C2 — `pickle` / `dill` deserialization of coffer contents

- **File:** `__init__.py:600-624` (`_imp_pickle`, `_pickle_dump`, `_pickle_load`)
- **Observation:** the plugin store — including **all data of the password coffer**
  (`password.py`, arcname `.plugins/passwd`) — is serialized with pickle, with an
  automatic fallback to `dill` (capable of serializing executable code).
- **Impact:** if container authenticity is ever bypassed (unauthenticated outer
  encryption, bug, downgrade), a malicious coffer becomes **arbitrary code execution**
  upon opening.
- **Fix:** use a declarative data format (JSON / msgpack). At minimum: remove the
  `dill` fallback and load the pickle only after the container MAC has been verified.

#### C3 — Secrets passed on the command line

- **File:** `password_cli.py:53` (`--password`)
- **Observation:** the password is a click option visible in `ps aux`, shell history
  and session logs. Same risk for the FIDO PIN (`fido.py:321`, `pin` parameter).
- **Fix:** `click.option(..., prompt=True, hide_input=True)` (getpass); never pass
  secrets as process arguments.

### 2.2 Major

#### M1 — `verify_rp_id` always returns `True`

- **File:** `fido.py:117-124`, used at `fido.py:188`
- **Observation:** the WebAuthn client's origin verification is disabled.
- **Impact:** loss of defense in depth; a corrupted `rp_id` in the config triggers
  assertions against arbitrary RPs instead of failing.
- **Fix:** implement the actual verification or remove the hook.

#### M2 — Plaintext data in /tmp with no orphan cleanup

- **File:** `__init__.py:230-245` (`tempfile.mkdtemp`), `store.py` (`secure_open=zstd_open` without key)
- **Observation:** while open, all files are in plaintext under `/tmp/.coff_*`
  (0700, correct). Cleanup on exception and at `close()` is well done, but:
  - a SIGKILL / OOM / power loss leaves the plaintext files behind (no purge of
    orphaned `.coff_*` on next open);
  - `shutil.rmtree` does not actually erase data (journaled filesystem);
  - in `CofferStore`, tmp files are only compressed, not encrypted.
- **Fix:** purge orphans on open, `temp_dir` option on tmpfs, explicit documentation
  of the exposure window.

#### M3 — Plaintext files created with default permissions

- **Files:** `__init__.py:434` (`extractall`), `crypt.py` (`decrypt`)
- **Observation:** extracted/decrypted files are created according to the umask
  (typically 644). In addition, `decrypt` truncates the target **before** validating
  the key: a wrong key leaves a destroyed target file behind.
- **Fix:** create with 0600; decrypt to a temporary file then `os.replace` on success.

#### M4 — Keys printed to stdout at generation time

- **File:** `main_cli.py` (`generate` command, `print(yaml.dump(...))`)
- **Observation:** the coffer key goes to the terminal (scrollback, `tee`, CI logs).
- **Fix:** write directly to the config file with 600; explicit user warning.

### 2.3 Medium

| # | Finding | Location | Impact | Fix |
|---|---------|----------|--------|-----|
| MO1 | Potential deadlock: non-reentrant `threading.Lock`; `flush()` re-acquires the lock held by `file()` | `__init__.py:371, 399` | permanent deadlock | `threading.RLock()` |
| MO2 | Lock file removed after release: race window between processes | `__init__.py:175-186` | concurrent access to the coffer | do not remove the lock, or verify the holder |
| MO3 | Rsync based on mtime only (`<=` → skip); no size or hash check | `rsync.py:71` | silent desynchronization | (mtime, size) pair or hash |
| MO4 | `rsync` / `delete_raw` run outside the coffer lock | `rsync.py:60, 77` | partial file archived on concurrent flush | acquire `coffer_file._lock` |
| MO5 | Files read entirely into memory | `__init__.py:323`, `rsync.py:80`, `crypt.py` | memory DoS on large files (`CofferMarket`: "big files") | chunked copy |
| MO6 | `ldd` on a binary from the current directory | `main_cli.py:121-122` | possible code execution via loader | absolute path to the installed binary |
| MO7 | Coffers opened in `'a'` mode for read-only operations (`show`, `clip`) | `password_cli.py:63, 69` | needless archive rewrite, mtime changed | open in `'r'` |

### 2.4 Minor

| # | Finding | Location |
|---|---------|----------|
| m1 | Broken defaults logic (`ret = {}` overwrites `parser['DEFAULT']`) | `config.py:56-63` |
| m2 | Raw `KeyError` on incomplete YAML section | `config.py:103` |
| m3 | `delete(arcname=None)` looks for a member literally named `"None"` | `__init__.py:483` |
| m4 | Delete confirmation not implemented (only `--force` works) | `main_cli.py:69-73` |
| m5 | FIDO PIN kept in memory with no wipe | `fido.py:22` |
| m6 | `list_rps` prints 8 bytes of derived HMAC to stdout | `fido.py:455` |
| m7 | Clipboard never cleared after `clip` | `password_cli.py` |
| m8 | "Deleted" secrets recoverable in the `*.bak` backup (should be documented) | `__init__.py:296-305` |
| m9 | `mode='w'` overwrites an existing coffer with no backup by default | `__init__.py` |
| m10 | No memory protection (mlock): keys may end up in swap/core dumps | global |

---

## 3. Strengths

- **Crash-resistant atomic write**: temporary file → `fsync` → `os.replace` →
  directory fsync, cleanup on exception (`__init__.py:271-315`).
- **Solid path-traversal protection**: name normalization, rejection of leading `/`,
  `realpath` + `commonpath` against the coffer directory (`__init__.py:31-44`),
  extraction with the tar `data` filter.
- `yaml.safe_load` everywhere (no `yaml.load`).
- Inter-process locking (`filelock`) + thread lock with bounded timeout, tmp/lock
  cleanup in `finally`.
- Key generation via `secrets` / `Crypto.Random`; KDF with salt + pinnable profile
  (`store.py: derive`).

---

## 4. Priority recommendations

1. Actually execute `check_perms` and reject a permissive config (C1).
2. Keep secrets off the command line (C3) and out of `generate` stdout (M4).
3. Replace pickle/dill with a declarative format (C2).
4. 0600 permissions on every plaintext file created + atomic decryption (M3).
5. `RLock` + purge of orphaned tmp directories (MO1, M2).
6. Hash-based rsync synchronization (MO3).

---

## 5. Audit limitations

Effective cryptographic strength depends on the `cofferfile`, `aesfile` and
`naclfile` libraries, which were not part of the audited files:

- container authenticity (is the MAC verified **before** `extractall`?);
- AES mode used by `aesfile` (authenticated GCM, or CBC without HMAC?);
- KDF of `NaclCryptor.derive` (default profile, parameters).

These points determine the conclusions for C2 and the outer layer of `CofferBank`.
A second pass is recommended with those dependencies available.
