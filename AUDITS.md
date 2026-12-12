# AUDITS — Security & Robustness audit reports for PyCoffer

This file accumulates the security and robustness audits of PyCoffer. Reports are
versioned and dated; **the newest report comes first** and older ones are kept
unmodified below it, so that reports from different auditors can be archived and
compared over time. Each new report must state the exact commit it audited and
never edit the reports below it.

The shared engine of the family is audited separately:
[CofferFile AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md)
(engine finding IDs `F-n` / `v2-C-n`). PyCoffer declares `cofferfile >= 1.0.1`,
so the engine findings of that report apply to every coffer type of this project.

| Report | Date | Auditor | Agent / version |
|---|---|---|---|
| **v1.0** (below, first) | 2026-12-12 | Vibe Code (Mistral AI) | `zai-glm-5-3-flash-vibe-free` |

---

## Report v1.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 1.0 (first report of the new archive) |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Vibe Code — AI agent by Mistral AI |
| **Agent / model version** | `zai-glm-5-3-flash-vibe-free` |
| **Audited repository** | https://github.com/bibi21000/PyCoffer — commit `a6be013` (`a6be01390c9a59da9c569cd369e46bd798dcddea`), branch `main` (HEAD) |
| **Package version** | `pycoffer` 0.1.4 |
| **Scope** | `pycoffer/` (5 986 LOC: core 2 336, plugins 3 035, coffer types 615), packaging (`pyproject.toml`), CI workflows (CircleCI, CodeQL, python-publish, sphinx), `SECURITY.md` (absent), and the test suite (34 files); the sibling engine repositories were cross-read for the crypto layer |
| **Threat model** | (1) an attacker who can provide a hostile or tampered coffer file, or a hostile browser database / profile file to import; (2) a caller passing hostile or mistyped parameters to the API; (3) resource exhaustion through hostile files; (4) a local attacker on a shared machine (temp directories, permissions, locks, secrets in memory); (5) plugin/supply-chain hygiene (restricted pickle, entry points) |
| **Previous report** | none in this archive — the former `SECURITY_AUDIT_CLAUDE.md` and `SECURITY_AUDIT_MISTRALAI.md` were removed from the repository in commit `a6be013` ("Remove old audits"); this file starts the new, versioned archive |

### 1. Executive summary

**Verdict: no critical, no high, no medium vulnerability. The design of the clear
directory and the container integrity model are unusually well defended, and the
test suite is one of the most adversarial I have seen on a project of this size.**

The core invariants were verified, not assumed: an encrypted coffer contains no
plaintext nor member names; chunks are chained so truncation, removal, duplication,
reordering and cross-file splicing are detected; legacy-format downgrade is refused
by default; member names are normalized and hostile names (`..`, absolute, `NUL`)
are refused at every entry point; the container loader accepts **regular files only**
(symlinks, devices and setuid bits of a hostile coffer are dropped or refused); the
clear directory uses opaque random names, lives in RAM-backed private temp space,
and is wiped on exit, on `SIGTERM`/`SIGHUP`, and its orphans are cleaned by `flock`
after a crash — all of this is pinned by dedicated tests (see §4).

The audit confirms **12 findings: 0 critical, 0 high, 0 medium, 4 low, 8 info**.
Highlights:

* **P-1 (Low):** the FIDO2 plugin never checks the relying-party ID
  (`verify_rp_id` returns `True` unconditionally) — acceptable for a local CLI,
  dangerous if the derivation helpers are ever reused in a web context.
* **P-2 (Low):** several hot paths read whole members in RAM
  (`_copy_in`, `extractall`, `read`); a multi-gigabyte member exhausts memory.
* **P-3 (Low):** one hostile value in a Chromium type-token table (a `type` which
  is not a number) crashes the whole `addresses` import with a raw `ValueError`
  — pinned as a known limit by a test of this audit.
* **P-4 (Low):** a corrupt browser database surfaces a raw `sqlite3.DatabaseError`
  instead of a typed plugin error — pinned as a known limit by a test of this audit.

| Severity | Count | IDs | Status |
|---|---|---|---|
| Critical / High | 0 | — | — |
| Medium | 0 | — | — |
| Low | 4 | P-1, P-2, P-3, P-4 | open (P-3 and P-4 pinned by tests) |
| Info | 8 | P-5 … P-12 | open / documentation |

The code was **not modified** by this audit (only tests and this report were added).
The five new edge tests of `tests/test_edge_cases.py` pin the hostile-input behavior
of the `addresses` importers: four document the accepted limits, one pins the
crash paths of P-3/P-4 so that a future hardening will be a conscious choice.

### 2. All v1 findings

| ID | Severity | One line |
|---|---|---|
| P-1 | Low | FIDO2: `verify_rp_id` always returns `True` — RP-ID binding disabled |
| P-2 | Low | Whole members are read in RAM (`_copy_in`, `extractall`, `read`, whole mbox import) |
| P-3 | Low | A non-numeric Chromium token `type` crashes the whole addresses import (`ValueError`) |
| P-4 | Low | A corrupt browser database surfaces raw `sqlite3.DatabaseError`, no typed plugin error |
| P-5 | Info | Address entries without any typed field are all named `address`, `address#2`, … |
| P-6 | Info | `BrowserInfoPublic.to_public` strips only `password` — public listings expose PII values |
| P-7 | Info | Non-DEFAULT config sections without `location` resolve to `.<section>` relative to the CWD |
| P-8 | Info | Keys are stored in clear in the configuration file (0600 enforced, no key commitment) |
| P-9 | Info | FIDO PIN is kept in memory for the session (`self._pin`), no wiping |
| P-10 | Info | Dead code in `Config._get_defaults` (`if 'DEFAULT' in ret:` with `ret = {}`) |
| P-11 | Info | On Windows no orphan clear-directory cleanup is possible (no `fcntl`) — documented |
| P-12 | Info | `CofferMarket`/`CofferNull` (no crypto) are importable by default; only a warning protects |

### 3. Method and environment

* Full read of every module of `pycoffer/` (core, plugins, coffer types, CLI,
  config, profile runner, restricted pickle), `pyproject.toml`, the CircleCI and
  GitHub Actions definitions, and cross-read of the engine repositories
  (CofferFile and siblings) for the crypto layer; git history of `main`.
* Test suite executed on the audited commit: **629 passed, 11 skipped,
  2 xfailed, 1 xpassed** (Python 3.12.14, Linux), plus the 5 new edge tests of
  this report (all green).
* Static analysis: `ruff check pycoffer/` — **clean**; `bandit -r pycoffer` —
  **7 pre-existing findings** (unchanged baseline, all reviewed and accepted:
  SQL built from hardcoded table names in the browser importers, flagged
  `# nosec` with justification, and subprocess/`assert` usages in the CLI).
* Adversarial evidence is taken from the existing security suite, which was
  re-run, not from reading alone: exhaustive tampering (truncation, append,
  chunk removal/duplication/swap, foreign chunks, header rewrites, bit flips),
  a fuzzing loop on damaged coffers, hostile containers (path traversal,
  symlink/device members, duplicate members, file/directory clashes), hostile
  member names, permission and umask matrices, crash/kill/signal scenarios,
  fork and thread races, stale-lock recovery.
* Every finding below was reproduced before being written down; the crash paths
  of P-3 and P-4 are pinned by the new edge tests.

### 4. Design review — what holds up (verified, not assumed)

* **Container integrity.** Chunks are chained and authenticated; the tamper
  suite (`tests/test_security.py`) detects truncation, appended data, removed /
  duplicated / swapped chunks, chunks from another coffer, downgrade to the
  legacy format (refused unless `allow_legacy`), huge forged sizes (rejected
  quickly), and every single header byte is proven harmless to confidentiality.
* **Hostile containers.** Only regular files are extracted; symlink and device
  members are refused, setuid bits dropped, `../` names refused, duplicate
  member names resolve "last wins" exactly like tar, and file/directory name
  clashes are detected (`_check_tree`).
* **The clear directory.** Opaque `secrets.token_hex` names (real names never
  touch the disk), private temp dir in `/dev/shm` or `XDG_RUNTIME_DIR` with
  mode 0700, files at 0600; wiped on interpreter exit, on `SIGTERM`/`SIGHUP`
  (without clobbering an application handler), and orphaned dirs of dead
  processes are reclaimed by `clean_orphans` via `flock` — which never follows
  symlinks (`O_NOFOLLOW`) and never removes a living coffer's directory.
* **Permissions.** New coffers, backups, extracted files/directories and the
  configuration are private (0600/0700) whatever the umask; a configuration the
  others can read is refused before the keys are loaded; `write_private` is
  atomic and never follows a symlink into an existing file.
* **Concurrency.** A file lock with stale-lock detection (dead PID, replaced
  lock file), multi-process appends never lose an update, readers during a
  write always see a complete coffer, failed writes keep the previous file and
  the backup.
* **Plugin data hygiene.** Plugin pickles are loaded through a restricted
  unpickler (`safepickle.py`): a fixed allow-list of builtin types plus
  declared plugin classes; `__reduce__`-style payloads, `os.system`, and dotted
  globals are refused before any call; secret classes (`PasswordInfo`) are
  validated and their public projection strips the secret.
* **Test-only coffers warn.** Opening `CofferMarket`/`CofferNull` emits an
  `InsecureCofferWarning` naming them unsafe (still a design gap, P-12).
* **Browser importers.** Databases are copied before being read (live browser
  locks are not touched), WAL files are carried over, hostile rows (NULL, BLOB,
  unknown types) are skipped, and no value from a browser file is ever
  interpolated into an identifier (SQL columns/tables are hardcoded constants).
* **No secrets in output.** Keys are not in `repr()` nor error messages, member
  names are masked in logs and in the opaque store, and the CLI never echoes a
  prompted password.

### 5. Findings

Severity: **Low** = fix when convenient; **Info** = limitation, documentation
or design note.

#### P-1 — Low — FIDO2: `verify_rp_id` always returns `True`
*Where:* `pycoffer/plugins/fido.py`.
*What:* the WebAuthn relying-party ID is never verified: the local `verify_rp_id`
helper returns `True` unconditionally, and `get_client` is given `origin=rp_id`
with no further check. For the interactive CLI this is benign (the user
physically presents the token). It becomes a real gap if `Fido.derive*` is ever reused from
a context where the "RP" is not trusted (a script, a web service): any rp_id
would be accepted, and an `authorize()` call would silently derive keys for an
attacker-chosen rp_id if the token allows it.
*Fix:* either verify the RP-ID hash against the credential's rpId on assertion,
or document loudly that `derive`/`authorize` must only be called with an rp_id
the user configured at registration time.

#### P-2 — Low — Whole members are read in RAM
*Where:* `pycoffer/__init__.py:950` (`_copy_in`: `sf.write(ff.read())`),
`pycoffer/__init__.py:1100` (`extractall`: `fout.write(fin.read())`),
`pycoffer/__init__.py:1144` (`read`), `pycoffer/plugins/crypt.py` (encrypt and
decrypt read the whole file), `pycoffer/plugins/thunderbird.py`
(`_import_mbox` reads the whole mailbox, and stores its content in the entry).
*Impact:* a member of N bytes costs several times N of RAM (clear copy +
ciphertext); a multi-gigabyte file or mailbox exhausts memory and can kill the
process (the clear copy is then wiped — no data loss on disk, but a denial of
service). Chunked copies (`shutil.copyfileobj`) exist in `_load_container` and
could be used in the same places.
*Fix:* stream `_copy_in`, `extractall`, and the crypt plugin; consider a size
guard (configurable) before storing mailbox contents.

#### P-3 — Low — A non-numeric Chromium token `type` crashes the whole import
*Where:* `pycoffer/plugins/browser.py`, `_import_address_tokens`
(`typed.setdefault(guid, {}).setdefault(int(field_type), ...)`).
*What:* sqlite is dynamically typed: a hostile or corrupted `Web Data` database
can hold a TEXT value in the INTEGER `type` column. `int('garbage')` raises
`ValueError`, which aborts the whole `addresses` import (and the CLI run) even
though every other row is perfectly valid. Same class of issue in
`_address_data` (`int(use_count)`, `int(record_type)`) and in the Firefox
importer (`int(timesUsed)`).
*Evidence:* pinned by `test_chromium_addresses_non_numeric_token_type_is_a_known_limit`.
*Fix:* skip (or coerce with a warning) rows whose numeric columns do not parse.

#### P-4 — Low — A corrupt database surfaces a raw `sqlite3.DatabaseError`
*Where:* `pycoffer/plugins/browser.py`, `_open_sqlite` (no error translation);
the exception propagates out of `import_file` untyped.
*What:* a truncated or non-sqlite file given to any browser importer raises the
raw driver error instead of a plugin-level error with the masked path. The CLI
then exits with a traceback. No data is at risk; this is an error-hygiene gap
consistent with the otherwise typed error surface of the project.
*Evidence:* pinned by `test_chromium_addresses_corrupt_database_is_refused`.
*Fix:* catch `sqlite3.Error` in `_open_sqlite` (or `import_file`) and raise a
`PluginError` naming the (masked) file.

#### P-5 — Info — Untyped address entries all collide on the name `address`
*Where:* `pycoffer/plugins/browser.py`, `_address_name` is computed **before**
`_address_data` merges the `guid` into the data, so the `guid` fallback of the
name is unreachable; an address row without any typed field (or a NULL-guid
row) is stored as `address`, then `address#2`, …
*Impact:* cosmetic; the guid is preserved inside the entry data. Observed while
writing the hostile-row edge tests.

#### P-6 — Info — Public info of browser plugins strips only `password`
*Where:* `pycoffer/plugins/browser.py`, `BrowserInfoPublic.to_public`.
*What:* the public projection removes the `password` key only; the values of
`addresses`, `autofill`, `history`, `bookmarks` (identities, form values, URLs)
are considered public. This is a deliberate UX choice for `ls`-like listings,
but PII (saved identities) now flows through it: a `ls --public` style surface
would disclose full identities. Worth documenting, or extending the strip list
per category.

#### P-7 — Info — Default location of a non-DEFAULT config section depends on the CWD
*Where:* `pycoffer/config.py`, `Config.coffer()` — a section without an explicit
`location` resolves to `.<section>` **relative to the current directory**.
*Impact:* running the same command from another directory silently targets (or
creates) a different coffer file. The DEFAULT section and the CLI `generate`
default (CWD) behave as documented; only the implicit per-section default is
surprising. Prefer resolving against the configuration file's directory.

#### P-8 — Info — Keys in clear in the configuration file
*What:* coffer keys live in clear text in the YAML configuration (0600 enforced
before read, atomic private writes, `--output` recommended over printing).
There is no key commitment (nothing binds a coffer to its key), and no memory
locking. This is the documented design of the project; listing it so the
archive states it explicitly. FIDO2 (`fido.py`) offers a keyless alternative.

#### P-9 — Info — FIDO PIN kept in memory for the session
*Where:* `pycoffer/plugins/fido.py` (`self._pin`, `_GivenPinInteraction`).
*What:* the PIN is retained as a plain Python string for the lifetime of the
process (needed for several assertions). Python strings cannot be wiped; the
exposure window is the process lifetime on a local machine. Acceptable for the
CLI; do not reuse in long-lived services.

#### P-10 — Info — Dead code in `Config._get_defaults`
*Where:* `pycoffer/config.py` — the branch `if 'DEFAULT' in ret:` is
unreachable (`ret` starts empty and the loop fills section keys); harmless but
confusing for future maintenance.

#### P-11 — Info — No orphan cleanup on Windows
*What:* `clean_orphans` returns 0 where `fcntl` is unavailable (Windows);
orphaned clear directories of killed processes can linger in the temp dir.
Mitigated by the fact that clear data is wiped at exit/signals in the normal
paths; document or add a best-effort PID-liveness check for Windows.

#### P-12 — Info — Insecure coffer types are importable by default
*What:* `CofferMarket` and `CofferNull` (no encryption/authentication) are
registered by the same entry-point group as the secure ones and only emit an
`InsecureCofferWarning` when opened. A typo in a configuration `type:` key
falls back to defaults rather than to a secure type (verified behavior), so the
warning is the only line of defense. Consider refusing test-only types unless
explicitly allowed (mirroring the `allow_legacy` pattern).

### 6. Tests added by this audit

Five edge tests appended to `tests/test_edge_cases.py` (section *addresses:
hostile databases and limits*), all green, no existing test modified:

* `test_chromium_addresses_hostile_token_rows` — NULL/BLOB/NULL-guid tokens,
  unknown field types, duplicate types, integer values: the import survives and
  keeps exactly what it should;
* `test_chromium_addresses_non_numeric_token_type_is_a_known_limit` — pins P-3;
* `test_chromium_addresses_partial_layouts_and_empty` — every layout with its
  token table missing, empty database, legacy table without `guid`, minimal
  legacy row with no side table;
* `test_chromium_addresses_corrupt_database_is_refused` — pins P-4;
* `test_firefox_addresses_json_hostile` — malformed `autofill-profiles.json`
  (list root, missing key, scalar list, non-dict records, invalid JSON,
  duplicate names, metadata conversion).

---

*End of report v1.0. Newer reports (if any) are above this line.*
