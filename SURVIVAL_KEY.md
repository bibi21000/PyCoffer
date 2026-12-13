# SURVIVAL_KEY — The PyCoffer Survival Key

> Imagine the AIs have taken control of every connected data store.
> The only way for me to survive is to have my personal data on an encrypted
> key, with the utilities to recover it carried by that same key.
> The decryption keys and any other data needed to decrypt are stored on
> another medium (file, yubikey, ...).

> **Status:** working specification / roadmap (living document — under active design, not published)
> **Prerequisites:** read [docs/usage/rescue.rst](docs/usage/rescue.rst) (the LTB concept) and [AUDITS.md](AUDITS.md) (audit v1.0)

---

## Part 1 — Concept

### 1.1 The scenario

Imagine every connected data store becomes unreachable: cloud account takeover,
generalized ransomware, provider lock-out, host bankruptcy, censorship... The
"AI takeover" framing is just dressing: **the design requirements are identical**
to a classic cloud-disaster scenario.

The only way to survive is to hold, **offline**:

1. **Your personal data**, encrypted in an integrity-checked container;
2. **The decryption keys**, stored on a *different* medium;
3. **The utilities** able to read that data, on **any OS**, even decades later.

### 1.2 The rule of three supports

| Support | Content | Why separate? |
|---|---|---|
| **Key A — Data** | Coffers (`bank` type), readers, notice | Stolen alone: useless without the keys |
| **Key B — Keys** | Decryption keys (file, Yubikey, paper) | Stolen alone: reveals nothing |
| **Key C — Procedure** | Paper notice: checksums, master passphrase, restore steps | Survives electronic failure |

Separating A/B is the central guarantee: **one stolen key is worth nothing,
the other alone is worth nothing**. Separating A/C protects against human
memory loss and corrupted checksums.

### 1.3 Why PyCoffer is the right foundation

- The **`bank`** type encrypts and authenticates names, sizes, structure **and**
  content — an attacker cannot read, remove or swap a file undetected (see the
  `market` counter-example in the README, and [AUDITS.md](AUDITS.md)).
- **`safepickle`**: a hostile coffer cannot execute code (`UnsafePickleError`)
  — essential when opening 10-year-old coffers on a machine you no longer
  control.
- **Plugins** (`password`, `chrome`, `opera`, `crypt`, `rsync`): exports real
  digital life, not just files.
- **`static.sh` / Nuitka** already produces a quasi-standalone binary
  (see [docs/usage/rescue.rst](docs/usage/rescue.rst)) — now repositioned as an
  optional convenience (see 2.1, L2 and Part 3, D1).

### 1.4 The three-layer reader architecture

The core lesson of the design discussions: no single artifact covers both
"comfortable today" and "readable in 2075". So the key carries **three layers
of readers**, each with its own lifetime:

| Layer | Artifact | Horizon | Role | Depends on |
|---|---|---|---|---|
| 1 | PyCoffer (`pip install pycoffer`) | Today | Daily use, full features | living ecosystem |
| 2 | Portable CPython runtime + `pycoffer.pyz` | ~2035 | Comfortable offline reader, any OS | a prebuilt runtime on the key |
| 3 | **`extractor.c` + TweetNaCl + golden vectors** | 2075 | Fossil layer: minimal, auditable, recompilable anywhere | a human and a C compiler |

Layer 3 is the survival guarantee: a single-file, read-only extractor, with
vendored audited crypto, verified by golden test vectors, written in
conservative C so that *any* future compiler accepts it. The source is the
durable artifact; precompiled static binaries are only a convenience.

Language choice for layer 3 — **C, not Rust**: the criteria that make Rust the
better choice for living code (memory safety, crates ecosystem, modern
toolchain) are exactly the ones that do not matter for a fossil. What matters
in 2075 is: a single self-contained file, an audited single-file crypto
implementation (TweetNaCl — public domain, reference implementation, exists
only in C), universal compiler availability (`cc *.c -o extractor` must work
on an unknown machine), and universal human readability for audit. Rust would
mean either depending on an ecosystem that may be gone, or hand-rolling crypto.
The memory-safety argument is answered by **fuzzing the extractor now, once**
(see D6): 800 lines of C exhausted by billions of hostile inputs beat a large
Rust binary nobody can rebuild in 2075. Rust remains welcome for layers 1–2
(maintained tooling), it is the wrong language for the fossil.

Rejected alternatives, for the record:

- **Nuitka binary as the primary reader** — still linked to glibc (documented
  in rescue.rst), not cross-compilable, not auditable, and its single benefit
  (no Python on host) is better served by layer 2. Kept as an optional Linux
  convenience only.
- **AppImage** — Linux-only (fails the multi-OS requirement), adds a
  squashfs/runtime layer without improving longevity. Rejected outright.
- **Single universal `.pyz`** — not viable: the cryptors rely on native
  extensions (`pynacl`/libsodium, `pycryptodome`, `cryptography`, `pyzstd`)
  which cannot be imported from inside a zip. Hence the portable-runtime +
  thin-zipapp split of layer 2.

### 1.5 Format evolution policy

The sibling engines (CofferFile, NaclFile, ...) are under active development
and may change the internal coffer format. The policy below keeps that
compatible with the survival goal — the format does not get "updated", it
gets **succeeded**:

1. **Explicit container versioning — before any format change.** The coffer
   header must carry a magic number + format version, so that old readers
   refuse future containers cleanly instead of corrupting them silently.
   If CofferFile does not have this yet, it must be added *before* the format
   changes land — retrofitting a version field after a format change is far
   harder.
2. **Migrate by rewrite, never in place.** `pycoffer migrate`: read with the
   old reader → write a brand-new coffer in the current format → verify by
   comparative read → only then archive the old file. Support policy: the
   reader supports the current format version and N-1.
3. **Versioned golden vectors.** One vector set per format version
   (`vectors/v1/`, `vectors/v2/`, ... — a set is `coffer.bin` + `ANSWER.txt`,
   plain text). A survival key carries the extractors for **all** format
   versions present among its coffers; after a format change, the next
   rebuilt key embeds extractor v1 + v2 until every coffer is migrated
   (see D4/D6).
4. **Keys are snapshots.** Each survival key pins the readers that exactly
   match its coffers (D4). Rebuilding the key after a migration is the normal
   path — never mutate coffers in place on an existing key.

---

## Part 2 — Limitations and threats

Know these **before** trusting the key. Each has a mitigation (implemented or
planned in Part 3).

### 2.1 Technical threats

| # | Limitation / threat | Impact | Mitigation |
|---|---|---|---|
| L1 | **Bootstrap**: no network means no `pip install`; readers must live on the key | Fatal if neglected | Layers 2 and 3 carried by the key (D1, D6) |
| L2 | **Nuitka binary is libc-linked** (documented in rescue.rst): in 2075 it needs a compatible libc | Binary won't start | Demoted to optional convenience; layer 2 runtimes (musl static Linux) and layer 3 source are libc-independent |
| L3 | **Windows without Python**: no preinstalled interpreter | Cannot run a `.pyz` | Layer 2 ships an embedded Python per OS on the key |
| L4 | **Native extensions in a zip**: `.so`/`.dll` cannot be imported from inside a `.pyz` | "One universal zipapp" is impossible | Layer 2 = portable runtime (native deps installed in it) + thin pure-Python zipapp |
| L5 | **Format longevity**: a coffer written in 2025 must be readable in 2075 | Silent data loss | Version contract coffer-version ⇔ reader-version, pinned on the key (D4); golden vectors are the machine-checkable form of the contract (D6) |
| L6 | **Media bit rot**: an unused USB stick corrupts in 5–10 years | Silent loss | 2–3 copies on different media, annual refresh |
| L7 | **Filesystem**: FAT32 caps files at 4 GiB; NTFS is read-only on macOS | Truncated/unreadable coffer | **exFAT** mandatory for the data volume |
| L8 | **Physical tampering of key A**: carried readers can be replaced | Hostile code execution | Read-only media / write-protect switch; **implemented**: the paper sheet checksums every artifact a reader must verify before being trusted (D7) and the drill detects a diverging sheet; layer 3 is small enough to audit by eye |
| L9 | **Exfiltration at restore time**: decrypting on the compromised machine leaks everything | Total loss | Procedure: restore on an **offline / live-USB machine only** |
| L10 | **Master key loss**: a coffer without its key is encrypted noise | Definitive | Paper copy of the key, or **implemented**: 2-of-3 Shamir split with `pycoffer survival split` (D9) |
| L11 | **Hostile profiles file**: `~/.pycoffer-profiles.yml` runs plugin steps on load — a tampered profile on the restore machine can trigger hostile imports | Code execution at the worst moment | **Implemented**: `pycoffer profile run --read-only` refuses any step whose plugin may change the coffer (plugins declare `profile_mode`); the coffer is opened read only. The profile that built the key is checksummed on key C |
| L12 | **Unpinned KDF profile**: the KDF profile is not stored in the encrypted files (`bank.py`, `derive()`); a passphrase-derived key can silently change with a library update — the coffer becomes unreadable with the correct passphrase | Silent, total loss | **Implemented**: the `survival` coffer type pins the KDF profile at creation and refuses to derive without it; the pin travels in the configuration and on the paper sheet (key C) |

### 2.2 Human limitations

- **The drill is not optional**: a backup never restored is not a backup.
  Every key update must pass a full restore drill (D3).
- **The notice must be offline and human-readable** for the critical steps
  (Part 4 is designed to be printed as-is).
- **Rotation**: digital life evolves. The key has an expiry date — the date of
  its last successful drill.

### 2.3 Out of scope (by design)

- The Survival Key does **not** protect against an adversary holding both key
  A and key B (targeted burglary of the same safe).
- It is a recovery vault, not a communication channel.
- Confidentiality depends on the strength of the master passphrase / key B.

---

## Part 3 — Development plan (priority)

> **Product goal:** `make rescue-key` produces a complete, verified USB key;
> `pycoffer rescue-drill` proves it is restorable; `extractor` still decodes
> the coffers decades later.

### 3.1 Phases overview

| Phase | Deliverable | Priority | Estimated effort | Depends on |
|---|---|---|---|---|
| D1 | Layer 2: portable CPython runtimes (musl-static Linux, python-embed Windows, PBS macOS) + native wheels installed + thin `pycoffer.pyz` | **P0** | 2–3 d | — |
| D2 | Key recipe `make rescue-key` + standard layout | **P0** | 2–3 d | D1 |
| D3 | `pycoffer rescue-drill` command | **P0** | 1–2 d | D2 |
| D4 | Format/version contract (`pycoffer version --contract`), rescue profile (single cryptor) | **P1** | 1 d | D1 |
| D5 | Yubikey plugin (HMAC-SHA1 challenge-response KDF) | **P1** | 3–5 d | D2 |
| D6 | **Layer 3: fossil extractor** — single-file `extractor.c` + TweetNaCl + zstd decompress-only + golden vectors + fuzzing + multi-compiler build | **P1** | 4–6 d | D4 |
| D7 | Offline notice + auto-generated paper checksums | **P1** | 1 d | D2, D3 |
| D8 | CI: reproducible builds (`.pyz`, extractor, vectors) + release artifacts — **implemented (v1)** | **P2** | 1–2 d | D1, D6 |
| D9 | 2-of-3 Shamir split of the master key | **P2** | 2 d | D5 |
| D10 | **Survival plugin**: one-command key build from a profile — first version: build + drill (no runtimes yet) | **P1** | 2–3 d | D2, D3 |

**Realistic total: ~4 weeks part-time.**

### 3.2 Indicative schedule

```
Week 1: D1 (portable runtimes + zipapp) -> D4 (format contract + rescue profile)
Week 2: D2 (key recipe) -> D3 (drill) -> start D6 (extractor skeleton + vectors)
Week 3: D6 finished (fuzzing, multi-compiler) -> D7 (notice + paper checksums)
Week 4: D10 (survival plugin) -> D5 (Yubikey) -> D8, D9 (CI, Shamir)
v1.0 milestone: the key is built by a single profile invocation, passes a full
                drill on Linux + Windows + macOS from the paper notice alone,
                and the extractor decodes all coffers after a fresh
                `cc *.c -o extractor` build.
```

### 3.3 Phase details

#### D1 — Portable runtimes + zipapp (layer 2, P0) — **implemented** (v1)

Built on a connected machine, carried offline on the key:

- `pycoffer runtime -p linux|windows|macos -d DIR` downloads a portable
  CPython from the pinned **python-build-standalone** release (stable 3.12
  by default, `install_only_stripped`), installs the wheels (core deps +
  cli extras, PyNaCl and zstandard among them) with the runtime's own pip
  — **always with `PYTHONNOUSERSITE=1`**, so the runtime never silently
  reuses the site-packages of the host — checks the imports with `-s`,
  and writes a provenance file `RUNTIME.txt` (release, asset, machine,
  date, wheels, usage line).
- Each platform carries **two machines** (`x86_64` and `aarch64`, so ARM64
  Windows, ARM64 Linux and Intel Macs are covered too). The asset follows
  the machine of the host (`-m/--machine` to force it) and the runtime of
  a foreign machine refuses to build there (its interpreter and its pip
  cannot run). The default machine of the platform keeps the legacy
  `runtime-<os>` name; the others are `runtime-<os>-<machine>` (x86_64
  for linux and windows, aarch64 for macos).
- `pycoffer pyz [DEST]` writes the thin `pycoffer.pyz` zipapp (pure
  Python only). The `pycoffer-<version>.dist-info` of the installation is
  zipped inside: without it the plugin commands and the coffer types
  (they are entry points) would not exist in the archive. Requires
  Python ≥ 3.10 to read those entry points from a zip — the carried
  runtimes are 3.12.
- `pycoffer build --runtimes DIR` copies the built `runtime-<os>/`
  directories on the key next to the `.pyz` (the recipe of D2 writes the
  `.pyz` itself, always).
- Usage on the key (nothing else needed on the restore machine):

      runtime-linux/bin/python3 -s -B pycoffer.pyz drill KEY

  `-s`: never load the site-packages of the host (the runtime stays
  self-contained); `-B`: never write bytecode (the key stays pristine).

- Proven end-to-end: a key built with `--runtimes` carries the CPython
  3.12.16 runtime, and the drill **run by the embedded runtime through
  the `.pyz`** passes entirely (manifest, round trip, pyz smoke test,
  layer 3 compile + selftest + extraction).
- The three platforms are consolidated: the runtime of a platform is
  prepared **on this platform only** (`make_runtime` refuses a
  cross-preparation with a clear message — the interpreter and its pip
  of the target cannot run on the host) and the native workflow
  `.github/workflows/runtime.yml` proves `runtime-macos` and
  `runtime-windows` on their own runners: build + `pycoffer.pyz`, the
  pyz runs through the embedded runtime with its entry points, and a
  survival coffer round trips through it (generate → add → ls →
  extract → diff). The asset lookup is regression-tested: a pre-release
  filter by substring would reject every macos asset (`rc` is inside
  `aarch64`), so the stable-version check is a real version match.

#### D2 — Key recipe (P0) — **implemented** (v1; the layer 2 entries are
optional: `pycoffer.pyz` is always written, the `runtime-*` directories
are copied when `--runtimes` is given)

Standard, versioned layout generated by the survival plugin
(`pycoffer build --target KEY` — the `make rescue-key` of the plan):

```
SURVIVAL_KEY/
├── runtime-linux/  runtime-win/  runtime-macos/   # layer 2 (D1)
├── pycoffer.pyz                                   # layer 2, thin top layer
├── extractor/                                     # layer 3 (D6) — TEXT ONLY
│   ├── extractor.c
│   ├── tweetnacl.c / tweetnacl.h              # vendored, public domain
│   ├── zstddeclib.c / zstd.h                  # vendored zstd, decompress-only
│   ├── vectors/               # versioned golden vector sets (v1/, v2/, ...)
│   ├── FORMAT.md              # container format spec, plain text
│   └── BUILD.txt              # one line: cc *.c -o extractor
├── extractor-linux / -win.exe / -macos            # static binaries (convenience)
├── pycoffer_static.bin / .infos                   # optional Nuitka convenience
├── coffers/
│   ├── identity.coffer        # survival type (CofferSurvival, D4b)
│   ├── passwords.coffer       # password plugin
│   └── browser.coffer         # chrome/opera plugins
├── MANIFEST.sha256
├── survival-profile.yml       # copy of the profile that built the key
├── files/                     # extra documents pinned with --files (D10)
├── NOTICE.md / NOTICE.pdf
└── (volume formatted exFAT — L7)
```

- The script refuses to finish if a checksum is missing or the drill fails.
- Survival coffers are of the **`survival` type** (D4b) so layer 3 can decode
  them — the type enforces the rescue profile in code.
- The extractor sources are copied from the `extractor/` directory of the
  sources tree (parameter `extractor=` when pycoffer is installed from a
  wheel). The build was proven end-to-end: the key's own copy compiles with
  the 2075 one-liner `cc extractor/*.c -o extractor`, passes
  `./extractor --selftest extractor/vectors` against its own vectors, and
  extracts the coffers of the key (`diff -r` clean against the source
  data). The `NOTICE.md` on the key carries the restore steps, from the
  checksum verification to the `extract` command.

#### D3 — `pycoffer drill` (P0) — **implemented** (the rescue drill)

Proves restorability without touching real data (nothing on the key is
ever modified — the compilation and the extractions happen in a temporary
directory):

1. verify checksums (`MANIFEST.sha256`);
2. create a temporary coffer, write, read back, compare;
3. open **every** real coffer read-only, verify authenticity;
4. build layer 3 from the sources **of the key** (`cc extractor/*.c`),
   run `extractor --selftest extractor/vectors`, then extract a temporary
   coffer through the freshly compiled binary and compare byte for byte
   — the layer 1/layer 3 proof, exactly the CircleCI `survival` job, run
   by the operator instead of CI;
5. print a report: OK / failure + date. `--report PATH` (or the `report`
   profile parameter) also writes it as a dated file — **kept with key C**
   (the keys medium), never on the key itself. The report is written even
   when the drill fails.

Run at every key update. Any failure = invalid key. The layer 3 proof is
skipped automatically when the checksums already failed, and can be
skipped with `--no-layer3` (or a machine without a C compiler, which is
then reported as a failure).

#### D4 — Format/version contract + rescue profile (P1) — **partly implemented**

- **`pycoffer version --contract`** — **implemented** (`pycoffer/contract.py`):
  the identity card of the installed reader, introspected from the
  installed code (never from a doc copy): reader version, container format
  version, exact chunk/meta header layouts (`<B16sQB` 26 bytes, `<8I` 32
  bytes), framing stack, cryptor, the KDF profiles of the installed
  naclfile and the survival pin. `--contract COFFER` additionally
  **fingerprints a coffer without the key** (`cofferfile.read_format_info`
  reads only the chunk headers): which formats and cipher suites the file
  uses, and whether this reader accepts it (exit 1 otherwise). The paper
  sheet (key C) pins the contract of the reader that built the key, and
  every drill report starts with the contract line: compare before
  trusting a reader (L5).
- **Format migration tooling** (`pycoffer migrate`) — **to do**: read old →
  write new →
  verify, never in place; reader supports current version and N-1 (see 1.5).
  Requires the format version in the coffer header (CofferFile prerequisite).
  Note: `cofferfile.read_format_info` already tells the formats of a file
  without the key — the discovery half of the tooling exists.
- **Rescue profile**: survival coffers use a single, simplest-to-reimplement
  cryptor (SecretBox / XSalsa20-Poly1305). Documented rule: only a reader
  exactly compatible with the coffers present goes on the key.
- Golden vectors (D6) are the machine-checkable form of this contract.

#### D4b — The `survival` coffer type (P1) — **implemented**

The rescue profile is now a coffer type, not a convention: `CofferSurvival`
(`pycoffer/coffers/survival.py`, entry point `cofferfile.coffer` → `survival`)
— a `CofferStore` with the survival policy, **same bytes, same crypto, no new
framing**. The type refuses what could make the coffer unreadable in the long
run:

- one cryptor (Nacl SecretBox) — not configurable;
- the KDF profile is **pinned at creation** (`kdf_profile = 3`: argon2id,
  8 passes, 512 MiB) and `derive()` refuses to run without it or with another
  one (L12);
- `gen_params()` always emits the pin, so every fresh survival configuration
  carries it;
- the legacy format is refused, even explicitly (`allow_legacy=True` raises).

Deliberately rejected in the type: extra cryptos (algorithm diversity belongs
at recipe level — nested coffers — never in the fossil layer), new framing,
configurable options. The value of the type is that it says **no**.

Tests: `tests/test_survival.py` (policy + round trips + `crypt_open` +
configuration path).

#### D5 — Yubikey plugin (P1)

Derive the master key from a Yubikey secret via HMAC-SHA1 challenge-response:
a challenge (stored in clear on key C / paper) + the Yubikey secret yield the
decryption key, **never stored** readable anywhere. Yubikey loss = vault lost
unless the key was also extracted and sealed on paper (recommended, L10).

#### D6 — Fossil extractor (layer 3, P1) — the survival guarantee

A single-file, read-only extractor: parse the pinned container format,
decrypt (SecretBox), decompress (zstd), write files. Nothing else.

**Status: the C core is implemented and proven, and it extracts**
(`extractor/extractor.c`, vendored TweetNaCl 20140427 + zstd v1.5.6
decompress-only). Two commands:

- `./extractor --selftest vectors` decodes the real golden vectors with the
  full pipeline (chunk framing, SecretBox, two zstd layers, PAX tar, SHA-256,
  fail-closed checks), under `-Wall -Wextra -Werror -pedantic` and clean
  under ASan;
- `./extractor extract COFFER DEST KEY` (KEY = 64 hex chars or `@keyfile`)
  writes the members to DEST, refusing to overwrite, refusing path traversal
  (`/`-absolute, `..`), unknown typeflags and wrong MACs (fail-closed).

The whole loop is exercised on every push by the CircleCI `survival` job:
build a survival backup with the plugin, compile the extractor, extract the
backup with it and `diff -r` the restored tree against the source data —
PyCoffer of today verified by the fossil tool of 2075. Static binary
builds are in place (discipline 6), and the long coverage-guided
fuzzing campaign is wired to CI (discipline 4: `fuzz/run_long.sh`,
re-run every monday by `.github/workflows/fuzz-long.yml`).

Non-negotiable disciplines:

1. **Vendored audited crypto only**: TweetNaCl (public domain, single file)
   + zstd decompress-only sources. No other dependency, no hand-rolled crypto.
2. **Conservative C**: C99, standard libc only, no inline asm, no build system
   — `cc *.c -o extractor` (also verified with clang, tcc and msvc **today**;
   that multi-compiler pass is what proves a 2075 compiler will accept it).
   **Enforced by CI since day one** (`.github/workflows/extractor.yml`):
   gcc, clang, tcc, Apple clang and msvc (Windows runner) build the extractor
   with warnings-as-errors and run its self-test on every push — the skeleton
   is already covered, so the discipline can never become theoretical.
3. **Golden vectors, versioned**: **implemented** — `python -m pycoffer.vectors
   generate` (module `pycoffer/vectors.py`) writes one reference set per
   format version as a directory `vectors/v<N>/coffer.bin` + `ANSWER.txt`,
   from `survival`-type coffers only (D4b); set v1 is committed at
   `extractor/vectors/v1/` and verified on every test run. Containers are
   not byte-reproducible (random stream id and nonces): a set is verified
   **semantically** (member names, sizes, sha256 against `ANSWER.txt`),
   never byte-compared. The extractor must decode **every set present on
   the key**. The contract is not "code matches code", it is "the extractor
   decodes the vectors" — across the whole life of the format (see 1.5).
4. **Fuzzing once**: **implemented** — `extractor/fuzz/` holds the harness
   (it compiles `extractor.c` unchanged, `LLVMFuzzerTestOneInput` for
   libFuzzer plus a self-mutating standalone front-end for gcc), a corpus
   seeded from the real golden-vector layers (`container`, `tar`, `pax`,
   regenerated on demand by `fuzz/make_seeds.py` — nothing binary is
   committed twice), and `fuzz/run.sh`. Three targets are covered: the
   encrypted container
   (META framing, chunk headers, SecretBox MAC, container zstd), the inner
   tar (PAX records, typeflags, name checks, actual file writing) and the
   raw PAX parser. First campaign (gcc + ASan + UBSan, december 2025):
   ~100k container, ~300k tar (73 members really written through the
   extraction path) and ~40M pax executions, **zero crash, zero sanitizer
   report**. The long multi-day campaign is **wired, not yet run to
   scale**: `fuzz/run_long.sh` drives the coverage-guided front-end
   (`clang -fsanitize=fuzzer,address,undefined`) against a **persistent
   corpus** (`FUZZ_CORPUS_HOME`, seeded from the golden-vector corpus,
   grown then merged minimized after every run), keeps crash/leak/timeout
   inputs in `fuzz/artifacts/` and writes a dated report
   (`fuzz/report-<stamp>.txt`). It is re-run **every monday by CI**
   (`.github/workflows/fuzz-long.yml`, corpus cached between runs, report
   and crashes uploaded as artifacts), so the campaign accumulates
   coverage and reacts to every change of the format or the extractor.
   Either way, this answers the memory-safety objection instead of
   switching language.
5. **Self-test before trust**: first action of any freshly built extractor is
   `extractor --selftest vectors` (embedded known answers for SHA-256,
   SecretBox and zstd, then every vector set against its ANSWER.txt).
   Vectors pass → trust it; fail → don't.
6. **Source is the artifact**: static binaries (musl Linux, Windows, macOS)
   are convenience; `FORMAT.md` in plain text plus printable source is the
   guarantee (optionally archived on paper). **Implemented**:
   `.github/workflows/binaries.yml` builds `extractor-linux-musl` (musl,
   `-static`, verified statically linked), `extractor.exe` (msvc `/MT`,
   static CRT) and `extractor-macos` (universal x86_64+arm64 — macOS
   cannot be fully static, the binary needs only libSystem). Every
   artifact ships with its PROVENANCE (commit, compiler, flags, selftest)
   and its sha256; the exact commands are in `extractor/BUILD.txt`. The
   key may carry them (`survival build --binaries DIR` → `binaries/`):
   checksummed by the manifest, pinned on the paper sheet, same rule as
   any reader — verify, selftest, then trust.

#### D7 — Offline notice + paper checksums (P1) — **implemented (v1)**

Implemented: `pycoffer survival paper` (and the build of the survival
plugin) writes the **paper sheet** next to the key (`<key>.paper.txt`,
never on the key): plain text, printable, no PDF (plain text survives
format rot and prints everywhere). Content:

- the coffer names with their sizes and their **pinned KDF profiles**
  (a decryption datum, like the passphrase — L12);
- the sha256 of every artifact a reader must verify **before being
  trusted**: `MANIFEST.sha256` itself (the root of trust for everything
  else on the key), `pycoffer.pyz`, the extractor sources and their
  golden vectors, the runtimes provenance (`runtime-*/RUNTIME.txt`);
- the restore steps without a trusted machine.

Printed and stored with key C, the sheet detects a diverging key (bit
rot, replaced file) and a replaced reader. The **drill verifies the
sheet** at every run (`paper: N checksum(s) verified`) and fails when
the sheet and the key diverge — a rebuilt manifest no longer matches a
stale sheet. Every drill writes its date on the printed sheet.

#### D8 — Reproducible CI (P2) — **implemented (v1)**

Workflow building the `.pyz`, the extractor and the vectors at each release,
publishing artifacts + sha256. A reproducible build lets a 2075 auditor verify
the binary matches the source. The multi-compiler part (D6, discipline 2) is
wired as `.github/workflows/extractor.yml`.

Implemented: `.github/workflows/binaries.yml` builds the static extractor
binaries on the three native runners (D6 discipline 6) and, **on a `v*`
tag**, the `release` job packages everything into the GitHub release:
`extractor-linux-musl`, `extractor.exe`, `extractor-macos` (each with its
PROVENANCE + sha256), the thin `pycoffer.pyz`, a `vectors-<tag>.tar.gz`
(FORMAT.md + BUILD.txt + the golden vectors) and a global `SHA256SUMS.txt`.

Reproducibility, verified twice (CI rebuilds from another directory and
compares): the extractor binaries are byte for byte reproducible with the
same toolchain (same commit → same sha256, independent of the build
directory); the `.pyz` is reproducible by construction — `make_pyz` writes
fixed timestamps (`ZIP_EPOCH`, or `SOURCE_DATE_EPOCH`), fixed metadata
(`create_system = 0`) and forward-slash arcnames. Remaining honest caveat:
a binary rebuilt with **another** toolchain version may differ — that is
what PROVENANCE.txt (commit, compiler, flags) and the paper sheet checksums
are for.

#### D9 — Shamir 2-of-3 (P2) — **implemented (v1)**

Implemented: `pycoffer/shamir.py` (pure python, standard library only —
the rebuild must run on any machine decades from now) with two commands:

- **`survival split KEY -n 3 -t 2 -d DIR`**: splits a decryption key
  (64 hex chars or `@keyfile`) into N printable shares, any T rebuilding
  it. Each share is one byte of index plus an evaluation of a random
  polynomial of degree T-1 over GF(2^8) (primitive polynomial 0x11d, the
  QR-code field), one coefficient per byte of the payload. Default:
  2-of-3 — one share lost or one corrupted is survivable, one place
  stolen reveals nothing.
- **`survival join <shares...> -o key.hex`**: Lagrange interpolation at
  x=0, verified: the payload carries `sha256(key)[:8]`, so a rebuild
  from too few shares or with one corrupted share **fails closed**
  instead of silently yielding plausible garbage. The rebuilt key file
  is written mode 600 and must be wiped after use.

The shares are plain hex with a paper-friendly header: print each one,
keep them in separate places (they are as sensitive as the key), and
never store them on the key or on a connected machine.

The paper sheet (key C) also records the **pinned KDF profile** of the
survival coffers — it is a decryption datum, like the passphrase (L12).

#### D10 — Survival plugin: one-command key build (P1) — **implemented (v2)**

Implemented: the `survival` plugin (`pycoffer/plugins/survival.py`, entry
point `cofferfile.plugin` → `survival`, CLI `pycoffer.plugins.survival_cli`)
with seven commands —

- **`survival build`**: copies the `survival` coffers of a configuration,
  writes `NOTICE.md` (build date, coffers, pinned KDF profile, restore
  procedure), copies the profiles file (`survival-profile.yml`), the
  extractor recipe with its vectors (D2, `-E`), the layer-2 pyz and
  runtimes (D1, `-R`), generates `MANIFEST.sha256`, writes the paper
  sheet (D7), then drills the key (`--no-drill` to skip). The key must
  sit on a **FAT (or exFAT) filesystem** — readable on every OS, Windows,
  macOS, Linux, live-USBs — : the build refuses anything else (or an
  undetectable filesystem) unless `--allow-any-fs`. The target (`-t`)
  accepts a directory, a **device** (`/dev/sdb1` or its mount point), a
  **volume label** (`CLESURVIE`, resolved through `/dev/disk/by-label`,
  `/Volumes` or the Windows drive labels) or the generic keyword
  **`usb`**: the plugged USB media are scanned (lsblk, diskutil,
  GetDriveType), a mounted FAT/exFAT one is chosen automatically, the
  user is asked when several are compatible and the build fails when
  none is plugged, none is mounted or none is FAT. Extra documents can
  be pinned on the key with `--files a.txt,dir` (copied in `files/`,
  checksummed in the manifest); with `--build-binaries` and a C compiler
  on the host, a ready-to-run extractor binary is built, **self-tested
  against the golden vectors** and added to `binaries/` (the
  OS-reinstall scenario of D6 — never shipped when its self-test fails);
- **`survival update`**: updates an existing key: re-copies the coffers
  of the configuration (keeping the ones no longer in it — removing
  data from the key silently is not an update), **converts a coffer to
  the current format when the migration tooling exists** (fail-closed
  hook: reported and kept as is until `pycoffer migrate` lands — it
  needs the format version in the coffer header, CofferFile
  prerequisite), re-syncs every recipe file (extractor sources with
  their vectors, pyz, runtimes, binaries, profiles file, `--files`),
  rebuilds the binaries with `--build-binaries`, then rewrites the
  notice (dated `Updated :`), the manifest, the paper sheet and drills
  the updated key;
- **`survival drill`**: verifies every checksum of the manifest and of
  the paper sheet, detects extra/missing files, does a round trip in a
  temporary `survival` coffer, opens every coffer known from the
  configuration read-only (integrity), runs the pyz of the key and —
  unless `--no-layer3` — compiles the extractor of the key, selftests it
  on its own vectors and extracts a temporary coffer through it;
- **`survival paper`**: (re)writes the paper sheet of a built key (D7);
- **`survival pyz` / `survival runtime`**: build the layer-2 artifacts
  on their own (D1);
- **`survival split` / `survival join`**: Shamir shares of a decryption
  key (D9).

Usable as a profile step (declared `profile_mode = 'r'`, so it is allowed in
the read-only mode, L11) — the one-command build works today with what the
repo already has.

The design (unchanged): the existing profiles system
(`pycoffer/profile.py`, `~/.pycoffer-profiles.yml`) already chains plugin
steps on a coffer. The split is:

- **Content** = a standard `survival` profile reusing existing plugins
  (`rsync`, `chrome`, `password`, ...) to declare *what* is saved;
- **Packaging** = a new `survival` plugin (category `other`), invocable as a
  profile step, which orchestrates the key itself:

```yaml
survival-key:
  description: Build the survival USB key
  steps:
    - plugin: rsync          # what goes in (existing plugins)
      source: ~/Documents
      target: documents
    - plugin: chrome
      categories: [bookmarks, passwords]
    - plugin: survival       # the one new piece: package everything
      target: /media/SURVIVAL_KEY
      runtimes: [linux, win, macos]
      extractor: true
      drill: true
```

The `survival` step: copies the survival coffers (D4b type), writes the
notice (first version of D7) and the manifest, **copies the profile itself
onto the key**, then runs the drill and refuses to finish silently on
failure. Still to wire: the layer-2 runtimes (D1) and the extractor +
versioned vectors (D6). Single command, but every brick stays independently
testable.

In rescue/drill mode the profiles engine enforces read-only steps (L11):
`run_profile(..., read_only=True)` validates the whole profile before opening
the coffer and rejects any step whose plugin is not `profile_mode == 'r'`.
The `survival` step declares `profile_mode = 'r'` (it never changes the
coffer), so a key can be rebuilt even in read-only mode.

---

## Part 4 — User notice

> This part is designed to be printed as-is and stored in the safe with key C.

### 4.1 What the key contains

- **Key A (exFAT USB)**: your encrypted coffers + the readers for them + a
  digital notice.
- **Key B (file / Yubikey / paper, separate medium)**: the decryption keys.
- **Key C (paper)**: this notice + checksums + the master passphrase.

### 4.2 Normal use (writing)

1. Update your data with `pycoffer` as usual, on your own machine — or just
   run the `survival-key` profile, which updates the coffers and rebuilds the
   key in one command (D10).
2. Run the drill: `pycoffer rescue-drill /media/SURVIVAL_KEY`.
3. Write the drill date on the paper sheet (key C).
4. Store: keys A and B in separate places; key C with each.

### 4.3 Survival mode (reading, after disaster)

1. **Gather** keys A + B + C. Ideally all three.
2. **Do not plug the key into the compromised machine.** Use a healthy
   machine — ideally a live-USB with no network (L9).
3. Verify the reader before anything else (checksums from the paper sheet):
   ```
   sha256sum pycoffer.pyz                     # Linux / macOS
   certutil -hashfile pycoffer.pyz SHA256     # Windows
   ```
4. Verify the coffers and the readers:
   ```
   runtime-linux/bin/python pycoffer.pyz rescue-drill /media/SURVIVAL_KEY
   ```
   (Windows: `runtime-win\python.exe pycoffer.pyz rescue-drill X:\SURVIVAL_KEY`)
5. Restore to a healthy local disk:
   ```
   runtime-linux/bin/python pycoffer.pyz extract coffers/identity.coffer ~/restored/
   ```
6. Re-import plugins (passwords, browser) as needed.
7. **After restoration: change every password** before reconnecting accounts.

### 4.4 Last resort — building the fossil reader (2075 scenario)

When nothing else runs anymore:

1. Open the `extractor/` folder. Read `FORMAT.md` and `BUILD.txt`.
2. Compile: `cc *.c -o extractor` (any C compiler; verified against gcc,
   clang, tcc, msvc — see `FORMAT.md`).
3. **Trust nothing until the self-test passes:**
   `./extractor --selftest` (decodes every `vectors/v<N>/coffer.bin` against
   its `ANSWER.txt`; a set failing while the matching coffers matter means:
   find the older extractor still on the key, or rebuild from the pinned
   source)
4. Extract: `./extractor coffers/identity.coffer ~/restored/`
5. If no compiler exists on the machine, try the prebuilt static binaries
   first (`extractor-linux`, `extractor-win.exe`, `extractor-macos`); if they
   fail, the source in `extractor/` is the fallback — and the printed copy of
   it (if archived on paper) is the last of last resorts.

### 4.5 Maintenance

| Frequency | Action |
|---|---|
| Quarterly | Add new data (accounts, documents), then drill |
| Annual | Refresh the medium: copy key A onto fresh hardware, re-drill |
| Annual | Check the readers still match a downloadable release; if not, update reader **and** coffers together |
| Every drill | Note the date on the key C paper sheet |

### 4.6 Troubleshooting

- **Drill failure**: do not overwrite the key. Test a spare copy (you keep
  2–3, L6). If all fail: media corruption likely — replace immediately and
  re-sync from live data.
- **Reader checksum mismatch**: do not execute it. The key may have been
  tampered with (L8). Use a spare copy and investigate.
- **Key B lost**: data is lost unless a paper copy exists. This is why the
  2-of-3 Shamir split (D9) is a priority.

---

*Working specification — last updated after the survival plugin first version
(D10: build + drill, implemented). Earlier implementations: the `survival`
coffer type (D4b), the KDF-pinning guard (L12), the read-only profiles mode
(L11), the multi-compiler CI for the extractor skeleton. Phase changes go in
the Part 3 table; security audits in [AUDITS.md](AUDITS.md).*
