# Security Policy

PyCoffer stores sensitive data, so security reports are taken seriously.

## Supported versions

Security fixes are applied to the latest release only. Please upgrade before reporting
(`pip install -U pycoffer`) and make sure you also run current versions of the
dependencies (`cofferfile`, `aesfile`, `naclfile`, `fernetfile`, `tinkfile`, `pyzstd`).

| Version | Supported |
|---------|-----------|
| latest 0.1.x | yes |
| older | no |

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.**

Use one of these private channels:

1. GitHub private vulnerability reporting: the *Security* tab of
   <https://github.com/bibi21000/PyCoffer> then *Report a vulnerability*.
2. Or e-mail the maintainer (address in `pyproject.toml`).

Please include:

- the version of PyCoffer (`pycoffer check system`) and of its dependencies (`pip list`),
- the coffer type (`bank`, `store`, `market`, `null`) and the Python version / OS,
- a minimal reproduction (a script or a test is ideal),
- the impact as you see it (what an attacker needs, and what they gain).

This is a volunteer-maintained project: reports are handled on a best-effort basis.
Please allow reasonable time for a fix before any public disclosure; you will be
credited in the changelog unless you prefer to stay anonymous.

A vulnerability in a dependency (encryption format, key derivation, ...) should be reported to
the corresponding project (`cofferfile`, `aesfile`, `naclfile`, ...). Report it here too if PyCoffer
needs to react (pinning, workaround).

## Security model

### What PyCoffer protects

The coffer file (and its backups) can be read, copied or modified by someone who does **not**
have the keys. Depending on the coffer type, they can neither read the data nor modify it
without being detected.

### What it does not protect

- A machine where the attacker can read the process memory, the swap, core dumps, or run as
  your user (or as root) **while a coffer is open**: files are extracted, in clear or
  encrypted depending on the type, in a temporary directory while the coffer is open.
- **Rollback**: an old valid version of a coffer can be put back and is accepted.
- The keys themselves. Where they are stored (configuration file, environment, keyring) is
  your responsibility, see below.
- The experimental `fido` plugin, which has not been audited. Don't use it for critical data.

### Coffer types

| Type | Container (names, sizes, structure) | Content of the files in the temporary directory | Use for critical data |
|------|--------------------------------------|--------------------------------------------------|-----------------------|
| `bank` | encrypted (AES) and authenticated | encrypted (Nacl) | **yes (recommended)** |
| `store` | encrypted (Nacl) and authenticated | compressed only (clear) | yes, on a trusted machine |
| `market` | **not encrypted, not authenticated** (content of the files only is encrypted) | encrypted (Nacl) | no |
| `null` | nothing | clear | **never** (tests only) |

The names of the files are visible in the temporary directory for every type.

### Guarantees (covered by `tests/test_security.py` and `tests/test_robustness.py`)

For `bank` and `store`, without the key:

- truncated, extended, bit-flipped, reordered, duplicated or spliced coffers are refused,
  and a forged legacy format header is not silently accepted;
- a wrong or malformed key never gives data and never writes data in clear;
- a hostile coffer (`..`, absolute paths, symbolic or hard links, devices, setuid bits)
  cannot write outside of its own directory;
- no key, password or content appears in `repr`, exceptions or logs.

Whatever the type:

- the temporary directory is private (`0700`) and removed on close, on error, on
  `KeyboardInterrupt` and when the key is wrong;
- the coffer is written atomically (new file in the same directory, `fsync`, then replace): a
  crash, a full disk or an exception while writing never destroys the previous version;
- a new coffer is created with mode `0600`; the mode of an existing coffer is kept;
- a lock prevents concurrent writers, and is released when a process dies.

## Recommendations

- Use `bank` for critical data. Don't use `market` or `null` for secrets.
- Put the temporary directory in memory (`temp_dir='/dev/shm'` or `$XDG_RUNTIME_DIR`), so that nothing in
  clear reaches the disk, even after a crash (`kill -9`, power loss).
- Make your configuration file `chmod 600`: it contains the keys. Don't commit it.
  Prefer a keyring or an environment variable to a key written in a file.
- If you derive keys from a password with `derive()`, pin the KDF profile of the dependencies in the
  configuration you give to it (`coffer_kdf_profile`, `secure_kdf_profile`). The derived key depends on
  it, and it is not stored in the encrypted files: a change of the default profile in a new release of
  `aesfile` or `naclfile` would make your coffer unreadable.
- Don't pass passwords on the command line (`--password` is visible with `ps` and in your shell
  history). Use the Python API instead.
- Keep a backup (`backup='.bak'`) and test it. Keep several generations: PyCoffer cannot detect that an
  old version of a coffer has been put back.
- Extracted files follow your `umask`: set `umask 077` before using `extract` or `extractall`.
- Keep `cofferfile`, `aesfile`, `naclfile`, `pyzstd` up to date, and re-write old coffers to get
  the current integrity format (`cofferfile.read_format_info` tells which files are concerned).
- Never load a coffer from a source you don't trust with a key you share: plugin data (passwords) is
  deserialized with `pickle`.

## Known issues

The open points are listed, with their priority and a proposed fix, in
[SECURITY_AUDIT.md](SECURITY_AUDIT.md). Each one has a strict `xfail` test in
`tests/test_security.py` which fails on purpose today and will turn the suite red when the
protection is added (then remove the marker).

```
pytest tests/test_security.py -rx      # list the known gaps
pytest tests/test_security.py tests/test_robustness.py
```
