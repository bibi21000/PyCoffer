![logo](logos/pycoffer-color.png){: .center width="300px"}
[![CircleCI](https://dl.circleci.com/status-badge/img/gh/bibi21000/PyCoffer/tree/main.svg?style=shield)](https://dl.circleci.com/status-badge/redirect/gh/bibi21000/PyCoffer/tree/main)
[![CodeQL](https://github.com/bibi21000/PyCoffer/actions/workflows/codeql.yml/badge.svg)](https://github.com/bibi21000/PyCoffer/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/bibi21000/PyCoffer/graph/badge.svg?token=4124GIOJAK)](https://codecov.io/gh/bibi21000/PyCoffer)
![PyPI - Downloads](https://img.shields.io/pypi/dm/pycoffer)
[![tests-windows](https://github.com/bibi21000/PyCoffer/actions/workflows/tests-windows.yml/badge.svg)](https://github.com/bibi21000/PyCoffer/actions/workflows/tests-windows.yml)
[![tests-macos](https://github.com/bibi21000/PyCoffer/actions/workflows/tests-macos.yml/badge.svg)](https://github.com/bibi21000/PyCoffer/actions/workflows/tests-macos.yml)
[![runtime](https://github.com/bibi21000/PyCoffer/actions/workflows/runtime.yml/badge.svg)](https://github.com/bibi21000/PyCoffer/actions/workflows/runtime.yml)
[![extractor](https://github.com/bibi21000/PyCoffer/actions/workflows/extractor.yml/badge.svg)](https://github.com/bibi21000/PyCoffer/actions/workflows/extractor.yml)
[![binaries](https://github.com/bibi21000/PyCoffer/actions/workflows/binaries.yml/badge.svg)](https://github.com/bibi21000/PyCoffer/actions/workflows/binaries.yml)

> **Multi-OS** : the badges above are the Windows/macOS state -
> `tests-windows` and `tests-macos` run the core pytest subset on the native
> runners (macOS on both architectures : Apple Silicon and Intel), `runtime`
> prepares the portable CPython runtimes (3 OS x 2 machines, including the
> free `windows-11-arm` and `macos-15-intel` runners), `extractor` compiles
> and self-tests the C extractor with msvc/Apple clang, and `binaries`
> ships the static extractor binaries. The full test suite runs on Linux
> (CircleCI badge) - details and remaining gaps in
> [MULTIOS.md](MULTIOS.md).

# PyCoffer

A python coffer.

Store your confidential data in a secure coffer.

User doc : https://bibi21000.github.io/PyCoffer/usage/install.html

Developer doc : https://bibi21000.github.io/PyCoffer/dev/coffer.html

## Coffer types

| Type | Encryption | Use |
|------|------------|-----|
| `bank` | Whole container (names, sizes, structure, integrity) + files | Real data |
| `store` | Whole container | Real data |
| `survival` | Whole container, framing pinned (suite 0, format 1, KDF profile 3) | Long-term archives, survival keys |
| `market` | **Content of the files only** | **Tests only** |
| `null` | **None** (compression only) | **Tests only** |

> **Warning: `market` and `null` are for tests only. Do not use them in the real world.**
>
> - `null` encrypts nothing: anybody can read and modify the coffer.
> - `market` only encrypts the content of the files. Names, sizes and dates are public and the
>   structure of the container is not authenticated: without the key, an attacker can remove or
>   swap a file and nothing detects it (see S11 in [SECURITY_AUDIT.md](SECURITY_AUDIT.md)).
>
> Opening one of them emits a `pycoffer.InsecureCofferWarning`. In your tests, silence it with
> `warnings.simplefilter("ignore", pycoffer.InsecureCofferWarning)`.

### The `survival` type

A `store` coffer frozen for the long run: the cipher suite (0: plain Nacl SecretBox), the chunk
format (1) and the KDF profile (3) are pinned, whatever the installed libraries write by default.
A coffer written today stays decodable by the read-only C extractor of a survival key, decades
from now. The `survival` plugin builds a complete offline USB key with it (`pycoffer survival
build`, `pycoffer survival update`, `pycoffer survival drill`): see
[SURVIVAL_KEY.md](SURVIVAL_KEY.md).

## Plugins

Plugin data (ie. the passwords) are stored with `pickle`, but loaded with an allow-list
(`pycoffer.safepickle`): only builtin types, `datetime`, `OrderedDict`, `Decimal` and the classes
declared by the plugin (`FilePlugin.store_classes`) can be loaded. A booby-trapped coffer raises
`UnsafePickleError` instead of running code. For your own data classes:
`coffer.pickle_load(name, allowed=[MyClass])`.
