# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]

### Added

- The plugins can only read and write in their own space : `FilePlugin.check_space()`
  (enforced when a coffer loads a plugin, and when a profile validates its steps)
  refuses an `arcname` outside `.plugins/`, one which escapes it with `..`, and
  any `arcname` which clashes with the space of another plugin (its arcname, its
  `<arcname>.json` manifest or everything below it)
- Add `pycoffer.pytest_plugin` : pytest fixtures (`plugin_contract`, `coffer_env`,
  `coffer_open`, `coffer_type`, ...) and `validate_plugin()` to validate a third
  party plugin against the contract of PyCoffer, on the `bank` and `store`
  coffers. Opt-in (`addopts = "-p pycoffer.pytest_plugin"`), never loaded
  automatically. Used by the PyCoffer-Plugins repository
- Add the install scripts for the three OS (scripts/install-linux.sh,
  scripts/install-macos.sh, scripts/install-windows.ps1) : a user virtual
  environment, the install from pip and the command on the PATH. Add the
  survival profiles per OS (profiles/survival-linux.yml,
  survival-macos.yml, survival-windows.yml : an import profile and the
  survival-key profile) and the QUICKGUIDE.md (install, profiles, the
  survival shortcut, the recovery tomorrow and in 2075)
- `survival build -t` accepts a device (`/dev/sdb1` or `sdb1`), a volume
  label (`CLESURVIE`) or the generic keyword `usb` : the plugged USB media
  are scanned per OS (lsblk or /sys on Linux, diskutil on macOS,
  GetDriveType on Windows), a mounted FAT/exFAT one is picked
  automatically, the user is asked when several are compatible and the
  build fails (with a clear message) when none is plugged, none is
  mounted or none is FAT
- Add the `steam` plugin (Linux, Windows, macOS) : the Steam config and
  userdata vdf files (text, readable in the manifest) and the ssfn
  authentication tokens. The games and the Steam Cloud saves are not imported
  (by design). The Steam build is detected from the package manifest
- Add the `dev` plugin (Linux, Windows, macOS) : the dev environment files
  (~/.ssh, ~/.gnupg, the tokens of the dev tools, ~/.gitconfig and the VS Code
  user settings), named by their home-relative path, with their modes. The
  restore command writes them back at the same place (never overwriting).
  The private keys and the tokens stay encrypted in the coffer and out of the
  manifest
- Add a human readable JSON manifest (`.plugins/<plugin>.json`) in the coffer
  for every browser/mail plugin : it describes all the entries (category,
  name, dates, data) without the sensitive values and stays readable by a
  human, even decades after the last python runtime (see FORMAT.md)
- Add the version of the browser/mail client in the coffer : each import
  detects it from the client files (`Last Version` for the Chromium family,
  `compatibility.ini` for Firefox/Thunderbird, macOS version for Apple Mail)
  and stores it in the entries (`source_version`) and in the manifest
- Add a `restore` command to every browser/mail plugin : the entries are
  restored in standard formats a client can import (Netscape `bookmarks.html`,
  Chromium format `passwords.csv`, `<folder>.mbox`, `<category>.json`) into a
  directory, or directly into the profile of another user with
  `--into-profile` (the native files of the client, written only when they
  don't exist yet)
- Add 7 browser and mail plugins, all with the shared multi-OS paths and the
  existing importers : `edge`, `brave`, `vivaldi` and `chromium` (Chromium
  layout, the 8 categories of chrome), `safari` (macOS, Bookmarks.plist and
  History.db, passwords stay in the Keychain), `applemail` (macOS, the mbox
  files of the local mailboxes and the IMAP offline caches, the individual
  `.eml` files being reconstructed as mbox entries) and `evolution` (Linux, the
  mbox folders of the accounts). The plugin tests (existing ones included) run on the
  `tests-windows` and `tests-macos` workflows : the paths of the 3 platforms
  are proven at each push (see MULTIOS.md, §7)
- Multi-machine portable runtimes : `RUNTIMES` carries an `x86_64` and an
  `aarch64` asset per platform (ARM64 Windows, ARM64 Linux and Intel Macs
  included). The asset follows the machine of the host (`pycoffer runtime
  -m/--machine` to force it) and a foreign machine refuses to build there.
  The default machine of a platform keeps the legacy `runtime-<os>` name,
  the others go to `runtime-<os>-<machine>` (copied as-is on the key by
  `survival build/update --runtimes`). Proven on CI : CircleCI
  `runtime-arm64` job (native ARM runner) and the `assets` job of
  `runtime.yml` (every combo resolves in the pinned release). New native
  jobs : `runtime-windows-aarch64` (free `windows-11-arm` runner) and
  `runtime-macos-x86_64` (free `macos-15-intel` label, the last Intel
  image)
- Add the `tests-windows.yml` and `tests-macos.yml` workflows (one per OS,
  one dynamic badge each) : the core pytest subset (coffers, survival
  contracts, layer 2) runs on the native `windows-latest` and `macos-latest`
  runners (macOS on both architectures), free for public repositories - the
  POSIX-only tests stay on CircleCI (see MULTIOS.md)
- Add the multi-OS badges (tests, runtime, extractor, binaries) in the README
  with a pointer to MULTIOS.md
- Add the `addresses` category to the chrome, opera and firefox plugins : the
  saved addresses and identity (autofill profiles) of the browser
- Add Fido2 (experimental)
- Add `AUDITS.md` : versioned security and robustness audit reports
  (report v1.0, newest first)
- Add edge tests for the addresses importers : hostile chromium token rows,
  partial layouts, corrupt databases and malformed firefox json

### Changed

- Use yaml for configuration files instead of configparser
- Automate the releases from CircleCI : an approval job tags the version of
  pyproject.toml, a tag pipeline rebuilds, checks the tag and creates the
  GitHub release, and the publication on PyPI stays on the trusted publishing
  workflow (needs a `github-release` context holding GITHUB_TOKEN)

### Removed

### Fixed

- Normalize the entry names of the applemail, evolution, steam and dev
  plugins and the bookmark folders to `/`, whatever the host OS (on Windows
  they were stored with `\\`, making the coffers platform dependent)
- The dev restore writes the text files byte for byte (no `\r\n`
  translation on Windows)
- Declare every dependency of the pip package (the published release only
  pulled `pyzstd` and `filelock` : `click`, `cofferfile`, `naclfile`,
  `aesfile` and `pyyaml` were missing, so `pip install pycoffer` produced a
  broken install)
- Rebuild (and lock again) the clear directory when something outside of the
  process removes it while the coffer is opening (a cleaner of a shared
  tmpfs like `/dev/shm` on a CI runner, ...) : the members are extracted
  again from the beginning of the container instead of failing with a
  `FileNotFoundError` in `_load_container`

## [0.1.4] - 2025-02-22

### Changed

- Move coffer definitions in coffers module
- Finish rsync plugin
- Fix WRITE mode vs APPEND mode : don't extract files in WRITE mode


## [0.1.2] - 2025-02-22

### Changed

- Fix mtime saving
- Fix instance/class metchods in Config


## [0.1.1] - 2025-02-20

### Changed

- Fix bug in lock


## [0.1.0] - 2025-02-20

### Added

- AES cryptography

### Changed

- !!! Compatibility broken !!! Switch from Fernet to Aes for better
  performance for bank coffer


## [0.0.10] - 2025-02-19

### Added

- Test for file locking
- Benchmark
- Add new coffer types : bank, store, market and null
- Add plugin extensions
- Add plugin for password with import from chrome
- Add plugin for encrypting/decrypting external files using coffer key

### Changed

- Finished CLI
- Split store to support other containers class
- Fix recursive import or directories
- Fix reading files in a writable coffer
- Update locking strategy
- Fix tmp cleaning


## [0.0.9] - 2025-02-09

### Added

- Add FernetStore and open method

### Changed

- Fix fileobj propagation


## [0.0.8] - 2025-02-07

### Added

- Test for lzma
- Failing test for gzip : io.UnsupportedOperation: Negative seek in write mode not supported
- Failing tests for tar append ... normal
- Add fast and furious zstd FernetFile class and open function

### Changed

- Change raised exceptions to io.* ones


## [0.0.7] - 2025-02-05

### Added

- Test for encrypting existing file
- Add documentation

### Removed

- Remove unused mtime parameter


## [0.0.6] - 2025-02-05

### Changed

- Update classifiers


## [0.0.5] - 2025-02-05

### Changed

- Fix tests
- Update doc

### Removed

- Support for python 3.8
- Support for python 3.13 (codecov-cli not compatible)


## [0.0.4] - 2025-02-04

### Changed

- Fix packaging


## [0.0.3] - 2025-02-04

### Changed

- Update doc
- Update test


## [0.0.2] - 2025-02-02

### Added

- Initial release
