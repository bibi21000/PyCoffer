# PyCoffer — Quick Guide

PyCoffer stores the data of your digital life (browser bookmarks and
passwords, mail folders, dev environment, documents) in **encrypted
coffers**, and packages everything on a **survival USB key** you can
read back in ten years, with or without PyCoffer.

This guide walks through : install, configure, back up, and recover —
tomorrow after a crash, or decades from now.

---

## 1. Install

Prerequisite : **python 3.9 or later**.

Each installer creates a virtual environment owned by your user, installs
PyCoffer in it from pip and puts the `pycoffer` command on your PATH.

### Linux

```bash
./scripts/install-linux.sh
```

### macOS

```bash
./scripts/install-macos.sh
```

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1
```

### Verify

```bash
pycoffer version
```

The scripts install from the **GitHub sources** by default : the
published PyPI release (0.1.4) ships older metadata and plugins. Once
a release carries the plugins of this guide, you can switch to PyPI :

```bash
./scripts/install-linux.sh pycoffer
```

(On Windows, pass `-PipSpec pycoffer`.)

---

## 2. Create your coffers

A **coffer** is one encrypted container described in your configuration
file (`~/.pycofferrc` on Linux/macOS, `%USERPROFILE%\.pycofferrc` on
Windows). That file **holds the decryption keys** : it is created with
private rights (600) and must never leave your machine unencrypted.

Create one coffer for your daily data and one `survival` coffer (the
type pinned for long-term readability) :

```bash
pycoffer generate -f secret -o ~/.pycofferrc
pycoffer generate -f survival --type survival -o ~/.pycofferrc --append
```

**Key A / key B rule** : the data (coffers, the survival key) and the
decryption keys (your `~/.pycofferrc`) live on **different media**.
Keep a copy of the keys on paper or on an encrypted medium stored
elsewhere — *never on the survival key itself*. A stolen key without
the keys is an opaque file ; keys without the key are useless too.

---

## 3. Set up your profiles file

Profiles describe **what** is saved and run several steps in one go.

```bash
cp profiles/survival-linux.yml ~/.pycoffer-profiles.yml     # Linux
cp profiles/survival-macos.yml ~/.pycoffer-profiles.yml     # macOS
copy profiles\survival-windows.yml %USERPROFILE%\.pycoffer-profiles.yml   # Windows
```

The shipped file defines two profiles :

- **`import`** — imports the browser, the mail client, the dev tools
  (ssh, gpg, tokens, git, VS Code) and your documents ;
- **`survival-key`** — builds and drills the survival USB key.

---

## 4. Find your browser/mail profile and adapt

### Which profiles exist on this machine ?

```bash
pycoffer chrome profiles        # also : firefox, edge, brave, vivaldi,
pycoffer firefox profiles       # chromium, opera, safari, thunderbird,
pycoffer thunderbird profiles   # applemail, evolution
```

The default profile of the platform is marked. If you don't use the
default one, put its directory in the step :

```yaml
- plugin: firefox
  profile: /home/you/.mozilla/firefox/abc123.default-release
```

### Which categories can be imported ?

```bash
pycoffer chrome categories      # bookmarks, passwords, addresses, autofill,
                                # history, search, preferences, extensions
pycoffer thunderbird categories # preferences, extensions, addressbook,
                                # calendar, mail, passwords
pycoffer dev categories         # ssh, gpg, tokens, git, vscode
```

Adapt the `categories:` list of each step. Note :

- **Passwords** are encrypted inside the browsers : only a **CSV export**
  can be imported (Chrome/Edge/Firefox menu → passwords → export). Add
  the file to the step :
  ```yaml
  - plugin: chrome
    categories: [bookmarks, passwords]
    passwords: /home/you/exports/chrome-passwords.csv
  ```
  Without the file, the step just reports `passwords: not available`.
- **Mail** is imported with its content (mbox folders) : Thunderbird
  (`Mail/` and `ImapMail/`), Apple Mail (local mbox **and** the IMAP
  `.eml` caches), Evolution. On macOS, Safari and Apple Mail need the
  **Full Disk Access** permission for your terminal.
- **Steam** players : add a `- plugin: steam` step (config, ssfn,
  userdata).

### Test, then run

```bash
pycoffer profile check import           # validate the file
pycoffer profile run import --dry       # preview, nothing is written
pycoffer profile run import             # do it
```

Check what landed in the coffer :

```bash
pycoffer chrome ls -f secret
pycoffer chrome show -f secret <entry>
```

### Later : restore into a (new) profile

```bash
pycoffer chrome restore --category bookmarks --to ~/restored --into-profile
```

The restore writes standard formats a human and a browser can read
(`bookmarks.html`, `passwords.csv`, `<folder>.mbox`, `<category>.json`)
— and never overwrites an existing file.

---

## 5. Add a shortcut to the survival profile

### Linux / macOS (bash or zsh)

Add to `~/.bashrc` or `~/.zshrc` :

```bash
alias survival-key='pycoffer profile run survival-key'
alias pybackup='pycoffer profile run import'
```

Then `source ~/.bashrc` (or open a new shell). Building the key becomes :

```bash
survival-key
```

### Windows (PowerShell)

Add to your PowerShell profile (create it with
`notepad $PROFILE` if it does not exist) :

```powershell
function survival-key { pycoffer profile run survival-key @args }
function pybackup { pycoffer profile run import @args }
```

---

## 6. Build (and update) the survival key

Plug a **FAT32 or exFAT** USB media (readable on every OS) and run :

```bash
survival-key
# or : pycoffer profile run survival-key
```

The `target: usb` of the profile picks a mounted FAT/exFAT USB media
automatically — you are asked when several are plugged, and the build
fails when none is compatible. You can also name the media directly :
a directory (`/media/you/CLESURVIE`, `E:\KEY`), a device (`/dev/sdb1`,
`sdb1`, `/dev/disk2s1`, `E:`) or a volume label (`CLESURVIE`).

The key receives : `coffers/` (the survival coffers), `extractor/`
(sources + golden vectors), `pycoffer.pyz`, `NOTICE.md`,
`MANIFEST.sha256` — and the build ends with a **drill** (checksums,
round trip, self-test) that refuses a broken key.

**Print the paper sheet** written next to the key
(`<key>.paper.txt`) : it holds the reader contract, the checksums and
the pinned KDF profile. Keep it **with the decryption keys** (key B),
in two separate places. Optionally split a key into Shamir shares
(2-of-3) instead of one paper copy :

```bash
pycoffer survival split <the-coffer-key> -d /where/you/print/shares
pycoffer survival join share-1-of-3.txt share-3-of-3.txt -o key.hex
```

**Re-run after every significant change** : `survival-key` rebuilds and
re-drills the key (`pycoffer survival update <target>` also works and
keeps the coffers no longer in the configuration). Drill an existing
key at any time with `pycoffer survival drill <target>`.

---

## 7. Recover tomorrow, after a system crash

You need : a healthy machine (ideally offline), the USB key, and the
decryption keys (your saved `~/.pycofferrc` or the paper copy).

1. **Verify the key** — from the key directory :

   ```bash
   sha256sum -c MANIFEST.sha256
   ```

2. **Install PyCoffer** on the healthy machine (section 1), and write a
   minimal recovery configuration pointing at the coffer on the key,
   with the key you kept (the `coffer_key` of your saved `~/.pycofferrc`,
   and the same `coffer_kdf_profile` as on the paper sheet) :

   ```yaml
   surv:
     auth: file
     coffer_kdf_profile: 3
     coffer_key: !!binary |
       <the base64 coffer_key of your saved configuration>
     location: /media/you/CLESURVIE/coffers/surv.coffer
     name: surv
     type: survival
   ```

   ```bash
   chmod 600 recover.conf
   ```

3. **Extract everything** :

   ```bash
   pycoffer extract -c recover.conf -f surv --all -p ~/recovered
   ```

4. **Put the data back** where you want it :

   ```bash
   pycoffer chrome restore -c recover.conf --category bookmarks \
       --to ~/newprofile --into-profile
   pycoffer thunderbird restore -c recover.conf --category mail \
       --to ~/newprofile --into-profile
   pycoffer dev restore -c recover.conf --to ~ --into-profile
   ```

   Restore never overwrites an existing file : your fresh machine stays
   intact, and you choose what comes back.

Without PyCoffer at all, jump to section 8 : the key carries its own
readers.

---

## 8. Recover in 2075

The key carries **three layers of readers**, from the most comfortable
to the most timeless :

| Layer | What | Era |
|---|---|---|
| 1 | Plain files (bookmarks.html, mbox, ...) | today |
| 2 | Portable python runtime + `pycoffer.pyz` on the key | ~2035 |
| 3 | A small C extractor (`extractor/`) | forever |

### Layer 2 — when python exists but PyCoffer is gone

The key ships portable runtimes (`runtime-<os>/`, when built with
`pycoffer runtime`) and the thin `pycoffer.pyz` zipapp :

```bash
runtime-linux/bin/python3 pycoffer.pyz version
runtime-linux/bin/python3 pycoffer.pyz extract -c recover.conf -f surv --all -p DEST
```

### Layer 3 — the last resort (no python, no PyCoffer, just a C compiler)

Trust nothing before verifying. From a fresh offline machine with the
paper sheet in front of you :

1. Unplug the network. Boot a healthy offline machine (live-USB).
2. Verify the checksums of the paper sheet, then the manifest :

   ```bash
   sha256sum -c MANIFEST.sha256
   ```

3. Compile the extractor of the key (a few hundred lines of C you can
   audit by eye, `tweetnacl` + `zstd` included) :

   ```bash
   cc extractor/*.c -o extractor
   ```

4. Trust no reader before its self-test :

   ```bash
   ./extractor --selftest extractor/vectors
   ```

5. Extract with the decryption key (on your keys medium, with the paper
   sheet — not on the key) :

   ```bash
   ./extractor extract coffers/surv.coffer DEST <KEY>
   ```

6. A checksum failure : do not run the artifact, find another copy of
   the key.

Before trusting any reader, compare its contract with the one on the
paper sheet : `pycoffer version --contract coffers/surv.coffer`
(fingerprints the coffer without the key).

---

## 9. Good practices

- **Three supports** : your data should exist on three media — the
  working machine, the survival key, and an off-site copy. The
  decryption keys live on *other* media than the data.
- **Never store the keys on the key** — the survival key carries
  encrypted coffers only.
- **Drill regularly** : `pycoffer survival drill <target>`, at least
  once a year and always after an update. A key that was never drilled
  is a hope, not a backup.
- **Rotate** : the key has an expiry date — the date of its last drill.
  Rebuild it after every significant change of your digital life.
- **Rescue mode** : on a doubtful machine, run
  `pycoffer profile run import --read-only` — steps which may change
  the coffer are refused.
- **Test the restore path too** : restore a coffer into a scratch
  directory (`--to /tmp/restore-test`) once, so recovery day holds no
  surprise.

Further reading : `SURVIVAL_KEY.md` (the survival key, layers and
recipes), `FORMAT.md` (what is stored and in which format),
`MULTIOS.md` (what is covered on Windows, macOS and Linux).

## Google / Apple exports, passwords and 2FA codes

Use a `survival` coffer. Export from takeout.google.com or privacy.apple.com, then :

    pycoffer takeout import -f identity -p google -s takeout-001.zip -s takeout-002.zip
    pycoffer password import-csv -f identity -i passwords.csv
    pycoffer recovery add -f identity --service google -i codes.txt

Passwords are exported from the Google Password Manager, Apple Passwords, Chrome or
Firefox as CSV. Delete the exports and the CSV from the disk once the coffer is checked.
One coffer holds at most 900 MiB : use several for bigger exports.
