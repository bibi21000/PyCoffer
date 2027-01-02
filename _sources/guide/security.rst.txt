Security
========

The five rules
--------------

1. **Keys and data live apart.** A coffer together with its configuration file
   is an open coffer.
2. **Only open a coffer on a machine you trust.** Malware can read the keys,
   your passphrase, your PIN and every extracted file.
3. **Always have two ways in** (a second hardware key, or a paper copy of the
   key) **and two copies of the data**.
4. **Delete what you export** : extracted files and CSV password exports are
   plain text.
5. **A backup you never restored is not a backup.**

What is protected, and what is not
----------------------------------

Encryption protects a **closed** coffer which is lost or stolen. It does not protect :

- an opened coffer on a compromised machine ;
- against deletion : anyone who can write the media can destroy the coffer ;
- against someone who holds both the coffer and its key (or passphrase) ;
- the size and the date of the coffer file itself.

No independent security audit is documented in this guide. Do not treat PyCoffer
as certified software.

Coffer types
------------

=============  ================================  ============================
Type           What is encrypted                 Use
=============  ================================  ============================
``bank``       Whole container and each file     Real data (default)
``store``      Whole container                   Real data
``survival``   Whole container, format frozen    Long-term archives
``market``     File contents only                **Tests only**
``null``       **Nothing**                       **Tests only**
=============  ================================  ============================

Clear data on your disk
-----------------------

An opened coffer uses a private temporary directory.

- **Linux** : in RAM by default (which the system may still swap to disk).
- **macOS and Windows** : usually the system temporary directory, **on disk**.
  Turn on full disk encryption (FileVault, BitLocker).
- With ``store`` and ``survival`` coffers the files in this directory are **not
  encrypted**. With ``bank`` they stay encrypted until read.
- ``PYCOFFER_TMPDIR`` chooses another directory.

Deleting a file does not reliably erase it from an SSD or a USB stick.

Configuration file
------------------

- Create it with ``pycoffer generate -o``, which gives it private rights.
  Without ``-o`` the keys are printed in the terminal and stay in its history.
- On Linux and macOS : ``chmod 600 ~/.pycofferrc``.
- Never commit it, e-mail it, or sync it next to the coffers.
- If it leaks, consider the data leaked. Create a coffer with new keys and move
  the files. Old copies stay readable with the old keys.

Passwords
---------

- Do not use ``--password`` on the command line : it shows in the process list
  and in the shell history. Omit it and type it when asked.
- Prefer ``password clip`` to ``password show``. The clipboard is cleared after
  30 seconds, but a clipboard manager may keep a copy.

Hardware keys
-------------

- Set a **PIN**. It is required to open ``keys`` coffers.
- Enroll a second key, and keep it in another place.
- **A lost key** : run ``pycoffer keys remove``. It creates a new master key and
  re-encrypts the coffer. **Old copies and backups can still be opened with the
  lost key** (and its PIN).

Passphrases
-----------

- At least 20 characters are required. Length is not enough : use at least six
  words drawn at random, and never a quotation or a reused password.
- Someone who copies the ``.keys`` file can try passphrases offline, without limit.
- **A coffer is only as strong as its weakest slot** : a weak passphrase next to
  two hardware keys cancels their benefit.

The key file of ``keys`` coffers
--------------------------------

``coffer.pcof.keys`` holds no key in clear, but the coffer **cannot be opened
without it**. Copy both files together.

.. warning::

   Known limit : a modification of the key file is detected, but **not its
   complete replacement**. Someone who can write your media and has read a slot
   could forge a key file and a coffer that your key accepts, then read what you
   add afterwards. If the media was out of your control, compare the key file and
   the coffer with a trusted copy before writing anything.

Coffers from others
-------------------

Do not run a profiles file you did not write : it drives plugin actions.
``pycoffer profile run NAME --read-only`` refuses the steps which change the coffer.
