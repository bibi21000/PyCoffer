Hardware keys and passphrases
=============================

A random master key encrypts the coffer. Each **slot** of the key file holds a
copy of it, sealed for one FIDO2 key or one passphrase. Any slot opens the coffer.

.. note::

   This is a new feature, tested with simulated keys. Try it with your own keys
   and unimportant data first, on every system you use.

Requirements
------------

For hardware keys : ``pip install "fido2>=2,<3"``, a FIDO2 key with the
``hmac-secret`` extension, and a PIN. On Linux the udev rules of ``libfido2``
may be needed. Passphrases need no hardware.

Commands
--------

::

    pycoffer keys init   coffer.pcof                  # first hardware key
    pycoffer keys add    coffer.pcof                  # second hardware key
    pycoffer keys list   coffer.pcof
    pycoffer keys remove coffer.pcof 2

    pycoffer keys init coffer.pcof --passphrase       # no hardware
    pycoffer keys add  coffer.pcof --passphrase
    pycoffer keys add  coffer.pcof --unlock-passphrase   # open with the passphrase

``list`` needs no key, and its output is therefore not authenticated.

Using the content
-----------------

.. important::

   ``pycoffer add``, ``ls`` and ``extract`` do **not** work yet with these
   coffers, and no command stores files in them. Use ``generate`` coffers for
   daily work until then.

From Python, with a passphrase coffer :

.. code-block:: python

    from getpass import getpass

    from pycoffer import keyfile, passphrase, rekey
    from pycoffer.coffers.bank import open as bank_open

    path = 'coffer.pcof'
    with rekey.locked(path):
        master = passphrase.unlock(keyfile.load(path), getpass())
        with bank_open(path, 'ab', **keyfile.coffer_keys(master)) as coffer:
            coffer.write(b'my note', 'note.txt')

Removing a key
--------------

Make a copy of the coffer and its ``.keys`` file first. An interrupted removal is
finished or cancelled by the next ``pycoffer keys`` command. A FAT or exFAT stick
unplugged during a write can still be damaged. Destroy the copy once the result
is checked.

The older ``fido`` plugin
-------------------------

With ``auth: fido`` a spare key cannot open the coffer (issue #3) : each key
computes a different secret. Use ``pycoffer keys`` for several keys.
