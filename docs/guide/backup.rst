Backup and recovery
===================

Keep your data on three media, one of them elsewhere. Keep the keys apart from it.

Survival USB key
----------------

Use ``survival`` coffers, a FAT32 or exFAT stick, and the profile ``survival-key``::

    pycoffer profile run survival-key
    pycoffer drill  TARGET          # prove that the key can be read back
    pycoffer update TARGET          # after changes
    pycoffer paper  TARGET          # sheet to print and keep with the keys

The stick must never hold the decryption keys.

Splitting a key
---------------

::

    pycoffer split KEY -n 3 -t 2 -d SHARES_DIRECTORY
    pycoffer join share-1-of-3.txt share-3-of-3.txt -o key.hex

``KEY`` on the command line stays in the shell history : do it on an offline
machine and clear the history. Store each share in a different place, and delete
``key.hex`` after use.

Recovering
----------

Use an offline machine or a live USB system. Verify ``MANIFEST.sha256`` against
the paper sheet before running anything from the stick. See
:doc:`/usage/rescue` and ``SURVIVAL_KEY.md``.
