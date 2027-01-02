Troubleshooting
===============

``PermissionError`` on the configuration file
    Others can read it : ``chmod 600 ~/.pycofferrc``.

Legacy format refused
    ``pycoffer upgrade -f NAME --check``, then without ``--check``
    (with ``allow_legacy`` set in the configuration). Keep a copy first.

``No FIDO2 key found``
    Check the USB connection and, on Linux, the udev rules :
    ``pycoffer check fido --all --details``.

No ``hmac-secret`` returned on Windows
    The key or the Windows version may be too old.

``The coffer is in use``
    Another PyCoffer process holds the lock. Wait for it to finish.

Not enough space while opening
    The temporary directory in RAM is too small : set ``PYCOFFER_TMPDIR`` to a
    directory on an encrypted disk.

Wrong or lost key
    There is no back door. Only another slot or a copy of the key can help.
