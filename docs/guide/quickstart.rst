Quick guide
===========

Install
-------

Use a virtual environment on a machine you trust::

    git clone https://github.com/bibi21000/PyCoffer
    cd PyCoffer
    python -m venv .venv
    source .venv/bin/activate        # Windows : .venv\Scripts\activate
    pip install ".[cli]"
    pycoffer version

A coffer in five commands
-------------------------

::

    pycoffer generate -f secret --location ~/secret.pcof -o ~/.pycofferrc
    pycoffer add     -f secret -s ~/Documents/contract.pdf
    pycoffer ls      -f secret
    pycoffer extract -f secret -i contract.pdf -p ~/recovered
    pycoffer password add -f secret --name mail --username alice

On Windows, replace ``~`` with ``%USERPROFILE%`` (cmd) or ``$HOME`` (PowerShell).

Before you go further
---------------------

1. ``~/.pycofferrc`` **contains the keys in clear**. Whoever reads it can open
   your coffers. Lose it, and your data is lost for good.
2. Back up the keys and the coffers on **different** media.
3. Test a restore today.

For coffers opened by a FIDO2 key or a passphrase instead of a key file, see :doc:`keys`.
