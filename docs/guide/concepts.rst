Concepts and configuration
==========================

A **coffer** is one encrypted file. Its **keys** come from one of two places :

- the **configuration file** (``~/.pycofferrc``, YAML), used by ``add``, ``ls``,
  ``extract`` and the plugins, with ``-c`` for another file and ``-f`` to name the coffer ;
- a **key file** next to the coffer, used by ``pycoffer keys`` (see :doc:`keys`).

These two kinds are not interchangeable.

Create more coffers in the same configuration with ``--append``::

    pycoffer generate -f archive --type survival --location ~/archive.coffer \
        -o ~/.pycofferrc --append

``--backup .backup`` keeps the previous version of the coffer. That old version
opens with the same keys and may still hold files you deleted.

A coffer holds at most 900 MiB : use several for bigger data.
