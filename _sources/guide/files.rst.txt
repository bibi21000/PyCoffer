Files, passwords and plugins
============================

Every command has a ``--help`` option.

Files
-----

::

    pycoffer add     -f secret -s PATH [-t NAME] [--replace]
    pycoffer ls      -f secret
    pycoffer extract -f secret -i NAME -p DIRECTORY
    pycoffer extract -f secret --all -p DIRECTORY
    pycoffer delete  -f secret -i NAME --force
    pycoffer rsync   -f secret -s DIRECTORY -t NAME --dry

``crypt`` and ``decrypt`` encrypt an external file with the keys of a coffer::

    pycoffer crypt   -f secret -s report.pdf -t report.pdf.crypt
    pycoffer decrypt -f secret -s report.pdf.crypt -t report.pdf

Passwords and recovery codes
----------------------------

::

    pycoffer password add  -f secret --name NAME --username USER --url URL
    pycoffer password ls   -f secret
    pycoffer password clip -f secret --name NAME
    pycoffer password import-csv -f secret -i passwords.csv
    pycoffer recovery add  -f secret --service google -i codes.txt

Delete ``passwords.csv`` and ``codes.txt`` once the import is checked.

Browsers, mail, development tools
---------------------------------

Plugins : ``chrome``, ``chromium``, ``brave``, ``edge``, ``vivaldi``, ``opera``,
``firefox``, ``safari``, ``thunderbird``, ``applemail``, ``evolution``, ``dev``,
``steam`` and ``takeout``. For example::

    pycoffer firefox profiles
    pycoffer firefox restore -f secret --category bookmarks --to ~/restored

Restore never overwrites an existing file. ``dev`` may hold SSH and GPG keys and
tokens : restore them only on your own machine.

Profiles run several steps at once, see :doc:`/usage/profile`::

    pycoffer profile check import
    pycoffer profile run import --dry
    pycoffer profile run import
