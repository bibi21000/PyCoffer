Plugin development
======================

Look at examples in plugins directory.

Profiles
--------

A plugin can be used in a profile (see :doc:`../usage/profile`) by inheriting
``pycoffer.plugins.ProfileInterface``.

Third party plugins
-------------------

Plugins written by third parties live in their own repository,
`PyCoffer-Plugins <https://github.com/bibi21000/PyCoffer-Plugins>`_ : one
directory per plugin, a skeleton (``__skel__``) and ``manage.py`` to create a
new one. A plugin is a standalone Python package which declares an entry point
in the ``cofferfile.plugin`` group.

Validate a plugin
~~~~~~~~~~~~~~~~~

PyCoffer ships the pytest fixtures used to validate a plugin :
``pycoffer.pytest_plugin``. They are **not** loaded automatically : enable them
in the ``pyproject.toml`` of the plugin::

    [tool.pytest.ini_options]
    addopts = "-p pycoffer.pytest_plugin"

Then::

    def test_contract(plugin_contract):
        plugin_contract("myplugin")

``plugin_contract(name)`` checks, on every real coffer type (``bank`` and
``store``) :

- the entry point exists, is unique (no clash with a built-in plugin) and loads ;
- the class inherits ``pycoffer.plugins.Plugin`` and has a known category, a
  ``desc`` and can be created without arguments ;
- a ``FilePlugin`` has an ``arcname`` in ``.plugins/`` (not used by another
  plugin), declares its ``store_classes``, and its store can be written and
  read back through the restricted loader (:mod:`pycoffer.safepickle`) ;
- the data of a ``FilePlugin`` are confined : its loader refuses the classes
  of the other plugins and the hostile globals (``os.system``, ``eval``), its
  store stays under its own ``arcname``, and its instances get no handle on
  the coffer ;
- a ``CliInterface`` returns a click command ; a ``ProfileInterface`` has
  consistent ``profile_params`` / ``profile_required`` / ``profile_mode`` and
  implements ``profile_run``.

All the problems found are reported together. The other fixtures are
``coffer_type`` (override it to restrict the types), ``coffer_env`` (a real
coffer with its configuration file, ``coffer_env.open(mode)``),
``coffer_open``, ``random_path`` and ``random_name``. The same check is
available without pytest : ``pycoffer.pytest_plugin.validate_plugin(name)``
returns the list of the problems.

The data isolation can also be checked on its own, with the
``plugin_isolation`` fixture (or
``pycoffer.pytest_plugin.validate_plugin_isolation(name)`` without pytest) :
