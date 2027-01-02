"""Pytest fixtures and contract validation for third party plugins.

Plugins written by third parties live in their own repository (one package
per plugin, an entry point in the ``cofferfile.plugin`` group). This module
gives them the pytest fixtures they need to test against a real coffer, and
a contract validation which checks everything a plugin must provide to behave
like the built-in ones.

They are **not** loaded automatically : enable them in the ``pyproject.toml``
of the plugin::

    [tool.pytest.ini_options]
    addopts = "-p pycoffer.pytest_plugin"

Then::

    def test_contract(plugin_contract):
        plugin_contract("myplugin")

``plugin_contract(name)`` checks, on every real coffer type (``bank`` and
``store``) :

- the entry point exists, is unique (no clash with a built-in plugin) and loads ;
- the class inherits :class:`pycoffer.plugins.Plugin` and has a known category,
  a ``desc`` and can be created without arguments ;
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
available without pytest : ``validate_plugin(name)`` returns the list of the
problems, and ``validate_plugin_isolation(name)`` only the data isolation
ones (also available as the ``plugin_isolation`` fixture).
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import io
import json
import logging
import os
import pickle
import shutil
import tempfile

from pycoffer import safepickle
from pycoffer.plugins import (
    CliInterface,
    FilePlugin,
    Plugin,
    PluginError,
    ProfileInterface,
)

log = logging.getLogger(__name__)

try:
    import pytest
except ImportError:  # pragma: no cover
    pytest = None

GROUP = 'cofferfile.plugin'
"""The entry point group of the plugins."""


def _metadata():
    """The importlib metadata module."""
    import importlib.metadata
    return importlib.metadata


def _entry_points(group=GROUP):
    """The entry points of a group, as an iterable of selectable entries."""
    return _metadata().entry_points(group=group)


class CofferEnv:
    """A real coffer of a given type, with its configuration file.

    The configuration holds the keys (private, as for a real user, mode 600).
    ``open(mode)`` returns the coffer opened with the mode asked ('wb' to
    create it, 'rb' or 'ab' to reopen it).
    """

    def __init__(self, coffer_type='store', tmpdir=None):
        """Create the configuration of a coffer of type ``coffer_type``."""
        import yaml

        from pycoffer.config import Config
        self.type = coffer_type
        self.tmpdir = tmpdir or tempfile.mkdtemp(prefix='pycoffer-env-')
        self.location = os.path.join(self.tmpdir, 'test.coffer')
        self.conf = Config.generate('test', type=coffer_type, location=self.location)
        self.conffile = os.path.join(self.tmpdir, 'test.conf')
        with open(self.conffile, 'wt', encoding='utf-8') as f:
            yaml.safe_dump(self.conf, f)
        os.chmod(self.conffile, 0o600)

    def open(self, mode='rb', coffer_type=None):
        """Open the coffer with the mode asked."""
        if coffer_type is not None and coffer_type != self.type:
            return CofferEnv(coffer_type, self.tmpdir).open(mode)
        from pycoffer.main_lib import open_coffer
        return open_coffer(self.conffile, 'test', mode)

    def cleanup(self):
        """Remove the temporary directory of the coffer."""
        shutil.rmtree(self.tmpdir, ignore_errors=True)


def validate_plugin(name, coffer_types=('bank', 'store')):
    """Validate the plugin ``name`` against the contract of PyCoffer.

    Every real coffer type of ``coffer_types`` is used for the store
    round-trip of a ``FilePlugin``.

    :returns: the list of the problems found (empty when the plugin follows
        the contract). All the problems are reported, not only the first one.
    """
    problems = []
    plgcls = _load_plugin(name, problems)
    if plgcls is not None:
        _check_class(plgcls, name, problems)
        _check_store(plgcls, name, problems, coffer_types)
        _check_store_isolation(plgcls, name, problems)
        _check_cli(plgcls, name, problems)
        _check_profile(plgcls, name, problems)
    return problems


def validate_plugin_isolation(name, coffer_types=('bank', 'store')):
    """Validate the data isolation of the plugin ``name``.

    The checks a plugin must pass to keep its data (and the data of the
    other plugins) confined in the coffer :

    - the loader of the plugin (:attr:`FilePlugin.store_allowed`) refuses the
      hostile globals (``os.system``, ``builtins.eval``) : a booby-trapped
      store can't run code when the plugin reads it ;
    - it refuses the data classes of the other plugins, unless the plugin
      declares them in its ``store_classes`` (an explicit sharing) ;
    - in a real coffer, the plugin only writes under its own ``arcname``,
      and its instances get no handle on the coffer.

    :returns: the list of the problems found (empty when the data of the
        plugin are confined).
    """
    problems = []
    plgcls = _load_plugin(name, problems)
    if plgcls is not None:
        _check_store_isolation(plgcls, name, problems)
        if issubclass(plgcls, FilePlugin):
            for coffer_type in coffer_types:
                problems.extend(_check_store_in_coffer(plgcls, name, coffer_type))
    return problems


def _load_plugin(name, problems):
    """Load the entry point ``name`` : exists, unique (no built-in clash), loads."""
    eps = [ep for ep in _entry_points(GROUP) if ep.name == name]
    if not eps:
        problems.append(f"No entry point {name!r} in the {GROUP!r} group")
        return None
    if len(eps) > 1:
        values = ', '.join(ep.value for ep in eps)
        problems.append(f"The entry point {name!r} is not unique : {values}")
        if any(ep.value.startswith('pycoffer.plugins.') for ep in eps):
            problems.append(f"The entry point {name!r} clashes with a built-in plugin of pycoffer")
    elif eps[0].value.startswith('pycoffer.plugins.'):
        problems.append(f"The entry point {name!r} clashes with a built-in plugin of pycoffer "
            f"({eps[0].value}) : a third party plugin must not take the name of a built-in one")
    try:
        return eps[0].load()
    except Exception as exc:  # noqa: BLE001 : any load failure is a contract problem
        problems.append(f"The entry point {name!r} ({eps[0].value}) can't be loaded : {exc}")
        return None


def _check_class(plgcls, name, problems):
    """The class is a Plugin with a known category, a desc, and no-args constructor."""
    try:
        Plugin.check(plgcls, name=name)
    except PluginError as exc:
        problems.append(str(exc))
        return
    if not plgcls.desc or plgcls.desc == Plugin.desc:
        problems.append(f"The plugin {name!r} has no desc (still the default of Plugin)")
    try:
        plgcls()
    except Exception as exc:  # noqa: BLE001 : any constructor failure is a contract problem
        problems.append(f"The plugin {name!r} can't be created without arguments : {exc}")


def _check_store(plgcls, name, problems, coffer_types):
    """The contract of a FilePlugin : arcname, store_classes, restricted round-trip."""
    if not issubclass(plgcls, FilePlugin):
        return
    arcname = plgcls.arcname
    if not arcname:
        problems.append(f"The plugin {name!r} has no arcname")
    elif not arcname.startswith('.plugins/'):
        problems.append(f"The arcname {arcname!r} of the plugin {name!r} is not in '.plugins/'")
    for ep in _entry_points(GROUP):
        if ep.name == name:
            continue
        try:
            other = ep.load()
        except Exception:  # a broken other plugin is not our problem
            log.debug("Plugin %r failed to load", ep.name, exc_info=True)
            continue
        if (isinstance(other, type) and issubclass(other, FilePlugin)
                and other.arcname == arcname):
            problems.append(f"The arcname {arcname!r} of the plugin {name!r} "
                f"is already used by the plugin {ep.name!r}")
    store_classes = plgcls.store_classes
    if not store_classes:
        problems.append(f"The plugin {name!r} declares no store_classes")
    elif not all(isinstance(cls, type) for cls in store_classes):
        problems.append(f"The store_classes of the plugin {name!r} "
            "must be classes, not " + repr(store_classes))
    data = io.BytesIO()
    try:
        safepickle.dump({'contract': True}, data)
        data.seek(0)
        safepickle.load(data, allowed=plgcls.store_allowed())
    except Exception as exc:  # noqa: BLE001 : any loader refusal is a contract problem
        problems.append(f"The store_classes of the plugin {name!r} "
            f"can't be used by the restricted loader : {exc}")
    for coffer_type in coffer_types:
        problems.extend(_check_store_in_coffer(plgcls, name, coffer_type))


def _check_store_isolation(plgcls, name, problems):
    """The loader of the plugin refuses the hostile globals and the other plugins."""
    if not issubclass(plgcls, FilePlugin):
        return
    for dangerous in (os.system, eval):
        data = io.BytesIO()
        try:
            safepickle.dump(dangerous, data)
            data.seek(0)
            safepickle.load(data, allowed=plgcls.store_allowed())
        except (safepickle.UnsafePickleError, pickle.UnpicklingError):
            continue
        except Exception as exc:  # noqa: BLE001 : an unexpected error is reported
            problems.append(f"The loader of the plugin {name!r} failed on {dangerous.__qualname__} : {exc}")
            continue
        problems.append(f"The loader of the plugin {name!r} accepts {dangerous.__qualname__} : "
            "a booby-trapped store could run code when the plugin reads it")
    declared = set(plgcls.store_classes)
    for ep in _entry_points(GROUP):
        if ep.name == name:
            continue
        try:
            other = ep.load()
        except Exception:  # a broken other plugin is not our problem
            log.debug("Plugin %r failed to load", ep.name, exc_info=True)
            continue
        if not (isinstance(other, type) and issubclass(other, FilePlugin)):
            continue
        for cls in other.store_classes:
            data = io.BytesIO()
            try:
                safepickle.dump(cls, data)
                data.seek(0)
                safepickle.load(data, allowed=plgcls.store_allowed())
            except (safepickle.UnsafePickleError, pickle.UnpicklingError):
                continue
            except Exception as exc:  # noqa: BLE001
                problems.append(f"The loader of the plugin {name!r} failed on the class "
                    f"{cls.__qualname__} of the plugin {ep.name!r} : {exc}")
                continue
            if cls in declared:
                continue
            problems.append(f"The loader of the plugin {name!r} accepts the data class "
                f"{cls.__qualname__} of the plugin {ep.name!r} without declaring it : the "
                "data of another plugin could be loaded (add it to 'store_classes' only "
                "if the two plugins share their data on purpose)")


def _check_store_in_coffer(plgcls, name, coffer_type):
    """Write and read back the store of the plugin in a real coffer."""
    problems = []
    env = CofferEnv(coffer_type)
    try:
        with env.open('wb') as ff, ff.plugin(name) as plg:
            plg._modified = True
            # A file plugin works on its own store : it must not get a handle
            # on the coffer (only the 'coffer' category plugins do).
            if issubclass(plgcls, FilePlugin) and (hasattr(plg, 'coffer_file')
                    or hasattr(plg, 'crypt_open')):
                problems.append(f"The plugin {name!r} gets a handle on the coffer : "
                    "only the plugins of the 'coffer' category may have one")
        with env.open('rb') as ff:
            data = ff.read(plgcls.arcname)
            safepickle.load(io.BytesIO(data), allowed=plgcls.store_allowed())
            if plgcls.manifest is True:
                probe = plgcls()
                if probe.manifest_data() is not None:
                    json.loads(ff.read(plgcls.arcname + '.json'))
            allowed = {plgcls.arcname}
            if plgcls.manifest is True:
                allowed.add(plgcls.arcname + '.json')
            others = [member.name for member in ff.getmembers()
                if member.name.startswith('.plugins/') and member.name not in allowed]
            if others:
                problems.append(f"The plugin {name!r} wrote outside its arcname "
                    f"{plgcls.arcname!r} : {others}")
    except Exception as exc:  # noqa: BLE001 : any failure is a contract problem
        problems.append(f"The store of the plugin {name!r} can't be written and read back "
            f"on a {coffer_type} coffer : {exc}")
    finally:
        env.cleanup()
    return problems


def _check_cli(plgcls, name, problems):
    """A CliInterface plugin returns a click command."""
    if not issubclass(plgcls, CliInterface):
        return
    import click

    try:
        command = plgcls.cli()
    except Exception as exc:  # noqa: BLE001 : any cli failure is a contract problem
        problems.append(f"The cli() of the plugin {name!r} failed : {exc}")
        return
    if not isinstance(command, click.BaseCommand):
        problems.append(f"The cli() of the plugin {name!r} doesn't return a click command : "
            + repr(command))


def _check_profile(plgcls, name, problems):
    """A ProfileInterface plugin describes its parameters and implements profile_run."""
    if not issubclass(plgcls, ProfileInterface):
        return
    if not isinstance(plgcls.profile_params, dict):
        problems.append(f"The profile_params of the plugin {name!r} must be a dict : "
            + repr(plgcls.profile_params))
    elif not set(plgcls.profile_required).issubset(plgcls.profile_params):
        problems.append(f"The profile_required of the plugin {name!r} "
            f"is not a subset of its profile_params : {sorted(plgcls.profile_required)}")
    if plgcls.profile_mode not in ('r', 'a'):
        problems.append(f"The profile_mode of the plugin {name!r} must be 'r' or 'a' : "
            + repr(plgcls.profile_mode))
    if plgcls.profile_run is ProfileInterface.profile_run:
        problems.append(f"The plugin {name!r} doesn't implement profile_run")


if pytest is not None:

    @pytest.fixture
    def coffer_type():
        """The real coffer types on which the contract is validated.

        Override this fixture in your tests to restrict the types (one test
        per type with ``params`` for example)."""
        return ('bank', 'store')

    @pytest.fixture
    def random_path():
        """Create and return a temporary directory (cleaned up after the test)"""
        tmpdir = tempfile.TemporaryDirectory()
        yield tmpdir.name
        tmpdir.cleanup()

    @pytest.fixture
    def random_name():
        """Return a random string which can be used as a filename"""
        import random
        import string
        return ''.join(random.choices(string.ascii_uppercase + string.digits, k=8))

    @pytest.fixture
    def coffer_env(coffer_type, random_path):
        """A real coffer (the first type of ``coffer_type``) with its configuration file.

        ``coffer_env.open(mode)`` opens it (see :class:`CofferEnv`)."""
        return CofferEnv(coffer_type[0], random_path)

    @pytest.fixture
    def coffer_open(coffer_env):
        """A real coffer, opened for writing and closed after the test."""
        with coffer_env.open('wb') as coffer:
            yield coffer

    @pytest.fixture
    def plugin_contract(coffer_type):
        """Validate a plugin against the contract of PyCoffer.

        All the problems found are reported together in the assertion message::

            def test_contract(plugin_contract):
                plugin_contract("myplugin")
        """
        def check(name):
            problems = validate_plugin(name, coffer_types=tuple(coffer_type))
            message = '\n'.join('- ' + problem for problem in problems)
            assert not problems, f'The plugin {name!r} does not follow the contract :\n{message}'
            return problems
        return check

    @pytest.fixture
    def plugin_isolation(coffer_type):
        """Validate the data isolation of a plugin (see :func:`validate_plugin_isolation`).

        The loader of the plugin must refuse the hostile globals and the data
        classes of the other plugins, the plugin must only write under its own
        ``arcname`` and its instances must not get a handle on the coffer::

            def test_isolation(plugin_isolation):
                plugin_isolation("myplugin")
        """
        def check(name):
            problems = validate_plugin_isolation(name, coffer_types=tuple(coffer_type))
            message = '\n'.join('- ' + problem for problem in problems)
            assert not problems, f'The data of the plugin {name!r} are not confined :\n{message}'
            return problems
        return check
