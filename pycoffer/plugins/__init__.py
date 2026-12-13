__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import logging
import sys
from typing import ClassVar

from cofferfile.decorator import reify

log = logging.getLogger(__name__)

CATEGORIES = ('coffer', 'file', 'other', 'auth')
"""The known plugin categories."""


class PluginError(Exception):
    """A plugin can't be loaded or is not valid."""


class PluginNotFoundError(PluginError, IndexError):
    """No plugin (or more than one) found for a name.

    It is also an ``IndexError`` for compatibility."""


class classproperty:
    """A read-only property available on the class and on its instances.

    ``@classmethod`` chained with ``@property`` is not supported anymore
    since Python 3.13."""

    def __init__(self, fget):
        self.fget = fget
        self.__doc__ = fget.__doc__

    def __get__(self, inst, objtype=None):
        if objtype is None:
            objtype = type(inst)
        return self.fget(objtype)


class PluginInfo:
    """Data used with plugin. Better to use class than free data"""

    def __init__(self, name=None, ctime=None, mtime=None):
        """Helper for passowrd info"""
        self.name = name
        if ctime is None:
            self.ctime = datetime.datetime.now()
        else:
            self.ctime = ctime
        if mtime is None:
            self.mtime = datetime.datetime.now()
        else:
            self.mtime = mtime

    def to_dict(self):
        """Convert to dict (a copy : changing it doesn't change the info)"""
        return dict(vars(self))

    def __repr__(self):
        """A repr of the plugin information"""
        if hasattr(self, 'name'):
            s = self.name
        else:
            s = 'Unknown'
        return '<PluginInfo ' + repr(s) + ' ' + hex(id(self)) + '>'

class Plugin:
    """The base class for plugins"""
    category = None
    desc = "Description"

    @reify
    def _imp_metadata(cls):
        """Lazy loader for metadata"""
        import importlib
        if sys.version_info < (3, 10):  # pragma: no cover
            return importlib.import_module('importlib_metadata')
        else:
            return importlib.import_module('importlib.metadata')

    @classmethod
    def collect(cls, name=None, group="cofferfile.plugin"):
        """Collect plugins.

        ``group`` matches the entry point group itself and its sub-groups
        (``group.xxx``), not any group which only starts with the same letters.

        When ``name`` is None (listing), a plugin which can't be loaded (missing
        dependency, bug, ...) is logged and skipped : it must not break the others
        (the command line is built from all the plugins). When a ``name`` is
        asked, a failure is raised as a :class:`PluginError`.
        """
        eps = cls._imp_metadata.entry_points()
        grps = []
        for grp in eps.groups:
            if grp == group or grp.startswith(group + '.'):
                grps.append(grp)

        plugins = []
        for grp in grps:
            for ep in cls._imp_metadata.entry_points(group=grp):
                if name is not None and ep.name != name:
                    continue
                try:
                    plugins.append(ep.load())
                except Exception as exc:
                    if name is not None:
                        raise PluginError(f"Can't load plugin {ep.name!r} ({ep.value}) : {exc}") from exc
                    log.warning("Can't load plugin %r (%s) : %s", ep.name, ep.value, exc)
                    log.debug("Plugin %r failed to load", ep.name, exc_info=True)

        return plugins

    @classmethod
    def check(cls, plgcls, name=None):
        """Check that a loaded entry point is a valid plugin.

        Raises a :class:`PluginError` if it is not a subclass of :class:`Plugin`
        or if its category is unknown : never run something which is not a plugin."""
        if not (isinstance(plgcls, type) and issubclass(plgcls, Plugin)):
            raise PluginError(f"Plugin {name!r} is not a subclass of Plugin : {plgcls!r}")
        if plgcls.category not in CATEGORIES:
            raise PluginError(f"Plugin {name!r} has an unknown category {plgcls.category!r} : "
                f"should be one of {CATEGORIES}")

    @classmethod
    def collect_cli(cls, group="cofferfile.plugin"):
        """Collect plugins with cli interface"""
        return [ plg for plg in cls.collect(group=group) if issubclass(plg, CliInterface)]

    @classmethod
    def collect_profile(cls, group="cofferfile.plugin"):
        """Collect plugins which can be run as a step of a profile"""
        return [ plg for plg in cls.collect(group=group) if issubclass(plg, ProfileInterface)]

    @classproperty
    def Info(cls):
        """Factory for Info data"""
        return PluginInfo

class CofferPlugin(Plugin):
    """The Coffer plugin class
    These plugins have total access to the coffer.
    They should manage locks, ...
    """
    category = 'coffer'

    def __init__(self):
        self._modified = False
        self.coffer_file = None
        """The coffer file"""

    @property
    def modified(self):
        return self._modified

    def run(self, coffer):
        return None

class OtherPlugin(Plugin):
    """The Other plugin class
    These plugins have access to the crypting method
    """
    category = 'other'

    def __init__(self):
        self.crypt_open = None
        """The open crypted method"""

class AuthPlugin(Plugin):
    """The Auth plugin class
    """
    category = 'auth'

    @classmethod
    def authorize(cls, config):
        """Put info in config to authorize access"""
        raise NotImplementedError

def _spaces_clash(first, second):
    """True when the spaces of two arcnames overlap

    The space of a plugin is its arcname, its manifest (``<arcname>.json``)
    and everything below its arcname."""
    return (first == second or first == second + '.json' or second == first + '.json'
        or first.startswith(second + '/') or second.startswith(first + '/'))


class FilePlugin(Plugin):
    """The File plugin class
    These plugins have access to a pickle arcname to store their datas.
    """
    category = 'file'
    arcname = None
    """The name of the picke for data. Should be in .plugins/ directory."""
    store_classes = ()
    """The classes of the data stored by the plugin.

    The pickle of the plugin is loaded in restricted mode (see
    :mod:`pycoffer.safepickle`) : only builtin types, ``datetime`` and these
    classes (and :class:`PluginInfo`) can be loaded. A class which is not
    declared here can be dumped but is refused when loading."""
    manifest = False
    """Write a human readable JSON manifest (``<arcname>.json``) in the coffer
    next to the pickle store, each time the store changes."""

    PLUGIN_SPACE = '.plugins/'
    """The only directory of the coffer where the plugins can store their data."""

    @classmethod
    def check_space(cls, plgcls, name=None, group='cofferfile.plugin'):
        """Check that the plugin ``plgcls`` can only read and write in its own space.

        The space of a plugin in the coffer is its ``arcname``, its manifest
        (``<arcname>.json``) and everything below its ``arcname``. The
        ``arcname`` itself must live in ``.plugins/`` (the space of the
        plugins) : a plugin can never read nor write the data of the coffer
        itself, of another plugin, nor anything outside ``.plugins/``.

        Raises a :class:`PluginError` when the ``arcname`` is outside
        ``.plugins/``, tries to escape it or clashes with the space of
        another plugin of the ``group``."""
        arcname = plgcls.arcname
        if not arcname:
            raise PluginError(f"Plugin {name!r} has no arcname")
        if arcname != '.plugins' and not arcname.startswith(cls.PLUGIN_SPACE):
            raise PluginError(f"Plugin {name!r} can't use the arcname {arcname!r} : "
                f"the space of a plugin is limited to {cls.PLUGIN_SPACE!r}")
        if '..' in arcname.split('/'):
            raise PluginError(f"Plugin {name!r} can't use the arcname {arcname!r} : "
                "'..' can't be used to escape the plugin space")
        for ep in cls._imp_metadata.entry_points(group=group):
            if ep.name == name:
                continue
            try:
                other = ep.load()
            except Exception:  # a broken other plugin is not our problem
                log.debug("Plugin %r failed to load", ep.name, exc_info=True)
                continue
            if (isinstance(other, type) and issubclass(other, FilePlugin)
                    and other.arcname and _spaces_clash(arcname, other.arcname)):
                raise PluginError(f"Plugin {name!r} can't use the arcname {arcname!r} : "
                    f"it clashes with the space of the plugin {ep.name!r} ({other.arcname!r})")

    def __init__(self):
        self._modified = False

    @classmethod
    def store_allowed(cls):
        """The classes allowed when loading the store of the plugin"""
        return (PluginInfo,) + tuple(cls.store_classes)

    @property
    def modified(self):
        return self._modified

    def store_dump(self, data):
        return None

    def store_load(self, data):
        self._modified = False

    def manifest_data(self):
        """Return the (JSON serializable) manifest of the store, or None

        The manifest is stored in the coffer as a plain JSON file : it stays
        readable by a human, even decades after the last python runtime."""
        return

class CliInterface:
    """The CLI plugin interfacce
    Used to collect plugins with cli
    """
    @classmethod
    def cli(cls):
        """Load the click interface"""
        raise NotImplementedError

class AuthInterface:
    """The Auth plugin interfacce
    Used to collect plugins with auth
    """

class ConfigInterface:
    """The CLI plugin interfacce
    Used to collect plugins with cli
    """
    @classmethod
    def generate_config(cls):
        """Return a tuple of private_config and cert_config"""
        raise NotImplementedError


class ProfileInterface:
    """The profile plugin interface.

    A profile is a list of steps. Each step names a plugin (its entry point
    name) and gives it parameters : a plugin which inherits this interface can
    be used in a profile, without changing anything else in pycoffer.

    The plugin has to implement :meth:`profile_run` and to describe its
    parameters in :attr:`profile_params`.
    """
    profile_mode = 'a'
    """The mode the coffer must be opened in to run the step : 'r' if the
    plugin never changes the coffer, 'a' otherwise."""
    profile_params: ClassVar[dict] = {}
    """The parameters accepted in a step : name -> help text."""
    profile_required = ()
    """The names of the parameters which must be given in a step."""

    def profile_run(self, dry=False, **params):
        """Run the step, with the parameters of the profile.

        With ``dry`` nothing must be changed : only tell what would be done.

        :returns: a list of lines (str) describing what has been done."""
        raise NotImplementedError
