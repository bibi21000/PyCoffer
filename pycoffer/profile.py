"""PyCoffer profiles.

A profile groups several commands (the *steps*) which are run one after the
other on a coffer : synchronise a directory, import the data of a browser, ...

The profiles are described in a YAML file (``~/.pycoffer-profiles.yml`` by
default) :

.. code-block:: yaml

    daily:
      description: Everything I want in my coffer
      coffer: confidential        # optional : the default coffer is used otherwise
      steps:
        - plugin: rsync           # the name of the plugin (its entry point)
          source: ~/Documents
          target: documents
        - plugin: chrome
          categories: [bookmarks, history]
          passwords: ~/Downloads/chrome-passwords.csv

A plugin can be used in a profile if it inherits
:class:`pycoffer.plugins.ProfileInterface` : nothing else to change in pycoffer.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import logging
import os

from .plugins import FilePlugin, Plugin, PluginError, ProfileInterface

log = logging.getLogger(__name__)

DEFAULT_PROFILES_FILE = os.path.join(os.path.expanduser("~"), ".pycoffer-profiles.yml")
"""The default file of the profiles."""

PROFILE_KEYS = ('description', 'coffer', 'steps')
"""The keys allowed for a profile."""


class ProfileError(Exception):
    """A profile is not valid or can't be run."""


class Step:
    """One step of a profile : a plugin and its parameters."""

    def __init__(self, plugin, params=None, index=None):
        self.plugin = plugin
        self.params = dict(params or {})
        self.index = index

    @property
    def label(self):
        """A short description of the step, for messages."""
        if self.index is None:
            return self.plugin
        return f'step {self.index} ({self.plugin})'

    def resolved_params(self):
        """The parameters, with ``~`` expanded in the paths."""
        ret = {}
        for key, value in self.params.items():
            if isinstance(value, str):
                value = os.path.expanduser(value)
            ret[key] = value
        return ret

    def __repr__(self):
        return f'<Step {self.label}>'


class Profile:
    """A named list of steps."""

    def __init__(self, name, steps, coffer=None, description=None):
        self.name = name
        self.steps = list(steps)
        self.coffer = coffer
        self.description = description

    def __repr__(self):
        return f'<Profile {self.name!r} {len(self.steps)} step(s)>'

    def to_dict(self):
        """Convert to the structure of the profiles file"""
        ret = {}
        if self.description is not None:
            ret['description'] = self.description
        if self.coffer is not None:
            ret['coffer'] = self.coffer
        ret['steps'] = [dict(plugin=step.plugin, **step.params) for step in self.steps]
        return ret


def load_plugin(name):
    """Return the class of the plugin ``name``, which must support profiles."""
    try:
        plgcls = Plugin.collect(name=name)
    except PluginError as exc:
        raise ProfileError(str(exc)) from exc
    if len(plgcls) != 1:
        raise ProfileError(f"Unknown plugin {name!r} : found {len(plgcls)} matches")
    plgcls = plgcls[0]
    try:
        Plugin.check(plgcls, name=name)
        if issubclass(plgcls, FilePlugin):
            FilePlugin.check_space(plgcls, name=name)
    except PluginError as exc:
        raise ProfileError(str(exc)) from exc
    if not issubclass(plgcls, ProfileInterface):
        raise ProfileError(f"Plugin {name!r} can't be used in a profile "
            "(it doesn't implement ProfileInterface)")
    return plgcls


def parse_profile(name, data):
    """Build a :class:`Profile` from its description in the profiles file.

    Only the structure is checked : see :func:`validate` for the plugins."""
    if not isinstance(data, dict):
        raise ProfileError(f"Profile {name!r} must be a mapping")
    unknown = sorted(set(data) - set(PROFILE_KEYS))
    if unknown:
        raise ProfileError(f"Profile {name!r} : unknown key(s) {unknown} "
            f"(allowed : {list(PROFILE_KEYS)})")
    raw_steps = data.get('steps')
    if not isinstance(raw_steps, list) or len(raw_steps) == 0:
        raise ProfileError(f"Profile {name!r} needs a non empty list of 'steps'")
    steps = []
    for index, raw in enumerate(raw_steps, start=1):
        if not isinstance(raw, dict) or not isinstance(raw.get('plugin'), str):
            raise ProfileError(f"Profile {name!r}, step {index} : "
                "a step is a mapping with a 'plugin' name")
        params = {k: v for k, v in raw.items() if k != 'plugin'}
        steps.append(Step(raw['plugin'], params, index=index))
    return Profile(name, steps, coffer=data.get('coffer'),
        description=data.get('description'))


def load_profiles(filename=None):
    """Load the profiles file : returns a dict name -> :class:`Profile`.

    A missing file is an empty list of profiles."""
    import yaml
    if filename is None:
        filename = DEFAULT_PROFILES_FILE
    if not os.path.isfile(filename):
        return {}
    with open(filename, 'r', encoding='utf-8') as f:
        try:
            data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            raise ProfileError(f"{filename} is not a valid YAML file : {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ProfileError(f"{filename} must contain a mapping of profiles")
    return {str(name): parse_profile(str(name), value) for name, value in data.items()}


def get_profile(name, filename=None):
    """Return the profile ``name`` of the profiles file"""
    profiles = load_profiles(filename)
    if name not in profiles:
        known = ', '.join(sorted(profiles)) or 'none'
        raise ProfileError(f"Unknown profile {name!r} (known profiles : {known})")
    return profiles[name]


def validate(profile, read_only=False):
    """Check every step of a profile : known plugin, known and required parameters.

    Nothing is run. A profile must be validated before being run : a typo in the
    last step must not be discovered after the first ones have been done.

    :param read_only: rescue mode : refuse the steps whose plugin may change
        the coffer (see :attr:`ProfileInterface.profile_mode`).
    :returns: the list of the ``(step, plugin class)``"""
    ret = []
    for step in profile.steps:
        try:
            plgcls = load_plugin(step.plugin)
            if read_only and plgcls.profile_mode != 'r':
                raise ProfileError("refuses a step which may change the coffer "
                    f"(plugin {step.plugin!r} opens it in {plgcls.profile_mode!r} mode)")
            unknown = sorted(set(step.params) - set(plgcls.profile_params))
            if unknown:
                raise ProfileError(f"unknown parameter(s) {unknown} "
                    f"(allowed : {sorted(plgcls.profile_params)})")
            missing = [k for k in plgcls.profile_required if k not in step.params]
            if missing:
                raise ProfileError(f"missing parameter(s) {missing}")
        except ProfileError as exc:
            raise ProfileError(f"Profile {profile.name!r}, {step.label} : {exc}") from exc
        ret.append((step, plgcls))
    return ret


def open_mode(plugin_classes, dry=False, read_only=False):
    """The mode to open the coffer in for a list of plugin classes.

    Read only for a dry run, a read-only (rescue) profile, or when no plugin
    changes the coffer."""
    if dry is True or read_only is True:
        return 'r'
    if any(plgcls.profile_mode != 'r' for plgcls in plugin_classes):
        return 'a'
    return 'r'


class StepResult:
    """The result of a step : its lines, or the error"""

    def __init__(self, step, lines=None, error=None):
        self.step = step
        self.lines = list(lines or ())
        self.error = error

    @property
    def ok(self):
        return self.error is None


def run_steps(coffer_file, steps, dry=False, keep_going=False):
    """Run the steps in an opened coffer.

    :param coffer_file: the opened coffer (see :func:`pycoffer.main_lib.open_coffer`).
    :param steps: the list of ``(step, plugin class)`` returned by :func:`validate`.
    :param dry: don't change anything.
    :param keep_going: run the next steps when one fails. By default the first
        failure stops the profile (the steps already done are kept).
    :returns: the list of :class:`StepResult` of the steps which have been run.
    """
    results = []
    for step, plgcls in steps:
        try:
            with coffer_file.plugin(step.plugin) as plg:
                lines = plg.profile_run(dry=dry, **step.resolved_params())
        except Exception as exc:
            # A step can fail for many reasons (file not found, bad data, ...)
            log.debug("%s failed", step.label, exc_info=True)
            results.append(StepResult(step, error=f'{type(exc).__name__}: {exc}'))
            if keep_going is False:
                break
            continue
        results.append(StepResult(step, lines=lines))
    return results


def run_profile(open_coffer, profile, dry=False, keep_going=False, read_only=False):
    """Validate then run a profile.

    :param open_coffer: a function ``mode -> coffer`` (a context manager).
    :param read_only: rescue mode : refuse any step which may change the
        coffer, and open the coffer read only. Nothing is run when one step
        is refused.
    :returns: the list of :class:`StepResult`."""
    steps = validate(profile, read_only=read_only)
    mode = open_mode([plgcls for _, plgcls in steps], dry=dry, read_only=read_only)
    with open_coffer(mode) as ff:
        return run_steps(ff, steps, dry=dry, keep_going=keep_going)


def plugins_for_profile():
    """The plugins which can be used in a profile : a dict name -> class"""
    eps = Plugin._imp_metadata.entry_points()
    ret = {}
    for grp in eps.groups:
        if grp == 'cofferfile.plugin' or grp.startswith('cofferfile.plugin.'):
            for ep in Plugin._imp_metadata.entry_points(group=grp):
                try:
                    plgcls = ep.load()
                except Exception:  # noqa: BLE001
                    log.warning("Can't load plugin %r", ep.name)
                    continue
                if isinstance(plgcls, type) and issubclass(plgcls, ProfileInterface):
                    ret[ep.name] = plgcls
    return ret
