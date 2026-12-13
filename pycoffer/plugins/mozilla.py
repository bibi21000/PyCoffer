"""Common code for the Mozilla plugins (Firefox, Thunderbird, ...)

Mozilla products don't use the Chromium layout : the profiles are declared
in a profiles.ini file in the profiles base dir of the product and their
data use the same formats (prefs.js, extensions.json, sqlite databases).

The shared code here :
- profiles_base : the profiles dir of the product (per platform)
- default_profile, profiles, profile_info : read profiles.ini
- _import_preferences : the prefs.js file (profile settings)
- _import_extensions : the extensions.json file (installed extensions)

The importers of the product specific files (places.sqlite for Firefox,
abook.sqlite and the mail folders for Thunderbird, ...) stay in the
subclasses.

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import configparser
import json
import logging
import os
import re

from .browser import Browser

log = logging.getLogger(__name__)

_PREF_RE = re.compile(r'user_pref\("((?:[^"\\]|\\.)*)",\s*(.+?)\);\s*$')


class MozillaBrowser(Browser):
    """The base class for the Mozilla products plugins (Firefox, Thunderbird, ...)"""

    profile_marker = 'prefs.js'
    """A file which must exist in a profile directory (used to scan the base
    dir when profiles.ini doesn't list the profiles)."""

    @staticmethod
    def profiles_base():
        """The directory holding the profiles of this product (or None)"""
        raise NotImplementedError

    def default_profile(self):
        """Return the path of the default profile (or None).

        The default is read from profiles.ini (the Default of an Install
        section, then the Profile with Default=1), falling back to the first
        directory holding the profile marker file."""
        base = self.profiles_base()
        if base is None or not os.path.isdir(base):
            return None
        ini = os.path.join(base, 'profiles.ini')
        if os.path.isfile(ini):
            config = configparser.ConfigParser()
            config.read(ini, encoding='utf-8')
            for option in ('Default', 'Path'):
                for section in config.sections():
                    if not config.has_option(section, option):
                        continue
                    if option == 'Path' and config.get(section, 'Default', fallback='0') != '1':
                        continue
                    path = config.get(section, option)
                    path = path if os.path.isabs(path) else os.path.join(base, path)
                    if os.path.isdir(path):
                        return path
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if os.path.isdir(path) and os.path.isfile(os.path.join(path, self.profile_marker)):
                return path
        return None

    def profiles(self):
        """Return the profiles of the current user (or an empty list)

        The profiles listed in profiles.ini (Install sections first, then the
        Profile ones), falling back to the directories holding the profile
        marker file."""
        base = self.profiles_base()
        if base is None or not os.path.isdir(base):
            return []
        ret = []
        ini = os.path.join(base, 'profiles.ini')
        if os.path.isfile(ini):
            config = configparser.ConfigParser()
            config.read(ini, encoding='utf-8')
            for option in ('Default', 'Path'):
                for section in config.sections():
                    if not config.has_option(section, option):
                        continue
                    path = config.get(section, option)
                    path = path if os.path.isabs(path) else os.path.join(base, path)
                    if os.path.isdir(path) and path not in ret:
                        ret.append(path)
        if not ret:
            for name in sorted(os.listdir(base)):
                path = os.path.join(base, name)
                if os.path.isdir(path) and os.path.isfile(os.path.join(path, self.profile_marker)):
                    ret.append(path)
        return ret

    def profile_info(self, profile):
        """Identify a profile : a dict with a 'name' and an 'email' (best effort).

        The name is the Name option of the matching profiles.ini section (the
        one shown by the product itself)."""
        base = self.profiles_base()
        if base is None:
            return {'name': '', 'email': ''}
        ini = os.path.join(base, 'profiles.ini')
        if os.path.isfile(ini):
            wanted = os.path.normpath(os.path.abspath(profile))
            config = configparser.ConfigParser()
            config.read(ini, encoding='utf-8')
            for section in config.sections():
                if not config.has_option(section, 'Path'):
                    continue
                path = config.get(section, 'Path')
                path = path if os.path.isabs(path) else os.path.join(base, path)
                if os.path.normpath(os.path.abspath(path)) == wanted:
                    return {'name': config.get(section, 'Name', fallback=''),
                        'email': ''}
        return {'name': '', 'email': ''}

    def _detect_version(self, path):
        """The product version from the compatibility.ini file of the profile"""
        ini = self._version_file(path, 'compatibility.ini')
        if ini is None:
            return None
        with open(ini, encoding='utf-8', errors='replace') as f:
            for line in f:
                if line.startswith('LastVersion='):
                    version = line.split('=', 1)[1].strip().split('_')[0]
                    return f'{type(self).__name__} {version}' if version else None
        return None

    def _preferences_into_profile(self, target, data):
        """Write a prefs.js file in the profile (only if missing)"""
        native = os.path.join(target, 'prefs.js')
        if os.path.exists(native):
            log.warning("Not overwriting the existing %s", native)
            return None
        with open(native, 'w', encoding='utf-8') as f:
            f.writelines(f'user_pref("{key}", {json.dumps(value)});\n' for key, value in sorted(data.items()))
        return native

    def _import_preferences(self, path, replace=True):
        """Import preferences from a prefs.js file"""
        data = {}
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                match = _PREF_RE.match(line.strip())
                if match is None:
                    continue
                try:
                    key = json.loads('"' + match.group(1) + '"')
                    value = json.loads(match.group(2))
                except ValueError:
                    log.warning("Can't parse pref line : %s", line.strip())
                    continue
                data[key] = value
        if not data:
            raise ValueError(f'No user_pref found in {path}')
        self._add_entry('preferences', 'preferences', data, replace=replace)
        return 1

    def _import_extensions(self, path, replace=True):
        """Import the list of extensions from an extensions.json file"""
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        addons = data.get('addons', []) if isinstance(data, dict) else data
        count = 0
        for addon in addons:
            if not isinstance(addon, dict):
                continue
            locale = addon.get('defaultLocale') or {}
            ext_id = addon.get('id', '')
            name = locale.get('name') or ext_id
            self._add_entry('extensions', name,
                {'id': ext_id, 'version': addon.get('version', ''),
                 'active': bool(addon.get('active')),
                 'description': locale.get('description', '')}, replace=replace)
            count += 1
        return count
