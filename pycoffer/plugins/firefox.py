"""Store Mozilla Firefox data in coffer

Firefox doesn't use the Chromium layout : it has its own importers.
Supported categories :
- bookmarks : the moz_bookmarks/moz_places tables of places.sqlite
- passwords : a CSV file exported by Firefox (about:logins, menu). They are
  encrypted in logins.json : only the export can be imported.
- autofill : the moz_formhistory table of formhistory.sqlite
- history : the moz_places table of places.sqlite
- preferences : the prefs.js file (profile settings)
- extensions : the extensions.json file (installed extensions)

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import configparser
import csv
import json
import logging
import os
import re
from typing import ClassVar
from urllib.parse import urlparse

from . import classproperty
from .browser import Browser, BrowserInfoPublic, unix_micro_time

log = logging.getLogger(__name__)

_PREF_RE = re.compile(r'user_pref\("((?:[^"\\]|\\.)*)",\s*(.+?)\);\s*$')


class FirefoxInfoPublic(BrowserInfoPublic):
    """Public info about a Firefox entry"""


class FirefoxInfo(FirefoxInfoPublic):
    """Info about a Firefox entry"""


class Firefox(Browser):
    desc = "Manage Mozilla Firefox data in coffer"
    arcname = '.plugins/firefox'
    store_classes = (FirefoxInfo, FirefoxInfoPublic)
    categories = ('bookmarks', 'passwords', 'autofill', 'history',
        'preferences', 'extensions')
    category_docs: ClassVar[dict] = {
        'bookmarks': 'The moz_bookmarks/moz_places tables of places.sqlite.',
        'passwords': 'A CSV file exported by Firefox (about:logins, menu). They '
            'are encrypted in logins.json : only the export can be imported.',
        'autofill': 'Pre-filled forms entries (formhistory.sqlite database).',
        'history': 'Visited urls (moz_places table of places.sqlite).',
        'preferences': 'The prefs.js file (profile settings).',
        'extensions': 'The extensions.json file (installed extensions).',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return FirefoxInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return FirefoxInfoPublic

    @staticmethod
    def profiles_base():
        """The directory holding the Firefox profiles on this platform (or None)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('APPDATA', os.path.join(home, 'AppData', 'Roaming'))
            return os.path.join(base, 'Mozilla', 'Firefox')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'Firefox')
        return os.path.join(home, '.mozilla', 'firefox')

    def default_profile(self):
        """Return the path of the default Firefox profile (or None).

        The default is read from profiles.ini (the Default of an Install
        section, then the Profile with Default=1), falling back to the first
        directory holding a places.sqlite file."""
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
            if os.path.isdir(path) and os.path.isfile(os.path.join(path, 'places.sqlite')):
                return path
        return None

    def profiles(self):
        """Return the Firefox profiles of the current user (or an empty list)

        The profiles listed in profiles.ini (Install sections first, then the
        Profile ones), falling back to the directories holding a
        places.sqlite file."""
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
                if os.path.isdir(path) and os.path.isfile(os.path.join(path, 'places.sqlite')):
                    ret.append(path)
        return ret

    def profile_info(self, profile):
        """Identify a profile : a dict with a 'name' and an 'email' (best effort).

        The name is the Name option of the matching profiles.ini section (the
        one shown by Firefox itself)."""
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

    def discover(self, profile=None):
        """Find the files of every category in a Firefox profile directory.

        Returns a dict of category -> path (or None when the file doesn't exist
        or can't be read without a manual export : passwords)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Firefox profile directory not found : {profile}")
        candidates = {
            'bookmarks': os.path.join(profile, 'places.sqlite'),
            'history': os.path.join(profile, 'places.sqlite'),
            'autofill': os.path.join(profile, 'formhistory.sqlite'),
            'preferences': os.path.join(profile, 'prefs.js'),
            'extensions': os.path.join(profile, 'extensions.json'),
        }
        found = {category: (path if os.path.exists(path) else None)
            for category, path in candidates.items()}
        found['passwords'] = None
        return found

    def _import_bookmarks(self, path, replace=True):
        """Import bookmarks from a places.sqlite database"""
        bookmarks, places = self._open_sqlite(path, [
            'SELECT id, parent, type, title, fk, dateAdded FROM moz_bookmarks',
            'SELECT id, url FROM moz_places'])
        urls = dict(places)
        folders = {bid: (parent, title)
            for bid, parent, btype, title, fk, date_added in bookmarks if btype == 2}

        def folder_path(folder_id):
            parts = []
            seen = set()
            while folder_id in folders and folder_id not in seen:
                seen.add(folder_id)
                parent, title = folders[folder_id]
                if parent not in folders:
                    break
                if title:
                    parts.append(title)
                folder_id = parent
            return '/'.join(reversed(parts))

        count = 0
        for bid, parent, btype, title, fk, date_added in bookmarks:
            if btype != 1:
                continue
            url = urls.get(fk, '')
            self._add_entry('bookmarks', title or url,
                {'url': url, 'folder': folder_path(parent),
                 'date_added': unix_micro_time(date_added)}, replace=replace)
            count += 1
        return count

    def _import_passwords(self, path, replace=True):
        """Import passwords from a CSV file exported by Firefox (about:logins)"""
        count = 0
        with open(path, encoding='utf-8') as csv_file:
            for row in csv.DictReader(csv_file):
                if row.get('url') is None or row.get('password') is None:
                    raise ValueError(f'Wanted columns url and password but found {list(row)}')
                name = urlparse(row['url']).netloc or row['url']
                data = {'url': row['url'], 'username': row.get('username', ''),
                    'password': row['password']}
                for column in ('httpRealm', 'formActionOrigin'):
                    if row.get(column):
                        data[column.lower()] = row[column]
                for column in ('timeCreated', 'timeLastUsed', 'timePasswordChanged'):
                    if row.get(column):
                        data[column.lower()] = unix_micro_time(row[column])
                self._add_entry('passwords', name, data, replace=replace)
                count += 1
        return count

    def _import_autofill(self, path, replace=True):
        """Import pre-filled forms entries from a formhistory.sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT fieldname, value, timesUsed, firstUsed, lastUsed FROM moz_formhistory')
        for fieldname, value, times_used, first_used, last_used in rows:
            self._add_entry('autofill', fieldname,
                {'value': value, 'count': times_used,
                 'date_created': unix_micro_time(first_used),
                 'date_last_used': unix_micro_time(last_used)}, replace=replace)
        return len(rows)

    def _import_history(self, path, replace=True):
        """Import visited urls from the moz_places table of a places.sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT url, title, visit_count, last_visit_date, hidden FROM moz_places')
        for url, title, visit_count, last_visit, hidden in rows:
            self._add_entry('history', url,
                {'title': title, 'visit_count': visit_count,
                 'last_visit': unix_micro_time(last_visit), 'hidden': bool(hidden)},
                replace=replace)
        return len(rows)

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
