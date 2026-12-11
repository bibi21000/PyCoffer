"""Store Google Chrome data in coffer

Supported categories :
- bookmarks : the JSON Bookmarks file
- passwords : a CSV file exported from Chrome (like the password plugin)
- autofill : the 'autofill' table of the 'Web Data' sqlite database
- history : the 'urls' table of the 'History' sqlite database
- search : the 'keywords' table of the 'Web Data' sqlite database
- preferences : the JSON Preferences file
- extensions : the manifest.json of each extension in the Extensions directory

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import csv
import datetime
import json
import logging
import os
import shutil
import sqlite3
import tempfile

from cofferfile.decorator import reify

from . import CliInterface, FilePlugin, PluginInfo, classproperty

log = logging.getLogger(__name__)

CHROME_EPOCH_START = datetime.datetime(1601, 1, 1)
"""Chrome timestamps are microseconds since 1601-01-01."""


def chrome_time(microseconds):
    """Convert a Chrome timestamp to a :class:`datetime.datetime`.

    Returns None for a missing (0) timestamp."""
    if not microseconds:
        return None
    microseconds = int(microseconds)
    try:
        return CHROME_EPOCH_START + datetime.timedelta(microseconds=microseconds)
    except OverflowError:
        log.warning("Invalid chrome timestamp %r", microseconds)
        return None


class ChromeInfoPublic(PluginInfo):
    """Public (non sensitive) info about a Chrome entry"""

    def __init__(self, name=None, category=None, data=None, owner='chrome', **kwargs):
        """Helper for chrome public info"""
        super().__init__(name=name, **kwargs)
        self.category = category
        self.data = data if data is not None else {}
        self.owner = owner


class ChromeInfo(ChromeInfoPublic):
    """Info about a Chrome entry, may hold sensitive data"""

    def to_public(self):
        """Remove sensitive data (never dump passwords in a public info)"""
        data = {k: v for k, v in self.data.items() if k != 'password'}
        return ChromeInfoPublic(name=self.name, category=self.category,
            data=data, owner=self.owner, ctime=self.ctime, mtime=self.mtime)


class Chrome(FilePlugin, CliInterface):
    desc = "Manage Google Chrome data in coffer"
    arcname = '.plugins/chrome'
    store_classes = (ChromeInfo, ChromeInfoPublic)
    categories = ('bookmarks', 'passwords', 'autofill', 'history', 'search',
        'preferences', 'extensions')

    def __init__(self):
        super().__init__()
        self.store = {
        }

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.chrome_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return ChromeInfo

    def store_load(self, data):
        """Load data from store in coffer.

        The data come from the coffer file : they are checked, even if the
        loading of the pickle is restricted."""
        if data is not None:
            if not isinstance(data, dict):
                raise ValueError(f"Invalid chrome store : {type(data).__name__}")
            for key, value in data.items():
                if not (isinstance(key, tuple) and len(key) == 2):
                    raise ValueError("Invalid chrome store : bad key")
                if not isinstance(value, ChromeInfo):
                    raise ValueError("Invalid chrome store : bad value")  # noqa: TRY004
                if key[0] not in self.categories:
                    raise ValueError(f"Invalid chrome store : bad category {key[0]!r}")
                if not isinstance(value.data, dict):
                    raise ValueError("Invalid chrome store : bad data")  # noqa: TRY004
            self.store = data
        self._modified = False

    def store_dump(self):
        """Dump data in store in coffer"""
        self._modified = False
        return self.store

    def getmembers(self, category=None):
        """List public data about chrome entries in coffer.

        Without ``category``, every category is listed."""
        ret = []
        for k, value in self.store.items():
            if category is not None and k[0] != category:
                continue
            ret.append(ChromeInfoPublic(**value.to_public().to_dict()))
        return ret

    def add(self, datainfo=None, replace=True):
        """Add or replace info in store"""
        if isinstance(datainfo, ChromeInfo) is False:
            raise ValueError("Need a ChromeInfo")
        if datainfo.category not in self.categories:
            raise ValueError(f"Unknown chrome category {datainfo.category!r} : "
                f"should be one of {self.categories}")
        if not isinstance(datainfo.data, dict):
            raise ValueError("Need a dict as chrome info data")  # noqa: TRY004
        key = datainfo.category, datainfo.name
        if replace is False and key in self.store:
            raise IndexError(f"Data already exist {datainfo.category},{datainfo.name}")
        self.store[key] = datainfo
        self._modified = True

    def delete(self, datainfo=None):
        """Delete data at key"""
        if isinstance(datainfo, ChromeInfoPublic) is False:
            raise ValueError("Need a ChromeInfoPublic")
        del self.store[datainfo.category, datainfo.name]
        self._modified = True

    def get(self, key):
        """Get data for key.

        ``key`` is a (category, name) tuple or a ChromeInfo."""
        if isinstance(key, ChromeInfoPublic) is True:
            key = key.category, key.name
        return self.store[key]

    def _unique_name(self, category, name):
        """Return a name unique in the category (duplicates get a #2, #3, ... suffix)"""
        if (category, name) not in self.store:
            return name
        count = 2
        while (category, f'{name}#{count}') in self.store:
            count += 1
        return f'{name}#{count}'

    def _add_entry(self, category, name, data, replace=True):
        """Add an entry with a unique name"""
        name = self._unique_name(category, name)
        self.add(self.Info(name=name, category=category, data=data,
            mtime=datetime.datetime.now()), replace=replace)

    @classmethod
    def _open_sqlite(cls, path, query):
        """Run a query on a copy of a sqlite database.

        Chrome locks its databases while running : work on a copy."""
        with tempfile.TemporaryDirectory(prefix='pycoffer-chrome-') as tmpdir:
            target = os.path.join(tmpdir, os.path.basename(path))
            shutil.copy2(path, target)
            for ext in ('-wal', '-shm'):
                if os.path.isfile(path + ext):
                    shutil.copy2(path + ext, target + ext)
            conn = sqlite3.connect(target)
            try:
                rows = conn.execute(query).fetchall()
            finally:
                conn.close()
            return rows

    def _import_bookmarks(self, path, replace=True):
        """Import bookmarks from a Chrome Bookmarks JSON file"""
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        roots = data.get('roots', {})
        count = 0

        def walk(node, folder):
            nonlocal count
            if not isinstance(node, dict):
                return
            if node.get('type') == 'url':
                self._add_entry('bookmarks', node.get('name') or node.get('url', ''),
                    {'url': node.get('url', ''), 'folder': folder,
                     'date_added': chrome_time(node.get('date_added'))}, replace=replace)
                count += 1
            elif node.get('type') == 'folder':
                sub = os.path.join(folder, node.get('name', '')) if folder else node.get('name', '')
                for child in node.get('children', []):
                    walk(child, sub)

        for root_name, root in roots.items():
            walk(root, '' if root_name == 'bookmark_bar' else root_name)
        return count

    def _import_passwords(self, path, replace=True):
        """Import passwords from a CSV file exported by Chrome"""
        count = 0
        with open(path, encoding='utf-8') as csv_file:
            csv_reader = csv.reader(csv_file, delimiter=',')
            for line_count, row in enumerate(csv_reader):
                if line_count == 0:
                    for column, wanted in enumerate(('name', 'url', 'username', 'password', 'note')):
                        if row[column].upper() != wanted.upper():
                            raise ValueError(f'Wanted column {wanted} but found {row[column]}')
                else:
                    self._add_entry('passwords', row[0],
                        {'url': row[1], 'username': row[2], 'password': row[3],
                         'note': row[4], 'owner': 'chrome'}, replace=replace)
                    count += 1
        return count

    def _import_autofill(self, path, replace=True):
        """Import autofill (forms) entries from a Chrome 'Web Data' sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT name, value, date_created, date_last_used, count FROM autofill')
        for name, value, date_created, date_last_used, used_count in rows:
            self._add_entry('autofill', name,
                {'value': value, 'count': used_count,
                 'date_created': chrome_time(date_created),
                 'date_last_used': chrome_time(date_last_used)}, replace=replace)
        return len(rows)

    def _import_history(self, path, replace=True):
        """Import visited urls from a Chrome 'History' sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT url, title, visit_count, typed_count, last_visit_time, hidden FROM urls')
        for url, title, visit_count, typed_count, last_visit, hidden in rows:
            self._add_entry('history', url,
                {'title': title, 'visit_count': visit_count, 'typed_count': typed_count,
                 'last_visit': chrome_time(last_visit), 'hidden': bool(hidden)}, replace=replace)
        return len(rows)

    def _import_search(self, path, replace=True):
        """Import search engines from a Chrome 'Web Data' sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT short_name, keyword, url, safe_for_autoreplace FROM keywords')
        for short_name, keyword, url, safe_for_autoreplace in rows:
            self._add_entry('search', short_name,
                {'keyword': keyword, 'url': url,
                 'safe_for_autoreplace': bool(safe_for_autoreplace)}, replace=replace)
        return len(rows)

    def _import_preferences(self, path, replace=True):
        """Import a Chrome Preferences JSON file (settings of the profile)"""
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        self._add_entry('preferences', 'preferences', data, replace=replace)
        return 1

    def _import_extensions(self, path, replace=True):
        """Import the list of extensions from a Chrome profile 'Extensions' directory"""
        count = 0
        for ext_id in sorted(os.listdir(path)):
            ext_dir = os.path.join(path, ext_id)
            if not os.path.isdir(ext_dir):
                continue
            versions = sorted(os.listdir(ext_dir), reverse=True)
            for version in versions:
                manifest_path = os.path.join(ext_dir, version, 'manifest.json')
                if os.path.isfile(manifest_path):
                    break
            else:
                log.warning("No manifest.json found for extension %r", ext_id)
                continue
            try:
                with open(manifest_path, encoding='utf-8') as f:
                    manifest = json.load(f)
            except (OSError, ValueError) as exc:
                log.warning("Can't read manifest of extension %r : %s", ext_id, exc)
                continue
            name = manifest.get('name') or ext_id
            if name.startswith('__MSG_'):
                name = ext_id
            self._add_entry('extensions', name,
                {'id': ext_id, 'version': version,
                 'description': manifest.get('description', '')}, replace=replace)
            count += 1
        return count

    def import_file(self, category, path, replace=True):
        """Import data of a category from a file.

        ``path`` is the file exported from Chrome (or copied from the profile)
        matching the category."""
        if category not in self.categories:
            raise ValueError(f"Unknown chrome category {category!r} : "
                f"should be one of {self.categories}")
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        handler = getattr(self, f'_import_{category}')
        return handler(path, replace=replace)

    @classmethod
    def default_profile(cls):
        """Return the path of the default Chrome profile for this platform (or None)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('LOCALAPPDATA', os.path.join(home, 'AppData', 'Local'))
            return os.path.join(base, 'Google', 'Chrome', 'User Data', 'Default')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'Google', 'Chrome', 'Default')
        return os.path.join(home, '.config', 'google-chrome', 'Default')

    def discover(self, profile=None):
        """Find the files of every category in a Chrome profile directory.

        Returns a dict of category -> path (or None when the file doesn't exist
        or can't be read without a manual export : passwords)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Chrome profile directory not found : {profile}")
        candidates = {
            'bookmarks': os.path.join(profile, 'Bookmarks'),
            'autofill': os.path.join(profile, 'Web Data'),
            'history': os.path.join(profile, 'History'),
            'search': os.path.join(profile, 'Web Data'),
            'preferences': os.path.join(profile, 'Preferences'),
            'extensions': os.path.join(profile, 'Extensions'),
        }
        found = {}
        for category, path in candidates.items():
            if os.path.exists(path):
                found[category] = path
            else:
                found[category] = None
        found['passwords'] = None
        return found
