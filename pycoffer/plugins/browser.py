"""Common code for the browser plugins (Chrome, Opera, Firefox, ...)

Each plugin stores data of a browser in coffer, by category (bookmarks,
history, autofill, passwords, ...). The command line is shared and built by
:func:`build_cli`.

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import csv
import datetime
import html
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
from typing import ClassVar

import click
from cofferfile.decorator import reify

from pycoffer import main_lib, mask_name

from . import (
    CliInterface,
    FilePlugin,
    PluginInfo,
    ProfileInterface,
    classproperty,
    safe_join,
)

log = logging.getLogger(__name__)

CHROME_EPOCH_START = datetime.datetime(1601, 1, 1)
"""Chromium timestamps are microseconds since 1601-01-01."""

UNIX_EPOCH = datetime.datetime(1970, 1, 1)
"""Firefox timestamps are microseconds since 1970-01-01."""


def chrome_time(microseconds):
    """Convert a Chromium timestamp (microseconds since 1601-01-01) to a
    :class:`datetime.datetime`. Returns None for a missing (0) timestamp."""
    if not microseconds:
        return None
    microseconds = int(microseconds)
    try:
        return CHROME_EPOCH_START + datetime.timedelta(microseconds=microseconds)
    except OverflowError:
        log.warning("Invalid chromium timestamp %r", microseconds)
        return None


def unix_micro_time(microseconds):
    """Convert microseconds since the Unix epoch (Firefox) to a
    :class:`datetime.datetime`. Returns None for a missing (0) timestamp."""
    if not microseconds:
        return None
    microseconds = int(microseconds)
    try:
        return UNIX_EPOCH + datetime.timedelta(microseconds=microseconds)
    except OverflowError:
        log.warning("Invalid unix timestamp %r", microseconds)
        return None


def unix_milli_time(milliseconds):
    """Convert milliseconds since the Unix epoch (Firefox autofill) to a
    :class:`datetime.datetime`. Returns None for a missing (0) timestamp."""
    if not milliseconds:
        return None
    milliseconds = int(milliseconds)
    try:
        return UNIX_EPOCH + datetime.timedelta(milliseconds=milliseconds)
    except OverflowError:
        log.warning("Invalid unix timestamp %r", milliseconds)
        return None


def unix_second_time(seconds):
    """Convert seconds since the Unix epoch (Chromium addresses) to a
    :class:`datetime.datetime`. Returns None for a missing (0) timestamp."""
    if not seconds:
        return None
    seconds = int(seconds)
    try:
        return UNIX_EPOCH + datetime.timedelta(seconds=seconds)
    except OverflowError:
        log.warning("Invalid unix timestamp %r", seconds)
        return None


CHROMIUM_ADDRESS_TYPES = {
    3: 'first_name',
    4: 'middle_name',
    5: 'last_name',
    7: 'full_name',
    9: 'email',
    14: 'phone',
    33: 'city',
    34: 'state',
    35: 'zipcode',
    36: 'country',
    60: 'organization',
    77: 'street_address',
    79: 'sorting_code',
    81: 'dependent_locality',
}
"""The Chromium address field types (field_types.h of Chromium).

The values of the saved addresses are stored as tokens typed with these
numbers in the type token tables of the 'Web Data' database."""

CHROMIUM_ADDRESS_LAYOUTS = (
    ('addresses', 'address_type_tokens', True),
    ('local_addresses', 'local_addresses_type_tokens', False),
    ('contact_info', 'contact_info_type_tokens', False),
)
"""The (metadata, type tokens) tables of the Chromium address layouts.

The boolean tells if the metadata table holds a record_type column
(only the newest 'addresses' layout, schema >= 134)."""

CHROMIUM_ADDRESS_LEGACY_COLUMNS = (
    ('company_name', 'organization'),
    ('street_address', 'street_address'),
    ('dependent_locality', 'dependent_locality'),
    ('city', 'city'),
    ('state', 'state'),
    ('zipcode', 'zipcode'),
    ('sorting_code', 'sorting_code'),
    ('country_code', 'country'),
)
"""The address columns of the legacy autofill_profiles table and the
name of the data key holding their value."""

CHROMIUM_ADDRESS_LEGACY_SIDE_TABLES = (
    ('autofill_profile_names', (
        ('first_name', 'first_name'),
        ('middle_name', 'middle_name'),
        ('last_name', 'last_name'),
        ('full_name', 'full_name'),
    )),
    ('autofill_profile_emails', (
        ('email', 'email'),
    )),
    ('autofill_profile_phones', (
        ('number', 'phone'),
    )),
)
"""The legacy side tables of autofill_profiles and their columns."""


def _address_name(data):
    """A display name for an address entry"""
    name = data.get('full_name') or ' '.join(
        part for part in (data.get('first_name'), data.get('last_name')) if part)
    return name or data.get('email') or data.get('street_address') \
        or data.get('guid') or 'address'


def _token_data(tokens, guid):
    """The data of an address from its type tokens"""
    data = {}
    for field_type, value in sorted(tokens.get(guid, {}).items()):
        data[CHROMIUM_ADDRESS_TYPES.get(field_type, f'type_{field_type}')] = value
    return data


class BrowserInfoPublic(PluginInfo):
    """Public (non sensitive) info about a browser entry"""

    def __init__(self, name=None, category=None, data=None, owner=None, **kwargs):
        """Helper for browser public info"""
        super().__init__(name=name, **kwargs)
        self.category = category
        self.data = data if data is not None else {}
        self.owner = owner

    def to_public(self):
        """Remove sensitive data (never dump passwords in a public info)"""
        data = {k: v for k, v in self.data.items() if k != 'password'}
        return type(self)(name=self.name, category=self.category,
            data=data, owner=self.owner, ctime=self.ctime, mtime=self.mtime)


class BrowserInfo(BrowserInfoPublic):
    """Info about a browser entry, may hold sensitive data"""


    def to_public(self):
        """Return a public info without the sensitive data"""
        return BrowserInfoPublic(name=self.name, category=self.category,
            data={k: v for k, v in self.data.items() if k != 'password'},
            owner=self.owner, ctime=self.ctime, mtime=self.mtime)


class Browser(FilePlugin, CliInterface, ProfileInterface):
    """The base class for the browser plugins"""

    profile_params: ClassVar[dict] = {
        'profile': 'The browser profile directory (default : the default profile of this platform).',
        'categories': 'The categories to import, a list (default : every category found).',
        'passwords': 'A CSV file of passwords exported by the browser (they can\'t be read from the profile).',
        'replace': 'Replace entries with the same (category, name) (default : true).',
    }

    categories = ()
    """The categories of data managed by the plugin."""
    category_docs: ClassVar[dict] = {}
    """A help text for each category, used by the command line."""

    store_classes = (BrowserInfo, BrowserInfoPublic)
    manifest = True
    """Write a readable JSON manifest (.plugins/<plugin>.json) in the coffer."""

    def __init__(self):
        super().__init__()
        self.store = {
        }
        self.source_version = None
        """The version of the browser/mail client of the last import (or None)"""

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli (the <plugin>_cli module of the subclass)"""
        import importlib
        return importlib.import_module(cls.__module__ + '_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return BrowserInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return BrowserInfoPublic

    def store_load(self, data):
        """Load data from store in coffer.

        The data come from the coffer file : they are checked, even if the
        loading of the pickle is restricted."""
        if data is not None:
            if not isinstance(data, dict):
                raise ValueError(f"Invalid {self.plugin_name} store : {type(data).__name__}")
            for key, value in data.items():
                if not (isinstance(key, tuple) and len(key) == 2):
                    raise ValueError(f"Invalid {self.plugin_name} store : bad key")
                if not isinstance(value, self.Info):
                    raise ValueError(f"Invalid {self.plugin_name} store : bad value")  # noqa: TRY004
                if key[0] not in self.categories:
                    raise ValueError(f"Invalid {self.plugin_name} store : bad category {key[0]!r}")
                if not isinstance(value.data, dict):
                    raise ValueError(f"Invalid {self.plugin_name} store : bad data")  # noqa: TRY004
            self.store = data
        self._modified = False

    def store_dump(self):
        """Dump data in store in coffer"""
        self._modified = False
        return self.store

    def getmembers(self, category=None):
        """List public data about browser entries in coffer.

        Without ``category``, every category is listed."""
        ret = []
        for k, value in self.store.items():
            if category is not None and k[0] != category:
                continue
            ret.append(self.InfoPublic(**value.to_public().to_dict()))
        return ret

    def add(self, datainfo=None, replace=True):
        """Add or replace info in store"""
        if isinstance(datainfo, self.Info) is False:
            raise ValueError(f"Need a {self.Info.__name__}")
        if datainfo.category not in self.categories:
            raise ValueError(f"Unknown {self.plugin_name} category {datainfo.category!r} : "
                f"should be one of {self.categories}")
        if not isinstance(datainfo.data, dict):
            raise ValueError("Need a dict as browser info data")  # noqa: TRY004
        key = datainfo.category, datainfo.name
        if replace is False and key in self.store:
            raise IndexError(f"Data already exist {datainfo.category},{datainfo.name}")
        self.store[key] = datainfo
        self._modified = True

    def delete(self, datainfo=None):
        """Delete data at key"""
        if isinstance(datainfo, self.InfoPublic) is False:
            raise ValueError(f"Need a {self.InfoPublic.__name__}")
        del self.store[datainfo.category, datainfo.name]
        self._modified = True

    def get(self, key):
        """Get data for key.

        ``key`` is a (category, name) tuple or a BrowserInfo."""
        if isinstance(key, self.InfoPublic) is True:
            key = key.category, key.name
        return self.store[key]

    @property
    def plugin_name(self):
        """The name of the plugin (its entry point name)"""
        return type(self).__name__.lower()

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
        if self.source_version:
            data = dict(data)
            data['source_version'] = self.source_version
        name = self._unique_name(category, name)
        self.add(self.Info(name=name, category=category, data=data,
            mtime=datetime.datetime.now()), replace=replace)

    def manifest_data(self):
        """A JSON manifest of the store : readable by a human (even in 50 years)

        The sensitive and bulky values (password, mail content) are not in the
        manifest : it describes every entry and points to the payload."""
        entries = []
        for (category, name), info in sorted(self.store.items()):
            data = {k: v for k, v in info.data.items() if k not in ('password', 'content')}
            entries.append({'category': category, 'name': name,
                'ctime': info.ctime.isoformat(), 'mtime': info.mtime.isoformat(),
                'owner': info.owner, 'data': data})
        return {'plugin': self.plugin_name, 'format': 1,
            'entries': entries}

    @staticmethod
    def _version_file(path, name):
        """Find a version file in ``path`` (or its parent directories)

        ``path`` may be the profile directory or a file inside it : the version
        files sit in the profile or in the directory above."""
        current = os.path.abspath(path if os.path.isdir(path) else os.path.dirname(path))
        for _ in range(3):
            candidate = os.path.join(current, name)
            if os.path.isfile(candidate):
                return candidate
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
        return None

    def _detect_version(self, path):
        """The version of the client which owns ``path`` (or None)

        Subclasses detect the version from their own files (Last Version,
        compatibility.ini, ...)."""
        return

    def restore(self, category, name=None, target=None, into_profile=False):
        """Restore entries of a category from the coffer into ``target``.

        Without ``name``, every entry of the category is restored. The files
        are written in standard formats that a browser or a mail client (of
        any era) can import : bookmarks.html, passwords.csv, <folder>.mbox,
        <category>.json. With ``into_profile``, ``target`` is a profile
        directory of the client : the native files (Bookmarks, Preferences,
        the mail folders tree, ...) are written directly, only when they
        don't exist yet.

        Returns the list of the written paths."""
        if category not in self.categories:
            raise ValueError(f"Unknown {self.plugin_name} category {category!r} : "
                f"should be one of {self.categories}")
        if not target:
            raise ValueError("Need a target directory")
        entries = []
        for (cat, entry_name), info in sorted(self.store.items()):
            if cat != category or (name is not None and entry_name != name):
                continue
            entries.append((entry_name, dict(info.data)))
        if name is not None and not entries:
            raise KeyError((category, name))
        handler = getattr(self, f'_restore_{category}', None)
        if handler is None:
            handler = self._restore_json_file
        return handler(category, entries, str(target), bool(into_profile))

    def _restore_json_file(self, category, entries, target, into_profile):
        """Restore a category as a plain JSON file (the generic writer)"""
        os.makedirs(target, exist_ok=True)
        path = os.path.join(target, f'{category}.json')
        payload = {'plugin': self.plugin_name, 'category': category,
            'entries': [{'name': name,
                'data': {k: v for k, v in data.items() if k != 'password'}}
                for name, data in entries]}
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2, default=str)
        return [path]

    @staticmethod
    def _bookmarks_tree(entries):
        """Group bookmark entries by their folder path"""
        tree = {}
        for name, data in entries:
            node = tree
            for part in [p for p in str(data.get('folder', '')).split('/') if p]:
                node = node.setdefault(part, {})
            node.setdefault('#urls', []).append((name, data.get('url', '')))
        return tree

    @staticmethod
    def _bookmarks_html(tree):
        """The Netscape bookmarks.html of a folder tree (readable by every browser)"""
        lines = ['<!DOCTYPE NETSCAPE-Bookmark-file-1>',
            '<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">',
            '<TITLE>Bookmarks</TITLE>', '<H1>Bookmarks</H1>', '<DL><p>']

        def walk(node, indent):
            for folder, sub in node.items():
                if folder == '#urls':
                    for name, url in sub:
                        lines.append(f'{indent}<DT><A HREF="{html.escape(url, quote=True)}">'
                            f'{html.escape(str(name))}</A>')
                else:
                    lines.append(f'{indent}<DT><H3>{html.escape(folder)}</H3>')
                    lines.append(f'{indent}<DL><p>')
                    walk(sub, indent + '    ')
                    lines.append(f'{indent}</DL><p>')

        walk(tree, '    ')
        lines.append('</DL><p>')
        return '\n'.join(lines) + '\n'

    def _bookmarks_into_profile(self, target, entries):
        """Write the native bookmarks file of the client in a profile (or None)"""
        return

    def _restore_bookmarks(self, category, entries, target, into_profile):
        """Restore bookmarks as a Netscape bookmarks.html (+ the native file in a profile)"""
        os.makedirs(target, exist_ok=True)
        written = []
        path = os.path.join(target, 'bookmarks.html')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(self._bookmarks_html(self._bookmarks_tree(entries)))
        written.append(path)
        if into_profile:
            native = self._bookmarks_into_profile(target, entries)
            if native is not None:
                written.append(native)
        return written

    def _restore_passwords(self, category, entries, target, into_profile):
        """Restore passwords as a Chromium format CSV (name,url,username,password,note)

        The passwords of a client can't be written in its profile (they are
        encrypted with the keys of the system) : the CSV is the format that
        every browser can import."""
        os.makedirs(target, exist_ok=True)
        path = os.path.join(target, 'passwords.csv')
        with open(path, 'w', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(('name', 'url', 'username', 'password', 'note'))
            for name, data in entries:
                writer.writerow((name, data.get('url', ''), data.get('username', ''),
                    data.get('password', ''), data.get('note', '')))
        os.chmod(path, 0o600)
        return [path]

    def _mail_into_profile(self, name, content, target):
        """Write a mail folder in the native tree of the client (or None)

        Overridden by the mail plugins (Thunderbird, Evolution, Apple Mail)."""
        return

    def _restore_mail(self, category, entries, target, into_profile):
        """Restore mail folders as mbox files (+ the native tree in a profile)"""
        written = []
        os.makedirs(target, exist_ok=True)
        for name, data in entries:
            content = data.get('content')
            if content is None:
                log.warning("No content in mail entry %r : skipped", name)
                continue
            if into_profile:
                # The native writer decides (an existing folder is never
                # overwritten) : no export file is written in a profile
                native = self._mail_into_profile(name, content, target)
                if native is not None:
                    written.append(native)
                continue
            parts = [p for p in name.split('/') if p not in ('', '.', '..')]
            path = safe_join(target, '/'.join(parts) + '.mbox')
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as f:
                f.write(content)
            written.append(path)
        return written

    def _preferences_into_profile(self, target, data):
        """Write the native preferences file of the client in a profile (or None)"""
        return

    def _restore_preferences(self, category, entries, target, into_profile):
        """Restore the preferences as JSON (+ the native file in a profile)"""
        written = self._restore_json_file(category, entries, target, into_profile)
        if into_profile and entries:
            native = self._preferences_into_profile(target, entries[0][1])
            if native is not None:
                written.append(native)
        return written

    @classmethod
    def _open_sqlite(cls, path, queries):
        """Run queries on a copy of a sqlite database.

        Browsers lock their databases while running : work on a copy.
        ``queries`` is a query or a list of queries. Returns the rows of the
        query, or the list of rows of each query."""
        single = isinstance(queries, str)
        if single:
            queries = [queries]
        with tempfile.TemporaryDirectory(prefix='pycoffer-browser-') as tmpdir:
            target = os.path.join(tmpdir, os.path.basename(path))
            shutil.copy2(path, target)
            for ext in ('-wal', '-shm'):
                if os.path.isfile(path + ext):
                    shutil.copy2(path + ext, target + ext)
            conn = sqlite3.connect(target)
            try:
                results = [conn.execute(query).fetchall() for query in queries]
            finally:
                conn.close()
        return results[0] if single else results

    def import_file(self, category, path, replace=True):
        """Import data of a category from a file.

        ``path`` is the file exported from the browser (or copied from the
        profile) matching the category."""
        if category not in self.categories:
            raise ValueError(f"Unknown {self.plugin_name} category {category!r} : "
                f"should be one of {self.categories}")
        path = str(path)
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        self.source_version = self._detect_version(path)
        handler = getattr(self, f'_import_{category}')
        return handler(path, replace=replace)

    def profile_run(self, dry=False, profile=None, categories=(), passwords=None, replace=True):
        """Import the data of a browser profile directory (step of a profile)"""
        if isinstance(categories, str):
            categories = [categories]
        categories = list(categories or ())
        for category in categories:
            if category not in self.categories:
                raise ValueError(f"Unknown {self.plugin_name} category {category!r} : "
                    f"should be one of {self.categories}")
        ret = []
        found = {}
        # Only the exported passwords : no need of a browser profile directory
        if not (passwords is not None and categories == ['passwords']):
            found = self.discover(profile)
        if passwords is not None:
            if 'passwords' not in self.categories:
                raise ValueError(f"{self.plugin_name} has no passwords category")
            if not os.path.exists(passwords):
                raise FileNotFoundError(f"{self.plugin_name} passwords file not found : {passwords}")
            found['passwords'] = passwords
        for category, path in self._report(found, categories):
            if path is None:
                ret.append(f'{category}: not available')
            elif dry is True:
                ret.append(f'{category}: would import {path}')
            else:
                count = self.import_file(category, path, replace=replace)
                ret.append(f'{category}: imported {count} entries from {path}')
        return ret

    def _report(self, found, categories):
        """Yield the (category, path) pairs to import from a discover() result"""
        for category, path in sorted(found.items()):
            if categories and category not in categories:
                continue
            yield category, path


class ChromiumBrowser(Browser):
    """A browser using the Chromium profile layout (Chrome, Opera, ...)"""

    def default_profile(self):
        """Return the path of the default profile for this platform (or None)"""
        raise NotImplementedError

    def profile_info(self, profile):
        """Identify a profile : a dict with a 'name' and an 'email' (best effort).

        The names shown by the browser itself are in the 'Local State' file of
        the base dir (profile.info_cache, keyed by directory name). Falling
        back to the 'Preferences' file of the profile (profile.name and the
        signed-in account)."""
        info = {'name': '', 'email': ''}
        try:
            with open(os.path.join(self.base_dir(), 'Local State'), encoding='utf-8') as f:
                cache = json.load(f).get('profile', {}).get('info_cache', {})
        except (OSError, ValueError):
            cache = {}
        entry = cache.get(os.path.basename(os.path.normpath(profile)), {})
        if isinstance(entry, dict):
            info['name'] = entry.get('name', '') or entry.get('gaia_name', '')
            info['email'] = entry.get('user_name', '')
        if not info['name'] or not info['email']:
            try:
                with open(os.path.join(profile, 'Preferences'), encoding='utf-8') as f:
                    prefs = json.load(f)
            except (OSError, ValueError):
                return info
            info['name'] = info['name'] or prefs.get('profile', {}).get('name', '')
            if not info['email']:
                accounts = prefs.get('account_info')
                if isinstance(accounts, list) and accounts and isinstance(accounts[0], dict):
                    info['email'] = accounts[0].get('email', '')
        return info

    @staticmethod
    def chromium_files(profile):
        """The data files of a Chromium profile directory"""
        return {
            'bookmarks': os.path.join(profile, 'Bookmarks'),
            'addresses': os.path.join(profile, 'Web Data'),
            'autofill': os.path.join(profile, 'Web Data'),
            'history': os.path.join(profile, 'History'),
            'search': os.path.join(profile, 'Web Data'),
            'preferences': os.path.join(profile, 'Preferences'),
            'extensions': os.path.join(profile, 'Extensions'),
        }

    def discover(self, profile=None):
        """Find the files of every category in a profile directory.

        Returns a dict of category -> path (or None when the file doesn't exist
        or can't be read without a manual export : passwords)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"{type(self).__name__} profile directory not found : {profile}")
        found = {}
        for category, path in self.chromium_files(profile).items():
            found[category] = path if os.path.exists(path) else None
        if 'passwords' in self.categories:
            found['passwords'] = None
        return found

    def _import_bookmarks(self, path, replace=True):
        """Import bookmarks from a Chromium Bookmarks JSON file"""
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
                sub = folder + '/' + node.get('name', '') if folder else node.get('name', '')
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
                         'note': row[4]}, replace=replace)
                    count += 1
        return count

    def _sqlite_columns(self, path, table):
        """The names of the columns of a table (or an empty set)"""
        rows = self._open_sqlite(path, f'PRAGMA table_info("{table}")')
        return {row[1] for row in rows}

    @staticmethod
    def _sqlite_select(columns, wanted):
        """A SELECT list naming each wanted column, NULL where the table lacks it"""
        return ', '.join(f'"{column}"' if column in columns else 'NULL'
            for column in wanted)

    @staticmethod
    def _address_data(data, guid, date_modified, use_date, use_count, record_type):
        """Complete the data of an address entry with its metadata"""
        if guid:
            data['guid'] = guid
        if use_count:
            data['use_count'] = int(use_count)
        if date_modified:
            data['date_modified'] = unix_second_time(date_modified)
        if use_date:
            data['date_last_used'] = unix_second_time(use_date)
        if record_type is not None:
            data['record_type'] = int(record_type)
        return data

    def _import_address_tokens(self, path, meta_table, token_table, with_record_type,
            replace=True):
        """Import the addresses of a (metadata, type tokens) table pair"""
        columns = self._sqlite_columns(path, meta_table)
        if not columns:
            return 0
        wanted = ("guid", "date_modified", "use_date", "use_count") \
            + (("record_type",) if with_record_type else ())
        rows, tokens = self._open_sqlite(path, [
            f'SELECT {self._sqlite_select(columns, wanted)} FROM "{meta_table}"',  # nosec B608 : table names come from the hardcoded layouts
            f'SELECT guid, type, value FROM "{token_table}" ORDER BY guid, type'])  # nosec B608 : table names come from the hardcoded layouts
        typed = {}
        for guid, field_type, value in tokens:
            if guid is None or value is None or isinstance(value, bytes):
                continue
            typed.setdefault(guid, {}).setdefault(int(field_type), []).append(str(value))
        count = 0
        for row in rows:
            guid, date_modified, use_date, use_count = row[:4]
            record_type = row[4] if with_record_type else None
            data = {}
            for field_type, values in sorted(typed.get(guid, {}).items()):
                data[CHROMIUM_ADDRESS_TYPES.get(field_type, f'type_{field_type}')] = \
                    '; '.join(values)
            self._add_entry('addresses', _address_name(data),
                self._address_data(data, guid, date_modified, use_date, use_count,
                    record_type), replace=replace)
            count += 1
        return count

    def _import_address_legacy(self, path, replace=True):
        """Import the addresses of the legacy autofill_profiles layout"""
        columns = self._sqlite_columns(path, 'autofill_profiles')
        if not columns or 'guid' not in columns:
            return 0
        side = {}
        for side_table, side_columns in CHROMIUM_ADDRESS_LEGACY_SIDE_TABLES:
            side_present = self._sqlite_columns(path, side_table)
            if 'guid' not in side_present:
                continue
            wanted = [(column, key) for column, key in side_columns
                if column in side_present]
            if not wanted:
                continue
            rows = self._open_sqlite(path,
                f'SELECT guid, {", ".join(column for column, _ in wanted)} '  # nosec B608 : table names come from the hardcoded side tables
                f'FROM "{side_table}" ORDER BY rowid')  # nosec B608 : table names come from the hardcoded side tables
            for record in rows:
                fields = side.setdefault(record[0], {})
                for (_, key), value in zip(wanted, record[1:]):
                    if value is None or isinstance(value, bytes):
                        continue
                    fields.setdefault(key, []).append(str(value))
        wanted = ("guid", "date_modified", "use_date", "use_count") \
            + tuple(column for column, _ in CHROMIUM_ADDRESS_LEGACY_COLUMNS)
        rows = self._open_sqlite(path,
            f'SELECT {self._sqlite_select(columns, wanted)} FROM "autofill_profiles"')  # nosec B608 : hardcoded table name
        count = 0
        for record in rows:
            guid, date_modified, use_date, use_count = record[:4]
            data = {}
            for key, values in side.get(guid, {}).items():
                data[key] = '; '.join(values)
            for (_, key), value in zip(CHROMIUM_ADDRESS_LEGACY_COLUMNS, record[4:]):
                if value is None or isinstance(value, bytes):
                    continue
                data[key] = str(value)
            self._add_entry('addresses', _address_name(data),
                self._address_data(data, guid, date_modified, use_date, use_count,
                    None), replace=replace)
            count += 1
        return count

    def _import_addresses(self, path, replace=True):
        """Import the saved addresses (identity) of a 'Web Data' sqlite database.

        Chromium kept the addresses in three layouts : autofill_profiles with
        its autofill_profile_names, _emails and _phones side tables (schema
        version < 113), local_addresses and contact_info with their type token
        tables (version 113 to 133) and addresses with address_type_tokens
        (version >= 134). Every layout found in the database is imported."""
        tables = self._open_sqlite(path,
            "SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in tables}
        count = 0
        for meta_table, token_table, with_record_type in CHROMIUM_ADDRESS_LAYOUTS:
            if meta_table in tables and token_table in tables:
                count += self._import_address_tokens(path, meta_table, token_table,
                    with_record_type, replace=replace)
        if 'autofill_profiles' in tables:
            count += self._import_address_legacy(path, replace=replace)
        if not count:
            log.warning("No address table found in %s layout(s)", mask_name(path))
        return count

    def _import_autofill(self, path, replace=True):
        """Import autofill (forms) entries from a 'Web Data' sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT name, value, date_created, date_last_used, count FROM autofill')
        for name, value, date_created, date_last_used, used_count in rows:
            self._add_entry('autofill', name,
                {'value': value, 'count': used_count,
                 'date_created': chrome_time(date_created),
                 'date_last_used': chrome_time(date_last_used)}, replace=replace)
        return len(rows)

    def _import_history(self, path, replace=True):
        """Import visited urls from a 'History' sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT url, title, visit_count, typed_count, last_visit_time, hidden FROM urls')
        for url, title, visit_count, typed_count, last_visit, hidden in rows:
            self._add_entry('history', url,
                {'title': title, 'visit_count': visit_count, 'typed_count': typed_count,
                 'last_visit': chrome_time(last_visit), 'hidden': bool(hidden)}, replace=replace)
        return len(rows)

    def _import_search(self, path, replace=True):
        """Import search engines from a 'Web Data' sqlite database"""
        rows = self._open_sqlite(path,
            'SELECT short_name, keyword, url, safe_for_autoreplace FROM keywords')
        for short_name, keyword, url, safe_for_autoreplace in rows:
            self._add_entry('search', short_name,
                {'keyword': keyword, 'url': url,
                 'safe_for_autoreplace': bool(safe_for_autoreplace)}, replace=replace)
        return len(rows)

    def _import_preferences(self, path, replace=True):
        """Import a Preferences JSON file (settings of the profile)"""
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        self._add_entry('preferences', 'preferences', data, replace=replace)
        return 1

    def _detect_version(self, path):
        """The browser version from the 'Last Version' file of its user data dir"""
        last = self._version_file(path, 'Last Version')
        if last is None:
            return None
        with open(last, encoding='utf-8', errors='replace') as f:
            version = f.readline().strip()
        return f'{type(self).__name__} {version}' if version else None

    def _import_extensions(self, path, replace=True):
        """Import the list of extensions from the profile 'Extensions' directory"""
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


class ChromiumProfileBrowser(ChromiumBrowser):
    """A Chromium browser whose profiles are the Default and Profile N
    directories of its base dir (Chrome, Edge, Brave, Vivaldi, Chromium)"""

    def _bookmarks_into_profile(self, target, entries):
        """Write the Bookmarks JSON file of the profile (only if missing)"""
        native = os.path.join(target, 'Bookmarks')
        if os.path.exists(native):
            log.warning("Not overwriting the existing %s : use bookmarks.html", mask_name(native))
            return None
        tree = self._bookmarks_tree(entries)
        if list(tree.keys()) == ['Bookmarks bar'] and isinstance(tree['Bookmarks bar'], dict):
            tree = tree['Bookmarks bar']

        def folder(node):
            return {'children': [node_child(child) for child in node.get('#urls', [])]
                + [folder_child(name, sub) for name, sub in node.items() if name != '#urls'],
                'type': 'folder'}

        def node_child(item):
            return {'name': item[0], 'url': item[1], 'type': 'url'}

        def folder_child(name, sub):
            node = folder(sub)
            node['name'] = name
            return node

        data = {'roots': {'bookmark_bar': folder(tree),
                'other': {'children': [], 'name': 'Other', 'type': 'folder'},
                'synced': {'children': [], 'name': 'Mobile bookmarks', 'type': 'folder'}},
            'version': 1}
        with open(native, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return native

    def _preferences_into_profile(self, target, data):
        """Write the Preferences JSON file of the profile (only if missing)"""
        native = os.path.join(target, 'Preferences')
        if os.path.exists(native):
            log.warning("Not overwriting the existing %s", mask_name(native))
            return None
        with open(native, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return native

    def default_profile(self):
        """Return the path of the default profile for this platform (or None)"""
        return os.path.join(self.base_dir(), 'Default')

    def profiles(self):
        """Return the profiles of the current user (or an empty list)

        A profile is a directory of the base dir holding profile data
        (Preferences, History or Bookmarks) or named like the browser names
        them (Default, Profile N)."""
        base = self.base_dir()
        if not os.path.isdir(base):
            return []
        ret = []
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if not os.path.isdir(path):
                continue
            if name == 'Default' or re.match(r'^Profile \d+$', name) is not None or any(
                os.path.exists(os.path.join(path, f))
                for f in ('Preferences', 'History', 'Bookmarks')
            ):
                ret.append(path)
        return ret


def build_cli(plugin_cls, plugin_name):
    """Build the click group shared by all the browser plugins.

    ``plugin_cls`` is the plugin class, ``plugin_name`` its entry point name
    (used by ``ff.plugin(...)``)."""
    cats = plugin_cls.categories
    help_text = f'export a CSV and use {plugin_name} import'

    @click.group(name=plugin_name, help=f'{plugin_cls.desc}.')
    def browser():
        pass # pragma: no cover

    @browser.command(name='categories',
        help=f'List the {plugin_name} categories supported by this plugin.')
    def categories():
        for category in cats:
            print(category, '-', plugin_cls.category_docs.get(category, ''))

    @browser.command(help=f'List {plugin_name} data in coffer.')
    @main_lib.opt_configuration
    @main_lib.opt_coffer
    @click.option('--category', type=click.Choice(cats),
        help='Only list this category.')
    def ls(conf, coffer, category):
        with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin(plugin_name) as plg:
            print('Category', "Name", "Owner")
            for member in sorted(plg.getmembers(category=category), key=lambda m: (m.category, m.name)):
                print(member.category, member.name, member.owner)

    @browser.command(help='Show an entry in coffer. Careful : passwords are printed.')
    @main_lib.opt_configuration
    @main_lib.opt_coffer
    @click.option('--category', type=click.Choice(cats), required=True,
        help='Category of the entry.')
    @click.option('--name', required=True, help='Name of the entry to show.')
    def show(conf, coffer, category, name):
        with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin(plugin_name) as plg:
            entry = plg.get((category, name))
            print('Category', "Name", "Owner")
            print(entry.category, entry.name, entry.owner)
            for key, value in entry.data.items():
                print(f'{key}: {value}')

    @browser.command(help='Delete an entry in coffer.')
    @main_lib.opt_configuration
    @main_lib.opt_coffer
    @click.option('--category', type=click.Choice(cats), required=True,
        help='Category of the entry.')
    @click.option('--name', required=True, help='Name of the entry to delete.')
    def delete(conf, coffer, category, name):
        with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin(plugin_name) as plg:
            entry = plg.get((category, name)).to_public()
            plg.delete(entry)

    @browser.command(name='import', help=f'Import one {plugin_name} category from a file '
        '(exported by the browser or copied from the profile).')
    @main_lib.opt_configuration
    @main_lib.opt_coffer
    @click.option('--category', type=click.Choice(cats), required=True,
        help='The category to import.')
    @click.option('-i', '--file', 'file_', required=True, type=click.Path(exists=True),
        help='The file matching the category (see ' + plugin_name + ' categories).')
    @click.option('--replace/--no-replace', default=True, show_default=True,
        help='Replace entries with the same (category, name).')
    def import_(conf, coffer, category, file_, replace):
        with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin(plugin_name) as plg:
            count = plg.import_file(category, file_, replace=replace)
            print(f'Imported {count} {category} entries')

    @browser.command(help=f'Import {plugin_name} data directly from a profile directory. '
        'The databases are copied first : the browser can stay open. '
        'Passwords can\'t be imported this way : ' + help_text + '.')
    @main_lib.opt_configuration
    @main_lib.opt_coffer
    @click.option('--profile', type=click.Path(exists=True, file_okay=False),
        help='The profile directory. Default : the default profile of this platform.')
    @click.option('--category', 'categories_opt', type=click.Choice(cats), multiple=True,
        help='Import only these categories (repeat the option). Default : every category found.')
    @click.option('--list-only', is_flag=True, default=False,
        help='Only show what would be imported.')
    @click.option('--replace/--no-replace', default=True, show_default=True,
        help='Replace entries with the same (category, name).')
    def scan(conf, coffer, profile, categories_opt, list_only, replace):
        with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin(plugin_name) as plg:
            found = plg.discover(profile)
            for category, path in plg._report(found, categories_opt):
                if path is None:
                    if category == 'passwords':
                        print(f'{category}: not available ({help_text})')
                    else:
                        print(f'{category}: not found in the profile')
                    continue
                if list_only is True:
                    print(f'{category}: would import {path}')
                    continue
                count = plg.import_file(category, path, replace=replace)
                print(f'{category}: imported {count} entries from {path}')

    @browser.command(help=f'Restore {plugin_name} entries from coffer into a directory, '
        'in standard formats a browser/mail client can import (bookmarks.html, '
        'passwords.csv, <folder>.mbox, <category>.json). With --into-profile, the '
        'native files of the client are written directly into the target profile, '
        'only when they do not exist yet (an existing file is never overwritten).')
    @main_lib.opt_configuration
    @main_lib.opt_coffer
    @click.option('--category', type=click.Choice(cats), required=True,
        help='Category to restore.')
    @click.option('--name', default=None,
        help='Name of the entry to restore (default : every entry of the category).')
    @click.option('--to', 'target', required=True, type=click.Path(file_okay=False),
        help='The target directory (the profile directory with --into-profile).')
    @click.option('--into-profile', is_flag=True, default=False,
        help='The target is a profile of the client : write its native files (only if missing).')
    def restore(conf, coffer, category, name, target, into_profile):
        with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin(plugin_name) as plg:
            for path in plg.restore(category, name=name, target=target,
                into_profile=into_profile):
                print('Restored', path)

    @browser.command(name='profiles', help=f'List the {plugin_name} profiles of the current user. '
        'The default one is marked, with the name shown by the browser (and the '
        'signed-in account) to identify them.')
    def profiles_cmd():
        plugin = plugin_cls()
        default = plugin.default_profile()
        found = plugin.profiles()
        if not found:
            print(f'No {plugin_name} profile found for this user')
            return
        for path in found:
            print(path + (' (default)' if path == default else ''))
            info = plugin.profile_info(path)
            details = info.get('name', '')
            if info.get('email'):
                details += f" ({info['email']})"
            if details:
                print(f'    {details}')

    browser.categories = categories
    browser.ls = ls
    browser.show = show
    browser.delete = delete
    browser.import_ = import_
    browser.scan = scan
    browser.restore = restore
    browser.profiles = profiles_cmd

    @click.group()
    def cli():
        pass # pragma: no cover
    cli.add_command(browser)
    return cli, browser
