"""Store Mozilla Firefox data in coffer

Firefox is a Mozilla product : the profiles and the shared importers
(prefs.js, extensions.json) come from :class:`MozillaBrowser`.
Supported categories :
- bookmarks : the moz_bookmarks/moz_places tables of places.sqlite
- passwords : a CSV file exported by Firefox (about:logins, menu). They are
  encrypted in logins.json : only the export can be imported.
- addresses : the saved addresses (identity) of the moz_addresses table of
  formhistory.sqlite, or of the autofill-profiles.json file
- autofill : the moz_formhistory table of formhistory.sqlite
- history : the moz_places table of places.sqlite
- preferences : the prefs.js file (profile settings)
- extensions : the extensions.json file (installed extensions)

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import csv
import json
import logging
import os
from typing import ClassVar
from urllib.parse import urlparse

from . import classproperty
from .browser import BrowserInfoPublic, unix_micro_time, unix_milli_time
from .mozilla import MozillaBrowser

log = logging.getLogger(__name__)


class FirefoxInfoPublic(BrowserInfoPublic):
    """Public info about a Firefox entry"""


class FirefoxInfo(FirefoxInfoPublic):
    """Info about a Firefox entry"""


class Firefox(MozillaBrowser):
    desc = "Manage Mozilla Firefox data in coffer"
    arcname = '.plugins/firefox'
    store_classes = (FirefoxInfo, FirefoxInfoPublic)
    profile_marker = 'places.sqlite'
    """A file which must exist in a profile directory (used to scan the base
    dir when profiles.ini doesn't list the profiles)."""
    categories = ('bookmarks', 'passwords', 'addresses', 'autofill', 'history',
        'preferences', 'extensions')
    category_docs: ClassVar[dict] = {
        'bookmarks': 'The moz_bookmarks/moz_places tables of places.sqlite.',
        'passwords': 'A CSV file exported by Firefox (about:logins, menu). They '
            'are encrypted in logins.json : only the export can be imported.',
        'addresses': 'The saved addresses and identity (moz_addresses table of '
            'formhistory.sqlite, or autofill-profiles.json).',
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
            'addresses': os.path.join(profile, 'formhistory.sqlite'),
            'preferences': os.path.join(profile, 'prefs.js'),
            'extensions': os.path.join(profile, 'extensions.json'),
        }
        found = {category: (path if os.path.exists(path) else None)
            for category, path in candidates.items()}
        found['passwords'] = None
        if found['addresses'] is None:
            profiles_json = os.path.join(profile, 'autofill-profiles.json')
            found['addresses'] = profiles_json if os.path.exists(profiles_json) else None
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

    FIREFOX_ADDRESS_FIELDS = (
        'name', 'organization', 'street-address', 'address-level1', 'address-level2',
        'address-level3', 'postal-code', 'country', 'tel', 'email',
        'given-name', 'additional-name', 'family-name',
    )
    """The saved address fields of Firefox (FormAutofillStorage of Firefox).

    The computed fields (given-name, additional-name, family-name) and the
    tel/email ones are only read when the database holds them."""

    FIREFOX_ADDRESS_METADATA = ('timeCreated', 'timeLastUsed', 'timesUsed')

    def _address_record(self, data, replace=True):
        """Build one address entry from a Firefox record (sqlite row or JSON)"""
        record = {}
        times = {}
        for column, value in data.items():
            if value is None or value == '':
                continue
            normalized = column.replace('-', '').lower()
            if normalized in ('timecreated', 'timelastused', 'timesused'):
                times[normalized] = value
            else:
                record[column.replace('-', '_')] = value
        if times.get('timesused'):
            record['use_count'] = int(times['timesused'])
        if times.get('timecreated'):
            record['date_created'] = unix_milli_time(times['timecreated'])
        if times.get('timelastused'):
            record['date_last_used'] = unix_milli_time(times['timelastused'])
        name = record.get('name') or ' '.join(
            part for part in (record.get('given_name'), record.get('family_name')) if part) \
            or record.get('email') or record.get('organization') \
            or record.get('street_address') or record.get('guid') or 'address'
        self._add_entry('addresses', name, record, replace=replace)
        return 1

    def _import_addresses_json(self, path, replace=True):
        """Import the saved addresses from an autofill-profiles.json file"""
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        records = data.get('addresses', []) if isinstance(data, dict) else []
        count = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            fields = {column: record.get(column)
                for column in ('guid',) + self.FIREFOX_ADDRESS_FIELDS
                + self.FIREFOX_ADDRESS_METADATA}
            count += self._address_record(fields, replace=replace)
        return count

    def _import_addresses(self, path, replace=True):
        """Import the saved addresses (identity) of a Firefox profile.

        Firefox keeps them in the moz_addresses table of formhistory.sqlite
        (or of another database given as path), or in the autofill-profiles.json
        file of the recent versions. Every field of the database is read when
        present, so an older schema doesn't break the import."""
        path = str(path)
        if path.endswith('.json'):
            return self._import_addresses_json(path, replace=replace)
        tables = self._open_sqlite(path,
            "SELECT name FROM sqlite_master WHERE type='table'")
        if 'moz_addresses' not in {row[0] for row in tables}:
            return 0
        columns = {row[1] for row in self._open_sqlite(path,
            'PRAGMA table_info("moz_addresses")')}
        wanted = [column for column in ('guid',) + self.FIREFOX_ADDRESS_FIELDS
            + self.FIREFOX_ADDRESS_METADATA if column in columns]
        rows = self._open_sqlite(path,
            f'SELECT {", ".join(chr(34) + column + chr(34) for column in wanted)} '  # nosec B608 : column names come from the hardcoded address fields
            'FROM "moz_addresses"')
        count = 0
        for record in rows:
            count += self._address_record(dict(zip(wanted, record)), replace=replace)
        return count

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
