"""Store Mozilla Thunderbird data in coffer

Thunderbird is a Mozilla product : the profiles and the shared importers
(prefs.js, extensions.json) come from :class:`MozillaBrowser`.
Supported categories :
- preferences : the prefs.js file (profile settings)
- extensions : the extensions.json file (installed extensions)
- addressbook : the cards and lists of abook.sqlite (Personal Address Book)
- calendar : the events and tasks of calendar-data/local.sqlite (local calendar)
- mail : the mbox folders of the Mail and ImapMail directories. Each folder
  is stored with its content : a big mailbox makes a big entry.
- passwords : the logins.json file, copied with its key4.db. The passwords
  stay encrypted (they are only readable by Thunderbird, with the Primary
  Password if set) : the backup restores them.

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import json
import logging
import os
from typing import ClassVar

from . import classproperty
from .browser import Browser, BrowserInfoPublic, unix_micro_time
from .mozilla import MozillaBrowser

log = logging.getLogger(__name__)

class ThunderbirdInfoPublic(BrowserInfoPublic):
    """Public info about a Thunderbird entry"""

class ThunderbirdInfo(ThunderbirdInfoPublic):
    """Info about a Thunderbird entry"""

class Thunderbird(MozillaBrowser):
    desc = "Manage Mozilla Thunderbird data in coffer"
    arcname = '.plugins/thunderbird'
    store_classes = (ThunderbirdInfo, ThunderbirdInfoPublic)
    profile_marker = 'prefs.js'
    """A file which must exist in a profile directory (used to scan the base
    dir when profiles.ini doesn't list the profiles)."""
    categories = ('preferences', 'extensions', 'addressbook', 'calendar',
        'mail', 'passwords')
    category_docs: ClassVar[dict] = {
        'preferences': 'The prefs.js file (profile settings).',
        'extensions': 'The extensions.json file (installed extensions).',
        'addressbook': 'The cards and lists of abook.sqlite (Personal Address Book).',
        'calendar': 'The events and tasks of calendar-data/local.sqlite.',
        'mail': 'The mbox folders of the Mail and ImapMail directories '
            '(content included).',
        'passwords': 'The logins.json file, copied with its key4.db : the '
            'passwords stay encrypted.',
    }
    profile_params: ClassVar[dict] = {**Browser.profile_params,
        'passwords': 'The logins.json file of the profile (copied with its '
            "key4.db : the passwords stay encrypted)."}

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return ThunderbirdInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return ThunderbirdInfoPublic

    @staticmethod
    def profiles_base():
        """The directory holding the Thunderbird profiles on this platform (or None)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('APPDATA', os.path.join(home, 'AppData', 'Roaming'))
            return os.path.join(base, 'Thunderbird')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Thunderbird')
        return os.path.join(home, '.thunderbird')

    def discover(self, profile=None):
        """Find the files of every category in a Thunderbird profile directory.

        Returns a dict of category -> path (or None when the file doesn't
        exist or can't be read : mail has no single file)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Thunderbird profile directory not found : {profile}")
        mail = None
        for name in ('Mail', 'ImapMail'):
            if os.path.isdir(os.path.join(profile, name)):
                mail = profile
                break
        candidates = {
            'preferences': os.path.join(profile, 'prefs.js'),
            'extensions': os.path.join(profile, 'extensions.json'),
            'addressbook': os.path.join(profile, 'abook.sqlite'),
            'calendar': os.path.join(profile, 'calendar-data', 'local.sqlite'),
            'mail': mail,
        }
        found = {category: (path if path is not None and os.path.exists(path) else None)
            for category, path in candidates.items()}
        found['passwords'] = os.path.join(profile, 'logins.json') \
            if os.path.isfile(os.path.join(profile, 'logins.json')) else None
        return found

    def _import_addressbook(self, path, replace=True):
        """Import the cards (and the lists) of an abook.sqlite database"""
        rows = self._open_sqlite(path, [
            'SELECT card, name, value FROM properties ORDER BY card',
            'SELECT uid, name, nickName, description FROM lists',
            'SELECT list, card FROM list_cards'])
        properties, lists, list_cards = rows
        cards = {}
        for card, name, value in properties:
            cards.setdefault(card, {})[name] = value
        members = {}
        for list_uid, card in list_cards:
            members.setdefault(list_uid, []).append(card)
        count = 0
        for card, props in cards.items():
            name = props.get('DisplayName') or props.get('PrimaryEmail') or card
            self._add_entry('addressbook', name, dict(props), replace=replace)
            count += 1
        for uid, name, nickname, description in lists:
            data = {'list': True, 'nickName': nickname,
                'description': description, 'members': members.get(uid, [])}
            self._add_entry('addressbook', name or uid, data, replace=replace)
            count += 1
        return count

    def _import_calendar(self, path, replace=True):
        """Import the events and tasks of a local calendar (calendar-data/local.sqlite)"""
        tables = {row[0] for row in self._open_sqlite(path,
            "SELECT name FROM sqlite_master WHERE type='table'")}
        count = 0
        if 'cal_events' in tables:
            for uid, title, start, end in self._open_sqlite(path,
                'SELECT id, title, event_start, event_end FROM cal_events'):
                self._add_entry('calendar', title or uid,
                    {'event': True, 'uid': uid,
                     'start': unix_micro_time(start), 'end': unix_micro_time(end)},
                    replace=replace)
                count += 1
        if 'cal_todos' in tables:
            for uid, title, entry, due in self._open_sqlite(path,
                'SELECT id, title, todo_entry, todo_due FROM cal_todos'):
                self._add_entry('calendar', title or uid,
                    {'todo': True, 'uid': uid,
                     'entry': unix_micro_time(entry), 'due': unix_micro_time(due)},
                    replace=replace)
                count += 1
        return count

    def _import_mail(self, path, replace=True):
        """Import the mbox folders of a profile, of a Mail/ImapMail directory
        or a single mbox file

        Every file which is not an index (.msf) is a folder : it is stored
        with its content. A profile directory imports both its Mail and its
        ImapMail folders."""
        if not os.path.isdir(path):
            if path.endswith(('.msf', '.dat', '.html')):
                return 0
            return self._import_mbox(path, os.path.dirname(path), replace=replace)
        name = os.path.basename(os.path.normpath(path))
        roots = [path]
        if name not in ('Mail', 'ImapMail'):
            roots = [os.path.join(path, sub) for sub in ('Mail', 'ImapMail')
                if os.path.isdir(os.path.join(path, sub))] or [path]
        count = 0
        for root in roots:
            for walk_root, dirs, files in os.walk(root):
                dirs.sort()
                for fname in sorted(files):
                    if fname.endswith(('.msf', '.dat', '.html')):
                        continue
                    full = os.path.join(walk_root, fname)
                    count += self._import_mbox(full, root, replace=replace)
        return count

    def _mail_into_profile(self, name, content, target):
        """Write the mbox folder in the 'Mail/Local Folders' tree of a profile"""
        parts = [p for p in name.split('/') if p]
        path = os.path.join(target, 'Mail', 'Local Folders',
            *(p + '.sbd' for p in parts[:-1]), parts[-1])
        if os.path.exists(path):
            log.warning("Not overwriting the existing folder %s", path)
            return None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            f.write(content)
        return path

    def _import_mbox(self, full, base, replace=True):
        """Import one mbox file as a mail entry named from its base directory"""
        arcname = os.path.relpath(full, base)
        with open(full, 'rb') as f:
            content = f.read()
        messages = content.count(b'\nFrom ') \
            + (1 if content.startswith(b'From ') else 0)
        self._add_entry('mail', arcname,
            {'size': len(content), 'messages': messages,
             'modified': datetime.datetime.fromtimestamp(
                 os.path.getmtime(full), tz=datetime.timezone.utc),
             'content': content}, replace=replace)
        return 1

    def _import_passwords(self, path, replace=True):
        """Import the logins.json file, copied with its key4.db

        The passwords stay encrypted : only Thunderbird can decrypt them
        (with the Primary Password if set). key4.db holds the decryption
        key : both files are needed to restore."""
        with open(path, encoding='utf-8') as f:
            logins = json.load(f)
        data = {'logins': logins}
        key4 = os.path.join(os.path.dirname(os.path.abspath(path)), 'key4.db')
        if os.path.isfile(key4):
            with open(key4, 'rb') as f:
                data['key4'] = f.read()
        else:
            log.warning("No key4.db next to %s : the passwords won't be "
                "readable after a restore", path)
        self._add_entry('passwords', 'logins', data, replace=replace)
        return 1
