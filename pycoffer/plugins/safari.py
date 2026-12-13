"""Store Apple Safari data in coffer

Safari doesn't use profiles and its formats are Apple's own (plist and
Core Data). This plugin is for macOS only : the last Safari for Windows
dates from 2012, and nothing exists on Linux. Supported categories :
- bookmarks : the Bookmarks.plist file of ~/Library/Safari
- history : the History.db database of ~/Library/Safari

Not importable (see the docstring of the categories) :
- passwords : they are in the iCloud Keychain of the system, without export
- autofill : the form values are in protected containers (TCC)

Reading ~/Library/Safari needs the Full Disk Access permission on macOS
(System Settings, Privacy & security) : Safari protects its data since
macOS 10.14 and even the terminal is refused by default.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import os
import plistlib
from typing import ClassVar

from . import classproperty
from .browser import Browser, BrowserInfoPublic

CORE_EPOCH_START = datetime.datetime(2001, 1, 1)
"""Apple (Core Data) timestamps are seconds since 2001-01-01."""


def core_time(seconds):
    """Convert a Core Data timestamp (seconds since 2001-01-01) to a
    :class:`datetime.datetime`. Returns None for a missing (0) timestamp."""
    if not seconds:
        return None
    seconds = int(seconds)
    try:
        return CORE_EPOCH_START + datetime.timedelta(seconds=seconds)
    except OverflowError:
        return None


class SafariInfoPublic(BrowserInfoPublic):
    """Public info about a Safari entry"""


class SafariInfo(SafariInfoPublic):
    """Info about a Safari entry"""


class Safari(Browser):
    desc = "Manage Apple Safari data in coffer (macOS only)"
    arcname = '.plugins/safari'
    store_classes = (SafariInfo, SafariInfoPublic)
    categories = ('bookmarks', 'history')
    category_docs: ClassVar[dict] = {
        'bookmarks': 'The Bookmarks.plist file of ~/Library/Safari. Needs the '
            'Full Disk Access permission on macOS.',
        'history': 'The History.db database of ~/Library/Safari. Needs the '
            'Full Disk Access permission on macOS.',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return SafariInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return SafariInfoPublic

    def base_dir(self):
        """The directory holding the Safari data on this platform (macOS only)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            return os.path.join(home, 'AppData', 'Local', 'Apple Computer', 'Safari')
        return os.path.join(home, 'Library', 'Safari')

    def default_profile(self):
        """Return the path of the Safari data (Safari has no profiles)"""
        return self.base_dir()

    def profiles(self):
        """Return the profiles of the current user (or an empty list)

        Safari has no profiles : only its base dir."""
        base = self.base_dir()
        return [base] if os.path.isdir(base) else []

    def discover(self, profile=None):
        """Find the files of every category in the Safari data directory.

        Returns a dict of category -> path (or None when the file doesn't
        exist)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Safari data directory not found : {profile}\n"
                "Safari is only available on macOS")
        candidates = {
            'bookmarks': os.path.join(profile, 'Bookmarks.plist'),
            'history': os.path.join(profile, 'History.db'),
        }
        return {category: (path if os.path.exists(path) else None)
            for category, path in candidates.items()}

    def _import_bookmarks(self, path, replace=True):
        """Import bookmarks from the Bookmarks.plist file"""
        with open(path, 'rb') as f:
            data = plistlib.load(f)
        folders = {}
        count = 0

        def folder_path(parent_uid):
            parts = []
            seen = set()
            while parent_uid in folders and parent_uid not in seen:
                seen.add(parent_uid)
                title, parent_uid = folders[parent_uid]
                if title:
                    parts.append(title)
            return '/'.join(reversed(parts))

        def walk(node, parent_uid):
            nonlocal count
            if not isinstance(node, dict):
                return
            uid = node.get('WebBookmarkUUID', id(node))
            btype = node.get('WebBookmarkType')
            if btype in ('WebBookmarkTypeList', 'WebBookmarkTypeFolder'):
                folders[uid] = (node.get('Title', ''), parent_uid)
                for child in node.get('Children', []) or []:
                    walk(child, uid)
            elif btype == 'WebBookmarkTypeLeaf':
                url = node.get('URLString', '')
                title = (node.get('URIDictionary') or {}).get('title') or url
                self._add_entry('bookmarks', title,
                    {'url': url, 'folder': folder_path(parent_uid)}, replace=replace)
                count += 1

        walk(data, None)
        return count

    def _import_history(self, path, replace=True):
        """Import visited urls from the History.db database"""
        rows = self._open_sqlite(path, [
            'SELECT i.id, i.url, i.visit_count FROM history_items i',
            ('SELECT v.history_item, v.visit_date, v.title FROM history_visits v '
            'ORDER BY v.visit_date')])
        visits = {}
        for item, visit_date, title in rows[1]:
            visits[item] = (visit_date, title)
        count = 0
        for item, url, visit_count in rows[0]:
            visit_date, title = visits.get(item, (0, None))
            self._add_entry('history', url,
                {'title': title or url, 'visit_count': visit_count,
                 'last_visit': core_time(visit_date)},
                replace=replace)
            count += 1
        return count
