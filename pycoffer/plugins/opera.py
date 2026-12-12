"""Store Opera data in coffer

Opera uses the Chromium profile layout : it shares the importers of
:class:`pycoffer.plugins.browser.ChromiumBrowser`. Supported categories :
- bookmarks : the JSON Bookmarks file
- passwords : a CSV file in the Chrome format (Opera has no export : its
  passwords are in its own encrypted vault)
- addresses : the saved addresses (identity) of the 'Web Data' sqlite database
- autofill : the 'autofill' table of the 'Web Data' sqlite database
- history : the 'urls' table of the 'History' sqlite database
- search : the 'keywords' table of the 'Web Data' sqlite database
- preferences : the JSON Preferences file
- extensions : the manifest.json of each extension in the Extensions directory

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os
from typing import ClassVar

from . import classproperty
from .browser import BrowserInfoPublic, ChromiumBrowser


class OperaInfoPublic(BrowserInfoPublic):
    """Public info about an Opera entry"""


class OperaInfo(OperaInfoPublic):
    """Info about an Opera entry"""


class Opera(ChromiumBrowser):
    desc = "Manage Opera data in coffer"
    arcname = '.plugins/opera'
    store_classes = (OperaInfo, OperaInfoPublic)
    categories = ('bookmarks', 'passwords', 'addresses', 'autofill', 'history', 'search',
        'preferences', 'extensions')
    category_docs: ClassVar[dict] = {
        'bookmarks': 'The Bookmarks JSON file of the profile.',
        'passwords': 'A CSV file in the Chrome format. Opera has no password '
            'export : they are in its own encrypted vault.',
        'addresses': 'The saved addresses and identity (autofill profiles of the '
            'Web Data database).',
        'autofill': 'Pre-filled forms entries (Web Data database).',
        'history': 'Visited urls (History database).',
        'search': 'Search engines (Web Data database).',
        'preferences': 'The Preferences JSON file (profile settings).',
        'extensions': 'The list of installed extensions (Extensions directory).',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return OperaInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return OperaInfoPublic

    def base_dir(self):
        """The directory holding the Opera data of the current user on this platform"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('APPDATA', os.path.join(home, 'AppData', 'Roaming'))
            return os.path.join(base, 'Opera Software', 'Opera Stable')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'com.operasoftware.Opera')
        return os.path.join(home, '.config', 'opera')

    def default_profile(self):
        """Return the path of the default Opera profile for this platform (or None)"""
        return self.base_dir()

    def profiles(self):
        """Return the Opera profiles of the current user (or an empty list)

        Opera keeps its data directly in its base dir. A subdirectory holding
        profile data (Preferences, History or Bookmarks) is also a profile."""
        base = self.base_dir()
        if not os.path.isdir(base):
            return []
        ret = []
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if os.path.isdir(path) and any(
                os.path.exists(os.path.join(path, f))
                for f in ('Preferences', 'History', 'Bookmarks')
            ):
                ret.append(path)
        if not ret:
            ret = [base]
        return ret
