"""Store Chromium data in coffer

Chromium is the browser at the origin of the profile layout shared with
Chrome, Edge, Brave, Vivaldi, Opera, ... : it shares the importers of
:class:`pycoffer.plugins.browser.ChromiumBrowser`. Supported categories :
- bookmarks : the JSON Bookmarks file
- passwords : a CSV file exported from Chromium (menu, passwords, export)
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
from .browser import BrowserInfoPublic, ChromiumProfileBrowser


class ChromiumInfoPublic(BrowserInfoPublic):
    """Public info about a Chromium entry"""


class ChromiumInfo(ChromiumInfoPublic):
    """Info about a Chromium entry"""


class Chromium(ChromiumProfileBrowser):
    desc = "Manage Chromium data in coffer"
    arcname = '.plugins/chromium'
    store_classes = (ChromiumInfo, ChromiumInfoPublic)
    categories = ('bookmarks', 'passwords', 'addresses', 'autofill', 'history', 'search',
        'preferences', 'extensions')
    category_docs: ClassVar[dict] = {
        'bookmarks': 'The Bookmarks JSON file of the profile.',
        'passwords': 'A CSV file exported by Chromium (menu, passwords, export). '
            'Chromium encrypts them in its database : only the export can be imported.',
        'addresses': 'The saved addresses and identity (autofill profiles of the '
            'Web Data database, menu, addresses and more).',
        'autofill': 'Pre-filled forms entries (Web Data database).',
        'history': 'Visited urls (History database).',
        'search': 'Search engines (Web Data database).',
        'preferences': 'The Preferences JSON file (profile settings).',
        'extensions': 'The list of installed extensions (Extensions directory).',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return ChromiumInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return ChromiumInfoPublic

    def base_dir(self):
        """The directory holding the Chromium profiles on this platform"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('LOCALAPPDATA', os.path.join(home, 'AppData', 'Local'))
            return os.path.join(base, 'Chromium', 'User Data')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'Chromium')
        return os.path.join(home, '.config', 'chromium')
