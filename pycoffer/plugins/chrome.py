"""Store Google Chrome data in coffer

Supported categories :
- bookmarks : the JSON Bookmarks file
- passwords : a CSV file exported from Chrome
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


class ChromeInfoPublic(BrowserInfoPublic):
    """Public info about a Chrome entry"""


class ChromeInfo(ChromeInfoPublic):
    """Info about a Chrome entry"""


class Chrome(ChromiumBrowser):
    desc = "Manage Google Chrome data in coffer"
    arcname = '.plugins/chrome'
    store_classes = (ChromeInfo, ChromeInfoPublic)
    categories = ('bookmarks', 'passwords', 'autofill', 'history', 'search',
        'preferences', 'extensions')
    category_docs: ClassVar[dict] = {
        'bookmarks': 'The Bookmarks JSON file of the profile.',
        'passwords': 'A CSV file exported by Chrome (menu, passwords, export). '
            'Chrome encrypts them in its database : only the export can be imported.',
        'autofill': 'Pre-filled forms entries (Web Data database).',
        'history': 'Visited urls (History database).',
        'search': 'Search engines (Web Data database).',
        'preferences': 'The Preferences JSON file (profile settings).',
        'extensions': 'The list of installed extensions (Extensions directory).',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return ChromeInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return ChromeInfoPublic

    def default_profile(self):
        """Return the path of the default Chrome profile for this platform (or None)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('LOCALAPPDATA', os.path.join(home, 'AppData', 'Local'))
            return os.path.join(base, 'Google', 'Chrome', 'User Data', 'Default')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'Google', 'Chrome', 'Default')
        return os.path.join(home, '.config', 'google-chrome', 'Default')
