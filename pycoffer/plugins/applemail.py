"""Store Apple Mail data in coffer (macOS only)

Apple Mail doesn't use profiles. Its data live in ~/Library/Mail, versioned
per macOS release (V2, V3, ...) with a directory per account and a
``<name>.mbox`` directory per mailbox. Supported categories :
- mail : the mbox files of the mailboxes (<name>.mbox/mbox). Each mailbox is
  stored with its content : a big mailbox makes a big entry.

Not importable :
- the IMAP caches : Apple Mail stores the messages of an IMAP account as
  individual .eml files (Data/Messages), not as mbox
- the account settings : they are in the system Keychain (TCC protected)
- the addresses : they belong to the Contacts application

Reading ~/Library/Mail needs the Full Disk Access permission on macOS
(System Settings, Privacy & security).
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import os
from typing import ClassVar

from . import classproperty
from .browser import Browser, BrowserInfoPublic


class AppleMailInfoPublic(BrowserInfoPublic):
    """Public info about an Apple Mail entry"""


class AppleMailInfo(AppleMailInfoPublic):
    """Info about an Apple Mail entry"""


class AppleMail(Browser):
    desc = "Manage Apple Mail data in coffer (macOS only)"
    arcname = '.plugins/applemail'
    store_classes = (AppleMailInfo, AppleMailInfoPublic)
    categories = ('mail',)
    category_docs: ClassVar[dict] = {
        'mail': 'The mbox files of the local mailboxes (<name>.mbox/mbox of '
            '~/Library/Mail, content included). Needs the Full Disk Access '
            'permission on macOS.',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return AppleMailInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return AppleMailInfoPublic

    def base_dir(self):
        """The directory holding the Apple Mail data on this platform (macOS only)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            return os.path.join(home, 'AppData', 'Local', 'Apple Computer', 'Mail')
        return os.path.join(home, 'Library', 'Mail')

    def default_profile(self):
        """Return the path of the Apple Mail data (it has no profiles)"""
        return self.base_dir()

    def profiles(self):
        """Return the profiles of the current user (or an empty list)

        Apple Mail has no profiles : only its base dir."""
        base = self.base_dir()
        return [base] if os.path.isdir(base) else []

    def discover(self, profile=None):
        """Find the data of every category in the Apple Mail directory.

        Returns a dict of category -> path (or None when nothing was found :
        mail has no single file, the mbox files are searched in the tree)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Apple Mail directory not found : {profile}\n"
                "Apple Mail is only available on macOS")
        for walk_root, dirs, files in os.walk(profile):
            dirs.sort()
            for name in dirs:
                if name.endswith('.mbox') and os.path.isfile(
                        os.path.join(walk_root, name, 'mbox')):
                    return {'mail': profile}
        return {'mail': None}

    def _import_mail(self, path, replace=True):
        """Import the mbox files of the mailboxes found in the tree"""
        count = 0
        for walk_root, dirs, files in os.walk(path):
            dirs.sort()
            for name in dirs:
                if not name.endswith('.mbox'):
                    continue
                mbox = os.path.join(walk_root, name, 'mbox')
                if os.path.isfile(mbox):
                    arcname = os.path.relpath(os.path.join(walk_root, name), path)[:-len('.mbox')]
                    count += self._import_mbox(mbox, arcname, replace=replace)
        return count

    def _import_mbox(self, full, arcname, replace=True):
        """Import one mbox file as a mail entry named from its mailbox"""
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
