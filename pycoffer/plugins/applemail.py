"""Store Apple Mail data in coffer (macOS only)

Apple Mail doesn't use profiles. Its data live in ~/Library/Mail, versioned
per macOS release (V2, V3, ...) with a directory per account and a
``<name>.mbox`` directory per mailbox. Supported categories :
- mail : the mbox files of the mailboxes (<name>.mbox/mbox). Each mailbox is
  stored with its content : a big mailbox makes a big entry.
- mail : the IMAP offline caches too : Apple Mail stores the messages of an
  IMAP account as individual .eml files (<name>.mbox/Data/Messages). They are
  reconstructed as a single mbox entry per mailbox.

Not importable :
- the account settings : they are in the system Keychain (TCC protected)
- the addresses : they belong to the Contacts application

Reading ~/Library/Mail needs the Full Disk Access permission on macOS
(System Settings, Privacy & security).
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import logging
import os
import plistlib
from typing import ClassVar

from . import classproperty
from .browser import Browser, BrowserInfoPublic

log = logging.getLogger(__name__)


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
            '~/Library/Mail, content included) and the IMAP offline caches '
            '(<name>.mbox/Data/Messages/*.eml, reconstructed as mbox). Needs '
            'the Full Disk Access permission on macOS.'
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
                if not name.endswith('.mbox'):
                    continue
                if os.path.isfile(os.path.join(walk_root, name, 'mbox')):
                    return {'mail': profile}
                if self._has_eml_cache(os.path.join(walk_root, name)):
                    return {'mail': profile}
        return {'mail': None}

    def _has_eml_cache(self, mbox_dir):
        """Return True when the mailbox dir holds an IMAP .eml cache"""
        messages_dir = os.path.join(mbox_dir, 'Data', 'Messages')
        if not os.path.isdir(messages_dir):
            return False
        return any(name.endswith('.eml') for name in os.listdir(messages_dir))

    def _import_mail(self, path, replace=True):
        """Import the mailboxes found in the tree (mbox files and .eml caches)"""
        count = 0
        for walk_root, dirs, files in os.walk(path):
            dirs.sort()
            for name in dirs:
                if not name.endswith('.mbox'):
                    continue
                arcname = os.path.relpath(
                    os.path.join(walk_root, name), path)[:-len('.mbox')].replace(os.sep, '/')
                mbox = os.path.join(walk_root, name, 'mbox')
                if os.path.isfile(mbox):
                    count += self._import_mbox(mbox, arcname, replace=replace)
                else:
                    messages_dir = os.path.join(walk_root, name, 'Data', 'Messages')
                    if os.path.isdir(messages_dir):
                        count += self._import_eml_cache(messages_dir, arcname, replace=replace)
        return count

    def _import_eml_cache(self, messages_dir, arcname, replace=True):
        """Import an IMAP offline cache (Data/Messages/*.eml) as a reconstructed mbox entry"""
        names = sorted(name for name in os.listdir(messages_dir)
            if name.endswith('.eml'))
        if not names:
            return 0
        chunks = []
        total = 0
        for name in names:
            with open(os.path.join(messages_dir, name), 'rb') as f:
                data = f.read()
            if not data.endswith(b'\n'):
                data += b'\n'
            chunks.append(b'From MAILER-DAEMON ' + os.path.getmtime(
                os.path.join(messages_dir, name)).hex().encode() + b'\n' + data + b'\n')
            total += len(chunks[-1])
        content = b''.join(chunks)
        self._add_entry('mail', arcname,
            {'size': total, 'messages': len(names),
             'modified': datetime.datetime.fromtimestamp(
                 os.path.getmtime(messages_dir), tz=datetime.timezone.utc),
             'content': content}, replace=replace)
        return 1

    def _detect_version(self, path):
        """The version of Apple Mail follows the version of macOS"""
        sysver = '/System/Library/CoreServices/SystemVersion.plist'
        if not os.path.isfile(sysver):
            return None
        with open(sysver, 'rb') as f:
            data = plistlib.load(f)
        version = data.get('ProductVersion')
        return f'Apple Mail (macOS {version})' if version else None

    def _mail_into_profile(self, name, content, target):
        """Write the mailbox in the '<name>.mbox/mbox' layout of a Mail directory"""
        parts = [p for p in name.split('/') if p]
        path = os.path.join(target, *parts[:-1], parts[-1] + '.mbox', 'mbox')
        if os.path.exists(path):
            log.warning("Not overwriting the existing mailbox %s", path)
            return None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            f.write(content)
        return path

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

