"""Store GNOME Evolution data in coffer (Linux only)

Evolution doesn't use profiles. Its data live in ~/.local/share/evolution
with a directory per account. Supported categories :
- mail : the mbox folders of the accounts (the files of the mail tree which
  are not an index). Each folder is stored with its content : a big folder
  makes a big entry.

Not importable :
- the address books and the calendars : they belong to Evolution Data Server
  (eds), whose on-disk formats changed across versions
- the account passwords : they are in the GNOME keyring

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import logging
import os
from typing import ClassVar

from . import classproperty
from .browser import Browser, BrowserInfoPublic

log = logging.getLogger(__name__)

_NOT_MBOX = ('.cmeta', '.db', '.xml', '.ini', '.jpg', '.png', '.ics')
"""The suffixes of the Evolution mail files which are not mbox folders."""


class EvolutionInfoPublic(BrowserInfoPublic):
    """Public info about an Evolution entry"""


class EvolutionInfo(EvolutionInfoPublic):
    """Info about an Evolution entry"""


class Evolution(Browser):
    desc = "Manage GNOME Evolution data in coffer (Linux only)"
    arcname = '.plugins/evolution'
    store_classes = (EvolutionInfo, EvolutionInfoPublic)
    categories = ('mail',)
    category_docs: ClassVar[dict] = {
        'mail': 'The mbox folders of the accounts (~/.local/share/evolution/mail, '
            'content included).',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return EvolutionInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return EvolutionInfoPublic

    def base_dir(self):
        """The directory holding the Evolution data on this platform (Linux only)"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            return os.path.join(home, 'AppData', 'Local', 'evolution')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'evolution')
        return os.path.join(home, '.local', 'share', 'evolution')

    def default_profile(self):
        """Return the path of the Evolution data (it has no profiles)"""
        return self.base_dir()

    def profiles(self):
        """Return the profiles of the current user (or an empty list)

        Evolution has no profiles : only its base dir."""
        base = self.base_dir()
        return [base] if os.path.isdir(base) else []

    def discover(self, profile=None):
        """Find the data of every category in the Evolution data directory.

        Returns a dict of category -> path (or None when nothing was found :
        mail has no single file, the mbox folders are searched in the tree)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Evolution data directory not found : {profile}\n"
                "Evolution is only available on Linux")
        mail = os.path.join(profile, 'mail')
        if os.path.isdir(mail) and self._mbox_files(mail):
            return {'mail': mail}
        return {'mail': None}

    @staticmethod
    def _mbox_files(root):
        """Yield the mbox folder files of an Evolution mail tree"""
        for walk_root, dirs, files in os.walk(root):
            dirs.sort()
            for fname in sorted(files):
                if fname.startswith('.') or fname.endswith(_NOT_MBOX):
                    continue
                yield os.path.join(walk_root, fname)

    def _mail_into_profile(self, name, content, target):
        """Write the mbox folder in the 'mail/local' tree of an Evolution data dir"""
        parts = [p for p in name.split('/') if p]
        path = os.path.join(target, 'mail', 'local',
            *(p + '.sbd' for p in parts[:-1]), parts[-1])
        if os.path.exists(path):
            log.warning("Not overwriting the existing folder %s", path)
            return None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            f.write(content)
        return path

    def _import_mail(self, path, replace=True):
        """Import the mbox folder files of the Evolution mail tree"""
        count = 0
        for full in self._mbox_files(path):
            count += self._import_mbox(full, path, replace=replace)
        return count

    def _import_mbox(self, full, base, replace=True):
        """Import one mbox file as a mail entry named from its folder"""
        arcname = os.path.relpath(full, base).replace(os.sep, '/')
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
