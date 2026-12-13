"""Store Steam data in coffer

Steam holds its precious data in a few small text files (Valve Data Format)
and binary tokens : everything else (the games, the caches) is
re-downloadable. Supported categories :
- config : the vdf files of the config directory (config.vdf, loginusers.vdf,
  ...) and the libraryfolders.vdf of the Steam root. Each file is stored with
  its text content : readable by a human, in the coffer and in the manifest.
- ssfn : the ssfn* authentication tokens of the Steam root (binary, small).
  They avoid the Steam Guard re-authentication on a new machine.
- userdata : the vdf files of the per-account userdata directory
  (localconfig.vdf, ...).

Not imported (by design) :
- the games (steamapps) : they are re-downloadable ;
- the saves covered by Steam Cloud ;
- the screenshots and the custom artwork (big binaries).

Reading the Steam directory needs no special permission. On Windows, Steam
can be installed anywhere : pass the directory with --profile if needed.
"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import logging
import os
import re
from typing import ClassVar

from pycoffer import mask_name

from . import classproperty
from .browser import Browser, BrowserInfoPublic

log = logging.getLogger(__name__)


class SteamInfoPublic(BrowserInfoPublic):
    """Public info about a Steam entry"""


class SteamInfo(SteamInfoPublic):
    """Info about a Steam entry"""


class Steam(Browser):
    desc = "Manage Steam data in coffer (config, ssfn tokens, userdata)"
    arcname = '.plugins/steam'
    store_classes = (SteamInfo, SteamInfoPublic)
    categories = ('config', 'ssfn', 'userdata')
    category_docs: ClassVar[dict] = {
        'config': 'The vdf files of the config directory and the '
            'libraryfolders.vdf of the Steam root (text content included).',
        'ssfn': 'The ssfn* authentication tokens of the Steam root (they '
            'avoid the Steam Guard re-authentication).',
        'userdata': 'The vdf files of the per-account userdata directory.',
    }
    profile_params: ClassVar[dict] = {
        'profile': 'The Steam directory (default : the Steam dir of this platform).',
        'categories': 'The categories to import, a list (default : every category found).',
        'replace': 'Replace entries with the same (category, name) (default : true).',
    }

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return SteamInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return SteamInfoPublic

    def base_dir(self):
        """The directory holding the Steam data on this platform"""
        home = os.path.expanduser('~')
        if os.name == 'nt':
            base = os.environ.get('PROGRAMFILES(X86)',
                os.path.join('C:', os.sep, 'Program Files (x86)'))
            return os.path.join(base, 'Steam')
        if os.uname().sysname == 'Darwin':
            return os.path.join(home, 'Library', 'Application Support', 'Steam')
        base = os.path.join(home, '.local', 'share', 'Steam')
        if not os.path.isdir(base) and os.path.isdir(os.path.join(home, '.steam', 'steam')):
            return os.path.join(home, '.steam', 'steam')
        return base

    def default_profile(self):
        """Return the path of the Steam directory (it has no profiles)"""
        return self.base_dir()

    def profiles(self):
        """Return the profiles of the current user (or an empty list)

        Steam has no profiles : only its base dir."""
        base = self.base_dir()
        return [base] if os.path.isdir(base) else []

    def profile_info(self, profile):
        """Identify the Steam directory (it has no profiles)"""
        return {'name': 'Steam', 'email': ''}

    def discover(self, profile=None):
        """Find the data of every category in the Steam directory.

        Returns a dict of category -> path (or None when nothing was found :
        the vdf files and the ssfn tokens are searched in the tree)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Steam directory not found : {profile}")
        found = {}
        config_dir = os.path.join(profile, 'config')
        has_config = any(name.endswith('.vdf') for name in self._list_dir(config_dir)) \
            or os.path.isfile(os.path.join(profile, 'libraryfolders.vdf'))
        found['config'] = profile if has_config else None
        found['ssfn'] = profile if self._ssfn_files(profile) else None
        userdata = os.path.join(profile, 'userdata')
        found['userdata'] = userdata if os.path.isdir(userdata) else None
        return found

    @staticmethod
    def _list_dir(path):
        """The names of a directory (or an empty list)"""
        return os.listdir(path) if os.path.isdir(path) else []

    @staticmethod
    def _ssfn_files(profile):
        """The ssfn* files of the Steam root"""
        return [name for name in os.listdir(profile)
            if name.startswith('ssfn') and os.path.isfile(os.path.join(profile, name))]

    def _detect_version(self, path):
        """The Steam build from the package manifest of the Steam root"""
        root = path if os.path.isdir(path) else os.path.dirname(path)
        package = os.path.join(root, 'package')
        if not os.path.isdir(package):
            return None
        for name in sorted(self._list_dir(package)):
            if not name.startswith('steam_client_') or not name.endswith('.manifest'):
                continue
            try:
                with open(os.path.join(package, name), encoding='utf-8', errors='replace') as f:
                    text = f.read(65536)
            except OSError:
                continue
            match = re.search(r'version\D+(\d+)', text)
            if match is not None:
                return f'Steam build {match.group(1)}'
            return f'Steam ({name})'
        return None

    def manifest_data(self):
        """The manifest of the store, with the readable vdf contents

        The vdf files are plain text : their content is part of the manifest.
        The binary ssfn tokens are not."""
        entries = []
        for (category, name), info in sorted(self.store.items()):
            data = {k: v for k, v in info.data.items()
                if k != 'password' and not (k == 'content' and isinstance(v, bytes))}
            entries.append({'category': category, 'name': name,
                'ctime': info.ctime.isoformat(), 'mtime': info.mtime.isoformat(),
                'owner': info.owner, 'data': data})
        return {'plugin': self.plugin_name, 'format': 1, 'entries': entries}

    def _import_config(self, path, replace=True):
        """Import the vdf files of the config directory and the Steam root"""
        count = self._import_vdf_dir(os.path.join(path, 'config'), 'config',
            path, replace=replace)
        if os.path.isfile(os.path.join(path, 'libraryfolders.vdf')):
            count += self._import_text_file(os.path.join(path, 'libraryfolders.vdf'),
                'config', 'libraryfolders.vdf', replace=replace)
        return count

    def _import_userdata(self, path, replace=True):
        """Import the vdf files of the userdata directory"""
        return self._import_vdf_dir(os.path.join(path, 'userdata'), 'userdata',
            path, replace=replace)

    def _import_vdf_dir(self, path, category, base, replace=True):
        """Import the .vdf files found under ``path`` (relative to ``base``)"""
        count = 0
        for walk_root, dirs, files in self._vdf_walk(path):
            for name in files:
                count += self._import_text_file(
                    os.path.join(walk_root, name), category,
                    os.path.relpath(
                        os.path.join(walk_root, name), base).replace(os.sep, '/'),
                    replace=replace)
        return count

    def _vdf_walk(self, path):
        """Walk a directory yielding only the .vdf files"""
        for walk_root, dirs, files in os.walk(path):
            dirs.sort()
            yield walk_root, dirs, [name for name in sorted(files)
                if name.endswith('.vdf')]

    def _import_ssfn(self, path, replace=True):
        """Import the ssfn* tokens of the Steam root"""
        count = 0
        for name in self._ssfn_files(path):
            count += self._import_binary_file(
                os.path.join(path, name), name, replace=replace)
        return count

    def _import_text_file(self, full, category, arcname, replace=True):
        """Import one text (vdf) file, content included"""
        with open(full, encoding='utf-8', errors='replace') as f:
            content = f.read()
        self._add_entry(category, arcname,
            {'size': len(content), 'modified': self._mtime(full),
             'content': content}, replace=replace)
        return 1

    def _import_binary_file(self, full, arcname, replace=True):
        """Import one binary file (ssfn token), content included"""
        with open(full, 'rb') as f:
            content = f.read()
        self._add_entry('ssfn', arcname,
            {'size': len(content), 'modified': self._mtime(full),
             'content': content}, replace=replace)
        return 1

    @staticmethod
    def _mtime(full):
        """The modification date of a file (utc)"""
        return datetime.datetime.fromtimestamp(
            os.path.getmtime(full), tz=datetime.timezone.utc)

    def _restore_files(self, category, entries, target, into_profile):
        """Restore the files of a category in a Steam directory (never overwriting)"""
        written = []
        for name, data in entries:
            content = data.get('content')
            if content is None:
                log.warning("No content in %s entry %r : skipped", category, name)
                continue
            path = os.path.join(target, *name.split('/'))
            if os.path.exists(path):
                log.warning("Not overwriting the existing %s", mask_name(path))
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if isinstance(content, bytes):
                with open(path, 'wb') as f:
                    f.write(content)
            else:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(content)
            written.append(path)
        return written

    _restore_config = _restore_files
    _restore_userdata = _restore_files
    _restore_ssfn = _restore_files
