"""Store the dev environment in coffer

The small configuration files that take hours to rebuild after a crash :
the ssh and gpg keys, the tokens of the dev tools, the git settings and the
VS Code user settings. Supported categories :
- ssh : the files of ~/.ssh (keys, config, known_hosts). The modes are
  stored and restored (0o600 for the private keys).
- gpg : the files of ~/.gnupg (keys, config, trust). The sockets and the
  lock files are skipped.
- tokens : the token files of the dev tools (~/.npmrc, ~/.pypirc, ~/.netrc,
  ~/.aws, ~/.kube, ~/.docker, ~/.config/gh, ~/.config/pip, ...).
- git : ~/.gitconfig and ~/.config/git.
- vscode : the user settings of VS Code (settings.json, keybindings.json,
  snippets, extensions.json). The paths are per platform.

Every file is stored with its text content when it is utf-8 (readable in the
manifest), or as bytes otherwise. The names are the paths relative to the
home directory : the restore command writes them back at the same place.
The VS Code paths are the ones of the source platform : restoring on another
OS writes them at the same relative place (harmless, but to move them by
hand on another OS).

The private keys and the tokens are the content : they are never in the
manifest JSON. They stay encrypted in the coffer.
"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import logging
import os
import stat
from typing import ClassVar

from pycoffer import mask_name

from . import classproperty
from .browser import Browser, BrowserInfoPublic

log = logging.getLogger(__name__)


class DevInfoPublic(BrowserInfoPublic):
    """Public info about a dev entry"""


class DevInfo(DevInfoPublic):
    """Info about a dev entry"""


class Dev(Browser):
    desc = "Manage the dev environment in coffer (ssh, gpg, tokens, git, VS Code)"
    arcname = '.plugins/dev'
    store_classes = (DevInfo, DevInfoPublic)
    categories = ('ssh', 'gpg', 'tokens', 'git', 'vscode')
    category_docs: ClassVar[dict] = {
        'ssh': 'The files of ~/.ssh (keys, config, known_hosts), modes included.',
        'gpg': 'The files of ~/.gnupg (keys, config, trust), sockets and '
            'locks skipped.',
        'tokens': 'The token files of the dev tools (~/.npmrc, ~/.pypirc, '
            '~/.netrc, ~/.aws, ~/.kube, ~/.docker, ~/.config/gh, ...).',
        'git': '~/.gitconfig and ~/.config/git.',
        'vscode': 'The VS Code user settings (settings.json, keybindings, '
            'snippets, extensions.json).',
    }
    profile_params: ClassVar[dict] = {
        'profile': 'The home directory to scan (default : the home of this user).',
        'categories': 'The categories to import, a list (default : every category found).',
        'replace': 'Replace entries with the same (category, name) (default : true).',
    }

    TOKEN_FILES = (
        '.npmrc', '.pypirc', '.netrc', '.git-credentials',
        '.aws/config', '.aws/credentials', '.kube/config',
        '.docker/config.json', '.config/gh/hosts.yml', '.config/pip/pip.conf',
    )
    """The token files of the dev tools (relative to the home directory)."""

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return DevInfo

    @classproperty
    def InfoPublic(cls):
        """Factory for InfoPublic"""
        return DevInfoPublic

    def base_dir(self):
        """The home directory holding the dev environment"""
        return os.path.expanduser('~')

    def default_profile(self):
        """Return the home directory (there is no dev profile)"""
        return self.base_dir()

    def profiles(self):
        """Return the profiles of the current user (or an empty list)"""
        home = self.base_dir()
        return [home] if os.path.isdir(home) else []

    def profile_info(self, profile):
        """Identify the home directory (there is no dev profile)"""
        return {'name': os.path.basename(os.path.normpath(profile)) or 'home',
            'email': ''}

    @staticmethod
    def vscode_dirs(home):
        """The VS Code directories of a home (User dir, extensions dir)"""
        if os.name == 'nt':
            user = os.path.join(home, 'AppData', 'Roaming', 'Code', 'User')
        elif os.uname().sysname == 'Darwin':
            user = os.path.join(home, 'Library', 'Application Support', 'Code', 'User')
        else:
            user = os.path.join(home, '.config', 'Code', 'User')
        return user, os.path.join(home, '.vscode', 'extensions')

    def discover(self, profile=None):
        """Find the data of every category in the home directory.

        Returns a dict of category -> path (or None when nothing was found :
        the files are searched in the tree)."""
        if profile is None:
            profile = self.default_profile()
        if profile is None or not os.path.isdir(profile):
            raise FileNotFoundError(f"Home directory not found : {profile}")
        found = {
            'ssh': os.path.join(profile, '.ssh'),
            'gpg': os.path.join(profile, '.gnupg'),
        }
        for category in ('ssh', 'gpg'):
            if not os.path.isdir(found[category]):
                found[category] = None
        found['tokens'] = profile if any(
            os.path.isfile(os.path.join(profile, rel)) for rel in self.TOKEN_FILES) else None
        found['git'] = profile if (os.path.isfile(os.path.join(profile, '.gitconfig'))
            or os.path.isdir(os.path.join(profile, '.config', 'git'))) else None
        user_dir, ext_dir = self.vscode_dirs(profile)
        found['vscode'] = profile if (os.path.isdir(user_dir)
            or os.path.isfile(os.path.join(ext_dir, 'extensions.json'))) else None
        return found

    def _import_ssh(self, path, replace=True):
        """Import the files of the .ssh directory"""
        return self._import_tree(path, '.ssh', 'ssh', replace=replace)

    def _import_gpg(self, path, replace=True):
        """Import the files of the .gnupg directory (sockets and locks skipped)"""
        return self._import_tree(path, '.gnupg', 'gpg',
            skip_prefix=('S.',), replace=replace)

    def _import_tokens(self, path, replace=True):
        """Import the token files of the dev tools"""
        count = 0
        for rel in self.TOKEN_FILES:
            full = os.path.join(path, *rel.split('/'))
            if os.path.isfile(full):
                count += self._import_file(full, rel, 'tokens', replace=replace)
        return count

    def _import_git(self, path, replace=True):
        """Import the git configuration files"""
        count = 0
        if os.path.isfile(os.path.join(path, '.gitconfig')):
            count += self._import_file(os.path.join(path, '.gitconfig'),
                '.gitconfig', 'git', replace=replace)
        git_config = os.path.join(path, '.config', 'git')
        if os.path.isdir(git_config):
            count += self._import_tree(git_config, '.config/git', 'git', replace=replace)
        return count

    def _import_vscode(self, path, replace=True):
        """Import the VS Code user settings"""
        user_dir, ext_dir = self.vscode_dirs(path)
        count = 0
        if os.path.isdir(user_dir):
            count += self._import_tree(user_dir,
                os.path.relpath(user_dir, path), 'vscode', replace=replace)
        if os.path.isfile(os.path.join(ext_dir, 'extensions.json')):
            count += self._import_file(os.path.join(ext_dir, 'extensions.json'),
                os.path.relpath(os.path.join(ext_dir, 'extensions.json'), path),
                'vscode', replace=replace)
        return count

    def _import_tree(self, path, prefix, category, replace=True, skip_prefix=()):
        """Import the regular files of a directory (sockets and locks skipped)"""
        count = 0
        for walk_root, dirs, files in os.walk(path):
            dirs.sort()
            for name in sorted(files):
                if name.startswith(('.#',) + tuple(skip_prefix)):
                    continue
                full = os.path.join(walk_root, name)
                mode = os.lstat(full).st_mode
                if stat.S_ISSOCK(mode):
                    continue
                rel = os.path.relpath(full, path).replace(os.sep, '/')
                count += self._import_file(full,
                    prefix + '/' + rel if prefix else rel,
                    category, replace=replace)
        return count

    def _import_file(self, full, arcname, category, replace=True):
        """Import one file, with its mode and its content (text when utf-8)"""
        with open(full, 'rb') as f:
            content = f.read()
        data = {'size': len(content),
            'mode': stat.S_IMODE(os.lstat(full).st_mode),
            'modified': datetime.datetime.fromtimestamp(
                os.path.getmtime(full), tz=datetime.timezone.utc)}
        try:
            data['content'] = content.decode('utf-8')
        except UnicodeDecodeError:
            data['content'] = content
        self._add_entry(category, arcname, data, replace=replace)
        return 1

    def _restore_files(self, category, entries, target, into_profile):
        """Restore the files at their home-relative place (never overwriting)"""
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
            mode = data.get('mode')
            if mode:
                os.chmod(path, mode)
            written.append(path)
        return written

    _restore_ssh = _restore_files
    _restore_gpg = _restore_files
    _restore_tokens = _restore_files
    _restore_git = _restore_files
    _restore_vscode = _restore_files
