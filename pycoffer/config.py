"""Config lib

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os
from importlib.metadata import entry_points

# ~ import configparser
from cofferfile.decorator import reify

from pycoffer import winacl


def write_private(filename, text, append=False):
    """Write text in a file which only the user can read (0600), whatever the umask.

    The file is created atomically with these rights (it is never readable by
    the others, even for a moment). It is never overwritten : without ``append``
    an existing file is an error (``FileExistsError``). With ``append``, the
    text is added at the end of the file (created if needed), which must
    already be private (``PermissionError`` otherwise).

    :param filename: The file to write.
    :param text: What to write.
    :param append: Add to the file instead of refusing an existing one.
    """
    if append is True:
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
    else:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    # Windows : no text mode, it removes a trailing Ctrl-Z
    flags |= getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(filename, flags | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        if append is not True:
            raise
        fd = os.open(filename, flags, 0o600)
        created = False
    try:
        if created and os.name == 'nt':
            # The mode is ignored : set the rights before writing the secrets
            try:
                winacl.make_private(filename)
            except OSError:
                os.close(fd)
                fd = None
                os.remove(filename)
                raise
        prefix = ''
        if append is True:
            # A file we didn't create : its rights are not ours to decide, but
            # we never put keys in a file the others can read
            _check_private(filename, fd=fd)
            size = os.fstat(fd).st_size
            if size > 0:
                # os.pread doesn't exist on Windows
                os.lseek(fd, size - 1, os.SEEK_SET)
                if os.read(fd, 1) != b'\n':
                    prefix = '\n'
        with os.fdopen(fd, 'a' if append else 'w', encoding='utf-8') as f:
            fd = None
            f.write(prefix + text)
    finally:
        if fd is not None:
            os.close(fd)


def _check_private(filename, fd=None):
    """Raise a PermissionError if the others (group, world) can access the file"""
    if os.name == 'nt':
        winacl.check_private(filename)
        return
    if os.name != 'posix':  # pragma: no cover
        return
    st = os.fstat(fd) if fd is not None else os.stat(filename)
    if st.st_mode & 0o077:
        raise PermissionError(
            f'File {filename} must be user read/write only: 600 != {oct(st.st_mode)[-3:]} !!! '
            f'(chmod 600 {filename})')


class Config:
    """The configuration file : the section of each coffer, with its keys in clear.

    The file holds secrets : it must be readable by its owner only. Unless
    ``chkmode`` is False, :meth:`coffer` refuses a file which is readable (or
    writable) by the group or the others, before reading any key."""

    def __init__(self, filename, chkmode=True):
        self.filename = filename
        self.chkmode = chkmode
        # ~ self.parser = configparser.ConfigParser()
        # ~ self.parser.read(filename)
        with open(filename, 'r', encoding='utf-8-sig') as f:
            self.parser = self._imp_yaml.safe_load(f)

    @reify
    def _imp_yaml(cls):
        """Lazy loader for yaml"""
        import importlib
        return importlib.import_module('yaml')

    def check_perms(self, exc=True):
        """Check user right on config file : nothing for the group and the others (600 or 400).

        On Windows, the access control list of the file is checked."""
        try:
            _check_private(self.filename)
        except PermissionError:
            if exc is True:
                raise
            return False
        return True

    def get_defaults(self, filename=None):
        """Return defaults from configuration file"""
        return self._get_defaults(self.parser)

    @classmethod
    def _get_defaults(self, parser=None):
        """Return defaults from configuration file"""
        ret = {}
        if parser is not None:
            if 'DEFAULT' in ret:
                ret = parser['DEFAULT']
            ret = {}
        if 'ext' not in ret:
            ret['ext'] = '.pcof'
        if 'auth' not in ret:
            ret['auth'] = 'file'
        return ret

    @classmethod
    def Defaults(cls, filename=None):
        """Return defaults from configuration file"""
        if filename is None or os.path.isfile(filename) is False:
            parser = {}
        else:
            with open(filename, 'r', encoding='utf-8-sig') as f:
                parser = cls._imp_yaml.safe_load(f)
        return cls._get_defaults(parser)

    def coffer(self, section=None):
        """Return a coffer matching section"""
        ret = {}
        if section is None:
            section = 'DEFAULT'
        if self.chkmode is True:
            # The keys are in clear in this file
            self.check_perms()

        if section not in self.parser:
            raise KeyError(f"Unknown coffer section {section}")
        name = ret['type'] = self.parser[section]['type']
        if name is None:
            raise ValueError(f"coffer_type must be defined for {section}")
        if 'backup' in self.parser[section]:
            ret['backup'] = self.parser[section]['backup']
        else:
            ret['backup'] = None
        # Coffers in the legacy format are refused unless the configuration says so (S7)
        ret['allow_legacy'] = False
        if 'allow_legacy' in self.parser[section]:
            ret['allow_legacy'] = str(self.parser[section]['allow_legacy']).strip().lower() in ('1', 'true', 'yes', 'on')
        if 'auth' in self.parser[section]:
            ret['auth'] = self.parser[section]['auth']
        else:
            ret['auth'] = 'file'
        if ret['auth'] == 'file':
            if 'coffer_key' in self.parser[section]:
                ret['coffer_key'] = self.parser[section]['coffer_key']
                # ~ ret['coffer_key'] = self.parser[section]['coffer_key']
            # ~ else:
                # ~ ret['coffer_key'] = None
            if 'secure_key' in self.parser[section]:
                # ~ ret['secure_key'] = self.parser[section]['secure_key']
                ret['secure_key'] = self.parser[section]['secure_key']
            # ~ else:
                # ~ ret['secure_key'] = None
        else:
            for k in self.parser[section]:
                if k.startswith("{}_".format(ret['auth'])):
                    ret[k] = self.parser[section][k]
        if 'location' in self.parser[section]:
            if os.path.isdir(self.parser[section]['location']):
                ret['location'] = os.path.join(self.parser[section]['location'], '.'+section)
            else:
                ret['location'] = self.parser[section]['location']
        elif section == 'DEFAULT':
            ret['location'] = os.path.expanduser('~/.pycoffer')
        else:
            ret['location'] = '.' + section
        crpt = entry_points(group='cofferfile.coffer', name=name)
        if len(crpt) != 1:
            raise IndexError(f"Problem loading {name} : found {len(crpt)} matches")
        ret['class'] = next(iter(crpt)).load()
        return ret

    @classmethod
    def generate(self, coffer_name=None, type=None, location=None, auth='file', backup=None, filename=None):
        """Return a coffer configuration as a list of lines"""
        if coffer_name is None:
            raise ValueError("You need to provide a coffer_name")
        # are we called from the class or from instance
        if hasattr(self, 'parser'):
            # From instance, we can use parser
            defaults = self._get_defaults(self.parser)
        else:
            # From class ... if we have filename, we could load defaults
            if filename is None:
                parser = {}
            else:
                with open(filename, 'r', encoding='utf-8-sig') as f:
                    parser = self._imp_yaml.safe_load(f)
            defaults = self._get_defaults(parser)

        if type is None:
            if 'type' in defaults:
                type = defaults['type']
            else:
                raise ValueError("You need to provide a type")
        crpt = entry_points(group='cofferfile.coffer', name=type)
        if len(crpt) != 1:
            raise IndexError(f"Problem loading {type} : found {len(crpt)} matches")
        cls = next(iter(crpt)).load()
        ret = {coffer_name : {}}
        ret[coffer_name]['name'] = coffer_name
        ret[coffer_name]['type'] = type
        ret[coffer_name]['auth'] = auth
        if backup is not None:
            ret[coffer_name]['backup'] = backup
        keys = cls.gen_params()
        for k in keys:
            ret[coffer_name][k] = keys[k]
            # ~ ret.append('%s = %s' % (k, keys[k].decode()))
        if location is not None:
            ret[coffer_name]['location'] = location
        elif 'location' in defaults:
            ret[coffer_name]['location'] = defaults['location']
        return ret
