"""A secure storage

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import atexit
import errno
import hashlib
import io
import json
import logging
import os
import posixpath
import re
import secrets
import shutil
import signal
import stat
import tarfile
import tempfile
import threading
import time
import warnings
from contextlib import contextmanager

try:
    import fcntl
except ImportError:  # pragma: no cover
    # Windows : no orphan detection (see clean_orphans)
    fcntl = None

from typing import NamedTuple

from cofferfile import (
    APPEND,
    CHUNK_SIZE,
    EXCLUSIVE,
    READ,
    WRITE,
    FormatInfo,
    LegacyFormatError,
    _open_cls,
    read_format_info,
)
from filelock import FileLock, Timeout

from . import safepickle
from .plugins import Plugin, PluginNotFoundError

_open = open

log = logging.getLogger( __name__ )

# --------------------------------------------------------------------------
# Names in logs (S5)
# --------------------------------------------------------------------------

# Random for each process : a hash found in a log can't be reversed with a
# dictionary of file names, but the same name has the same mask in a log.
_MASK_KEY = secrets.token_bytes(16)


def mask_name(name):
    """A mask of a name of the coffer, safe to put in a log.

    The names of the files are confidential : never log them in clear.
    The mask is the same for the same name inside one process, so
    a log stays usable to follow a file."""
    digest = hashlib.blake2b(str(name).encode('utf-8', 'surrogatepass'),
        key=_MASK_KEY, digest_size=4).hexdigest()
    return f'#{digest}'


# --------------------------------------------------------------------------
# Names of the members (S3)
# --------------------------------------------------------------------------

_WINDOWS = os.name == 'nt'


_WINDOWS_DEVICES = frozenset(['CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$']
    + [f'{port}{num}' for port in ('COM', 'LPT') for num in '0123456789\u00b9\u00b2\u00b3'])


def _check_windows_path(name):
    """On Windows, refuse a relative posix path which can't be written as it is.

    A ":" is a drive (the path would leave the destination) or an NTFS stream,
    the trailing dots and spaces are silently removed by the system, and some
    names are devices, whatever their extension (writing to "NUL" loses the data)."""
    if _WINDOWS is False:
        return
    for part in name.split('/'):
        if ':' in part or part.endswith(('.', ' ')):
            raise ValueError("Invalid name: can't be written on Windows")
        if part.split('.')[0].rstrip(' ').upper() in _WINDOWS_DEVICES:
            raise ValueError("Invalid name: reserved on Windows")


def _normalize_name(name):
    """Return the canonical name of a member, or raise a ValueError.

    A name is a relative posix path which can't leave the coffer. A leading
    "/" is removed. The name is only a key in the coffer (the files in the
    temporary directory have opaque names) but it is the path used when
    the files are extracted."""
    sname = str(name)
    if _WINDOWS is True:
        # "\\" is a separator there : it can't be a part of a file name
        sname = sname.replace('\\', '/')
    if sname == '':
        raise ValueError("Invalid name: empty")
    if '\x00' in sname:
        raise ValueError("Invalid name: NUL character")
    if sname[0] == '/':
        sname = sname[1:]
    if sname == '' or sname[0] == '/':
        raise ValueError("Invalid name: absolute or empty")
    norm = posixpath.normpath(sname)
    if norm in ('.', '..') or norm.startswith(('../', '/')):
        raise ValueError("Invalid name (outside of coffer)")
    return norm

class InsecureCofferWarning(UserWarning):
    """The coffer type used is for tests only : it must not protect real data.

    Raised (as a warning) when opening a coffer type which does not give the
    guaranties of a real coffer (no encryption, public metadata, ...).
    To silence it in your tests :
    ``warnings.simplefilter('ignore', InsecureCofferWarning)``."""


def _locked_fd(lock):
    """The descriptor held by a locked ``filelock`` lock, or None if this version of filelock doesn't tell.

    It is an internal of filelock : ``tests/test_robustness.py`` fails if a new version hides it."""
    fd = getattr(getattr(lock, '_context', None), 'lock_file_fd', None)
    if fd is None:
        fd = getattr(lock, '_lock_file_fd', None)       # filelock < 3.12
    return fd


def _lock_is_current(lock):
    """True if the lock we hold is on the file which is at the path of the lock.

    The lock file is removed when a coffer is closed : someone who was waiting
    can get the lock of a file which doesn't exist anymore (while another
    process creates a new one and locks it too). Such a lock is worth nothing."""
    if os.name != 'posix':  # pragma: no cover
        return True
    fd = _locked_fd(lock)
    if fd is None:
        return True
    try:
        on_disk = os.stat(lock.lock_file)
    except FileNotFoundError:
        return False
    held = os.fstat(fd)
    return (on_disk.st_dev, on_disk.st_ino) == (held.st_dev, held.st_ino)


def _makedirs_private(path, mode=0o700):
    """Create a directory and its missing parents with the rights 0700 (less if the umask wants it).

    Doesn't touch the rights of the directories which already exist.
    (os.umask is global to the process : not used here.)"""
    path = os.path.abspath(path)
    missing = []
    current = path
    while not os.path.isdir(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:  # pragma: no cover
            break
        current = parent
    for dirname in reversed(missing):
        try:
            os.mkdir(dirname, mode)
        except FileExistsError:
            if not os.path.isdir(dirname):
                raise


def _create_private(path):
    """Open a new file for writing (binary) with the rights 0600, whatever the umask.

    An existing file is truncated and its rights are restricted to 0600."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, 'fchmod'):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, 'wb')
    except BaseException:
        os.close(fd)
        raise


class CofferInfo:
    """A member of a coffer : its name in the coffer and its path in the clear temporary directory.

    The name is the confidential part : it is never put in a ``repr`` (and so
    never in a log). Use :func:`mask_name` to log it."""

    def __init__(self, name, store_path=None, path=None):
        """A representation of the file in tmp.

        :param name: The name in the coffer (a relative path which can't leave the coffer).
        :param store_path: The clear temporary directory of the coffer.
        :param path: The real path of the file in tmp. The files of a coffer
            have opaque names : this is given by the coffer. By default,
            ``store_path/name`` (a standalone info, to give to a coffer).
        """
        self.store_path = store_path
        self.name = _normalize_name(name)
        dirs = self.name.rsplit('/', 1)
        # Virtual : the place of the member if the coffer was extracted in store_path
        if len(dirs) > 1:
            self.subdir = f'{dirs[0]}'
        else:
            self.subdir = None
        if store_path is not None:
            self.dirpath = store_path if self.subdir is None else os.path.join(store_path, self.subdir)
            self.path = path if path is not None else os.path.join(store_path, self.name)
        else:
            self.dirpath = None
            self.path = path

    @property
    def mtime(self):
        """The mtime of the file in tmp"""
        if self.path is not None and os.path.isfile(self.path):
            return os.path.getmtime(self.path)
        return None

    @property
    def atime(self):
        """The atime of the file in tmp"""
        if self.path is not None and os.path.isfile(self.path):
            return os.path.getatime(self.path)
        return None

    @property
    def filesize(self):
        """The size of the file in tmp"""
        if self.path is not None and os.path.isfile(self.path):
            return os.path.getsize(self.path)
        return None

    def __repr__(self):
        """A repr of the member : the name is masked (it must never be logged in clear)"""
        return '<CofferInfo ' + mask_name(self.name) + ' ' + hex(id(self)) + '>'


# --------------------------------------------------------------------------
# The clear temporary directory (S1)
# --------------------------------------------------------------------------

CLEAR_DIR_PREFIX = '.coff_'
"""Prefix of the clear temporary directories. Followed by the pid of the
process and a random part (``.coff_<pid>_<random>``)."""

TEMP_DIR_ENV = 'PYCOFFER_TMPDIR'
"""Environment variable to choose the base of the clear temporary directories
(a coffer bigger than the RAM available for tmpfs for example)."""

_CLEAR_DIR_RE = re.compile(r'^' + re.escape(CLEAR_DIR_PREFIX) + r'(\d+)_[a-z0-9_]+$')


def _usable_dir(path):
    """True if path is a directory where we can create a private directory"""
    return bool(path) and os.path.isdir(path) and os.access(path, os.W_OK | os.X_OK)


def default_temp_dir():
    """The base directory of the clear temporary directories.

    In this order : the environment variable ``PYCOFFER_TMPDIR``, a directory
    in RAM (``$XDG_RUNTIME_DIR`` : private to the user, or ``/dev/shm``) : the
    clear data never touch a disk, and disappear when the machine stops (power
    loss), then the default temporary directory of the system.

    A directory in RAM is limited : if it is too small for your coffer, give
    ``temp_dir`` to the coffer or set ``PYCOFFER_TMPDIR``."""
    env = os.environ.get(TEMP_DIR_ENV)
    if env:
        if not _usable_dir(env):
            raise OSError(f"{TEMP_DIR_ENV} is not a usable directory")
        return env
    if os.name == 'posix':
        xdg = os.environ.get('XDG_RUNTIME_DIR')
        if _usable_dir(xdg):
            st = os.stat(xdg)
            # Ours and private only
            if st.st_uid == os.getuid() and not st.st_mode & 0o077:
                return xdg
        if _usable_dir('/dev/shm'):
            return '/dev/shm'
    return tempfile.gettempdir()


def _lock_dir(path):
    """Hold a lock on the directory while we use it : it tells the cleaner that
    the directory is not an orphan. The kernel drops the lock when the process
    dies, whatever the way (kill -9, power loss...), and it works across pid
    namespaces (containers) and pid reuse.

    :returns: the file descriptor holding the lock (None where it's not available)."""
    if fcntl is None:  # pragma: no cover
        return None
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _make_clear_dir(base):
    """Create a private (0700) and locked directory in base.

    :returns: (path, fd)"""
    for _ in range(10):
        path = tempfile.mkdtemp(prefix=f'{CLEAR_DIR_PREFIX}{os.getpid()}_', dir=base)
        try:
            return path, _lock_dir(path)
        except OSError:
            # A cleaner was faster than us (it removes only what it locked) : try again
            shutil.rmtree(path, ignore_errors=True)
    raise OSError("Can't create the temporary directory")  # pragma: no cover


def clean_orphans(base=None):
    """Remove the clear directories left by processes which are dead (kill -9, crash...).

    Called each time a coffer is opened. Only the directories created by
    this module (``.coff_<pid>_<random>``), owned by the user, and not locked
    by a living process are removed. Nothing is done where ``fcntl`` is not
    available (Windows).

    :param base: The directory to clean. By default, :func:`default_temp_dir`.
    :returns: The number of directories removed.
    """
    if fcntl is None:  # pragma: no cover
        return 0
    if base is None:
        base = default_temp_dir()
    removed = 0
    uid = os.getuid()
    try:
        entries = list(os.scandir(base))
    except OSError:
        return 0
    for entry in entries:
        if _CLEAR_DIR_RE.match(entry.name) is None:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                continue
            fd = os.open(entry.path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0))
        except OSError:
            continue
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                # Held by a living process
                continue
            shutil.rmtree(entry.path, ignore_errors=True)
            removed += 1
            log.debug("Orphan clear directory removed")
        finally:
            os.close(fd)
    return removed


# The clear directories of this process : wiped at exit and on SIGTERM/SIGHUP.
# {path: pid}. The pid protects the parent of a fork from the atexit of its child.
_open_dirs = {}
_open_dirs_lock = threading.Lock()
_handled_signals = set()


def _wipe_open_dirs():
    """Remove all the clear directories of this process (atexit, signals).

    No lock here (it can be called by a signal handler)."""
    pid = os.getpid()
    for path, owner in list(_open_dirs.items()):
        if owner == pid:
            shutil.rmtree(path, ignore_errors=True)


atexit.register(_wipe_open_dirs)


def _on_signal(signum, frame):
    """Wipe the clear data, then die as the signal wanted"""
    _wipe_open_dirs()
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def _install_signal_handlers():
    """Wipe the clear data on SIGTERM and SIGHUP.

    Only from the main thread, and only if the application didn't install its
    own handler (the default one kills the process without any cleanup).
    SIGINT is not touched : it raises KeyboardInterrupt, which is handled."""
    if threading.current_thread() is not threading.main_thread():
        return
    for name in ('SIGTERM', 'SIGHUP'):
        sig = getattr(signal, name, None)
        if sig is None or sig in _handled_signals:
            continue
        try:
            if signal.getsignal(sig) is signal.SIG_DFL:
                signal.signal(sig, _on_signal)
        except (ValueError, OSError):  # pragma: no cover
            continue
        _handled_signals.add(sig)



class UpgradeReport(NamedTuple):
    """What :meth:`Coffer.upgrade` did"""

    container_was_legacy: object
    """True if the coffer file was in the legacy format, False if not, None if it can't be known
    (a coffer without an authenticated container, or a file object)"""
    members: int
    """Number of files in the coffer"""
    members_rewritten: int
    """Number of files which were in the legacy format and have been encrypted again"""


__all__ = ['Coffer', 'CofferInfo', 'FormatInfo', 'LegacyFormatError', 'UpgradeReport',
    'clean_orphans', 'default_temp_dir', 'mask_name', 'read_format_info']


class Coffer:
    """A secure storage.

    The files are extracted in a private temporary directory while the coffer
    is open, and written back in the (encrypted) archive when it is closed.
    """

    filename = None

    insecure_warning = None
    """If not None, the text of the warning (:class:`InsecureCofferWarning`)
    emitted each time a coffer of this type is opened. Used by the coffer types
    which are for tests only (not for real-world data)."""

    def __init__(self, filename=None, mode=None, fileobj=None,
            auto_flush=True, backup=None,
            secure_open=None, secure_params=None,
            container_class=None, container_params=None,
            lock_timeout=1, lock_type='rw', temp_dir=None,
            commit_on_error=False, allow_legacy=False, **kwargs):
        """Constructor for the Coffer class.

        At least one of fileobj and filename must be given a
        non-trivial value.

        The new class instance is based on fileobj, which can be a regular
        file, an io.BytesIO object, or any other object which simulates a file.
        It defaults to None, in which case filename is opened to provide
        a file object.

        When fileobj is not None, the filename argument is only used to be
        included in the gzip file header, which may include the original
        filename of the uncompressed file.  It defaults to the filename of
        fileobj, if discernible; otherwise, it defaults to the empty string,
        and in this case the original filename is not included in the header.

        The mode argument can be any of 'r', 'rb', 'a', 'ab', 'w', 'wb', 'x', or
        'xb' depending on whether the file will be read or written.  The default
        is the mode of fileobj if discernible; otherwise, the default is 'rb'.
        A mode of 'r' is equivalent to one of 'rb', and similarly for 'w' and
        'wb', 'a' and 'ab', and 'x' and 'xb'.

        The container_class and container_params allows to choose the container
        and the params.

        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        Files are stored in clear mode when opening archive (in a directory in /tmp).
        You can give a "secure_open" command (and secure_params) to avoid that.

        Everytime data are written in archive, it is flushed to file : this means
        that the archive is compressed and encrypted. You can change this with auto_flush.
        Data will be flushed only on close.

        This store is thread safe, this allows you to flush from a timer for example.

        If you want to backup archive before flushing it, pass the extension to this parameter.

        The store is locked by a filelock with a default lock_timeout.
        By default, file is locked for read and and write access, that mean only one access.
        The lock is creating when opening coffer and release when closing.
        In write mode, this is the same, except that this happen only in write mode.
        No lock in read mode.

        The clear files are in a private directory of ``temp_dir``. By default
        this is in RAM (see :func:`default_temp_dir`). The names of the files in
        this directory are opaque (random) : names are only in the memory of the
        process. The sizes of the files are still visible. If the process dies
        without cleaning (kill -9, power loss), the directory is removed the next
        time a coffer is opened in the same ``temp_dir`` (see :func:`clean_orphans`).

        By default, if an exception is raised inside the ``with`` block, the changes
        which are not yet written in the coffer file are **discarded** : the coffer
        is closed without being written (``commit_on_error=False``).
        Changes already written are NOT rolled back : with ``auto_flush=True``
        (the default of CofferBank) each change is written when it's made,
        and ``flush()`` writes all. Give ``commit_on_error=True`` to write
        the coffer even if the block fails (the old behavior).
        Calling ``close()`` yourself always writes.

        Coffers written by an old version use the legacy chunk format : nothing
        protects them against a chunk which is removed or reordered (the file is
        silently truncated). They are refused (``LegacyFormatError``) unless
        ``allow_legacy=True`` : open them like this once and call :meth:`upgrade`
        (or ``pycoffer upgrade``) to rewrite them in the current format.
        A coffer which only uses the current format is not affected.
        """
        if self.insecure_warning is not None:
            warnings.warn(self.insecure_warning, InsecureCofferWarning, stacklevel=3)
        if container_class is None:
            raise ValueError(f"Invalid container class: {container_class!r}")
        if container_params is None:
            raise ValueError(f"Invalid container params: {container_params!r}")
        if mode is None or ('t' in mode or 'U' in mode):
            raise ValueError(f"Invalid mode: {mode!r}")
        if mode and 'b' not in mode:
            mode += 'b'
        if mode.startswith('r'):
            self.mode = READ
        elif mode.startswith('w'):
            self.mode = WRITE
        elif mode.startswith('a'):
            self.mode = APPEND
        elif mode.startswith('x'):
            self.mode = EXCLUSIVE
        else:
            raise ValueError(f"Invalid mode: {mode!r}")
        self.container_class = container_class
        self.container_params = container_params
        self.kwargs = kwargs
        self.lock_timeout = lock_timeout
        self.lock_type = lock_type
        if fileobj is not None:
            self.filename = fileobj.name
            self.fileobj = fileobj
        else:
            self.filename = filename
            self.fileobj = None
        if self.filename is None:
            raise ValueError(f"Invalid filename: {filename!r}")
        self.backup = backup
        self.auto_flush = auto_flush
        self._lockfile = FileLock(self.filename + '.lock', timeout=self.lock_timeout)
        self._lock = threading.Lock()
        self.secure_open = _open
        self.secure_params = secure_params
        if secure_open is not None:
            self.secure_open = secure_open
        if self.secure_params is None:
            self.secure_params = {}
        self.dirpath = None
        self.dirctime = None
        self.dirmtime = None
        self.temp_dir = temp_dir
        self.commit_on_error = commit_on_error
        self.allow_legacy = allow_legacy is True
        # name of the member -> opaque name of its file in the clear directory
        self._names = {}
        # directory of a member -> number of members below (to refuse a file named as a directory)
        self._dirs = {}
        self._dirfd = None
        self._owner_pid = None

    def __repr__(self):
        """A repr of the store"""
        s = repr(self.filename)
        return '<Coffer ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    def _flock_acquire(self):
        """Acquire the file lock depending of lock type"""
        if self.lock_type == 'w' and self.mode == READ:
            return
        # The lock file is removed when a coffer is closed : if what we locked
        # is not the file of the path anymore, someone else may lock another
        # one at the same time. Try again, on the new file.
        for _ in range(100):
            self._lockfile.acquire()
            if _lock_is_current(self._lockfile) is True:
                return
            self._lockfile.release()
        raise Timeout(self._lockfile.lock_file)  # pragma: no cover

    def _flock_release(self):
        """Release the file lock"""
        if self.lock_type == 'w':
            if self.mode != READ:
                self._lockfile.release()
        else:
            self._lockfile.release()

    def _secure_kwargs(self, mode):
        """The parameters of secure_open for this mode.

        Compression options (ie CParameter) are only valid to write : recent
        pyzstd refuses them when reading."""
        params = dict(self.secure_params)
        if 'r' in mode and '+' not in mode:
            params.pop('level_or_option', None)
        return params

    def _flock_release_safe(self):
        """Release the file lock (if held) and remove the lock file"""
        if self.lock_type == 'w' and self.mode == READ:
            # No lock taken : the lock file belongs to someone else
            return
        lock_file = self._lockfile.lock_file
        if self._lockfile.is_locked is not True:
            # We don't hold it : the lock file belongs to someone else
            return
        if os.name == 'posix':
            # Remove the file BEFORE releasing the lock : the processes which are
            # waiting get the lock of a removed file and notice it (see _flock_acquire).
            # Removed after the release, a new process could lock a new file while
            # one of them locks the old one : two holders.
            try:
                os.remove(lock_file)
            except OSError:  # pragma: no cover
                pass
        try:
            self._flock_release()
        except Exception:  # pragma: no cover
            log.debug("Can't release lock", exc_info=True)
        if os.name != 'posix' and os.path.isfile(lock_file) is True:  # pragma: no cover
            # Windows can't remove a file which is open
            try:
                os.remove(lock_file)
            except OSError:
                pass

    @classmethod
    def gen_params(cls):
        """Generate params for a new store : keys, ... as a dict"""
        return {}

    def _check_not_closed(self):
        """Check if the store is closed"""
        if self.closed:
            raise io.UnsupportedOperation("I/O operation on closed file")

    def _check_can_write(self):
        """Check we can write in store"""
        if self.closed:
            raise io.UnsupportedOperation("I/O operation on closed file")
        if not self.writable:
            raise io.UnsupportedOperation("File not open for writing")

    def _check_can_read(self):
        """Check we can read in store"""
        if self.closed:
            raise io.UnsupportedOperation("I/O operation on closed file")
        if not self.readable:
            raise io.UnsupportedOperation("File not open for reading")

    def __enter__(self):
        """Enter context manager"""
        return self.open()

    def __exit__(self, type, value, traceback):
        """Exit context manager.

        If the block raised an exception, the coffer is closed without writing
        what was not yet written (unless ``commit_on_error``)."""
        self.close(commit=(type is None or self.commit_on_error is True))

    def crypt_open(self, filename, mode='r', **kwargs):
        """Return an encrypting open function, to encrypt external files for example.
        Use keys of the coffer."""
        raise NotImplementedError

    def open(self):
        """Open the store with a lock"""
        file_exists = os.path.isfile(self.filename)
        if file_exists:
            if self.mode == EXCLUSIVE:
                raise FileExistsError(f'File already exists {self.filename}')
        else:
            if self.mode == READ:
                raise FileNotFoundError(f'File not found {self.filename}')
        if self.dirpath is not None:
            raise io.UnsupportedOperation("Coffer already open")
        dirpath = None
        acquired = False
        try:
            self._flock_acquire()
            acquired = True
            base = self.temp_dir if self.temp_dir is not None else default_temp_dir()
            # Clear data left by a process which died
            clean_orphans(base)
            dirpath, self._dirfd = _make_clear_dir(base)
            with _open_dirs_lock:
                _open_dirs[dirpath] = os.getpid()
            _install_signal_handlers()
            self._names = {}
            self._dirs = {}
            if file_exists and self.mode != WRITE:
                self._extract_container(dirpath)
        except BaseException:
            # Wrong key, corrupted file, lock timeout, ... : don't leave
            # clear data in tmp nor a lock behind us
            if dirpath is not None:
                shutil.rmtree(dirpath, ignore_errors=True)
                with _open_dirs_lock:
                    _open_dirs.pop(dirpath, None)
            if self._dirfd is not None:
                os.close(self._dirfd)
                self._dirfd = None
            self._names = {}
            self._dirs = {}
            if acquired:
                # Never touch the lock of someone else (timeout)
                self._flock_release_safe()
            raise
        self.dirpath = dirpath
        self._owner_pid = os.getpid()
        self.dirctime = self.dirmtime = time.time_ns()
        return self

    chunked_container = False
    """True if the coffer file is made of authenticated chunks (it can be in the legacy format)"""
    chunked_members = False
    """True if each member is a file of encrypted chunks (it can be in the legacy format)"""

    def upgrade(self, dry_run=False):
        """Rewrite the coffer in the current format (see ``allow_legacy``).

        The coffer must be opened for writing, with ``allow_legacy=True``.
        Each file which is in the legacy format is encrypted again (its dates
        are kept). The coffer file is written once, when the coffer is closed
        (or flushed) : atomically, in the current format, and the backup of the
        legacy file is made if wanted. There is no way back to the legacy format.
        Don't flush before upgrading, a backup keeps only the last version.

        :param dry_run: Only look : nothing is changed or written (the coffer can be
            opened for reading) and ``members_rewritten`` is the number of files to rewrite.
        :returns: an :class:`UpgradeReport`"""
        with self._lock:
            if dry_run is not True:
                self._check_can_write()
            else:
                self._check_can_read()
            if self.allow_legacy is not True:
                raise ValueError("The coffer must be opened with allow_legacy=True to be upgraded")
            container_legacy = None
            if self.chunked_container is True and self.fileobj is None and os.path.isfile(self.filename):
                container_legacy = read_format_info(self.filename).has_legacy
            members = self.getmembers()
            rewritten = 0
            if self.chunked_members is True:
                for member in members:
                    if read_format_info(member.path).has_legacy is True:
                        if dry_run is not True:
                            self._reencrypt(member.path)
                        rewritten += 1
            if dry_run is not True:
                self._stamp()
            return UpgradeReport(container_legacy, len(members), rewritten)

    def _reencrypt(self, path):
        """Encrypt a member again (in the current format), and keep its dates"""
        mtime = os.path.getmtime(path)
        atime = os.path.getatime(path)
        tmp = path + '.up'
        try:
            with self.secure_open(path, mode='rb', **self._secure_kwargs('rb')) as src, \
                    self.secure_open(tmp, mode='wb', **self._secure_kwargs('wb')) as dst:
                shutil.copyfileobj(src, dst, CHUNK_SIZE)
            os.utime(tmp, (atime, mtime))
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def _new_opaque(self):
        """A new opaque name for a file in the clear directory"""
        return secrets.token_hex(16)

    def _extract_container(self, dirpath):
        """Extract the members of the coffer file in the clear directory.

        If the clear directory disappears while we extract (something outside
        of this process removed it : a cleaner of a shared tmpfs, ...), it is
        rebuilt, locked again, and the extraction starts from the beginning :
        the members extracted before were lost with the directory."""
        try:
            with self.container_class(self.filename, mode='rb', fileobj=self.fileobj,
                **self.container_params,
            ) as tff:
                self._load_container(dirpath, tff)
        except FileNotFoundError:
            if os.path.isdir(dirpath) or self.fileobj is not None:
                # The coffer file itself vanished, or the container can't be
                # read again from the start : don't try to rebuild
                raise
            log.warning("The clear directory %s was removed while opening, rebuilding it", dirpath)
            self._rebuild_clear_dir(dirpath)
            self._names = {}
            self._dirs = {}
            with self.container_class(self.filename, mode='rb', fileobj=self.fileobj,
                **self.container_params,
            ) as tff:
                self._load_container(dirpath, tff)

    def _rebuild_clear_dir(self, dirpath):
        """Rebuild the clear directory (it was removed while the coffer was
        open) and lock it again : the lock went away with the directory."""
        if self._dirfd is not None:
            os.close(self._dirfd)
            self._dirfd = None
        for _ in range(10):
            os.makedirs(dirpath, mode=0o700, exist_ok=True)
            try:
                self._dirfd = _lock_dir(dirpath)
                return
            except OSError:
                # A cleaner was faster than us (it removes only what it locked) : try again
                shutil.rmtree(dirpath, ignore_errors=True)
        raise OSError(f"Can't rebuild the temporary directory {dirpath}")  # pragma: no cover

    def _load_container(self, dirpath, tff):
        """Extract the members of the container in the clear directory, with opaque names.

        Only regular files are accepted (a hostile coffer could contain links or
        devices) : the mode, owner, ... of the members are ignored. The names
        are only keys here : the files can't be written outside of dirpath."""
        for member in tff:
            if member.isdir():
                continue
            if not member.isreg():
                raise tarfile.TarError("Unsupported member type in coffer (only files are allowed)")
            name = _normalize_name(member.name)
            self._check_tree(name)
            if name in self._names:
                # The last one wins, as when extracting a tar
                os.remove(os.path.join(dirpath, self._names[name]))
                self._unregister(name)
            opaque = self._new_opaque()
            path = os.path.join(dirpath, opaque)
            src = tff.extractfile(member)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as dst:
                shutil.copyfileobj(src, dst, CHUNK_SIZE)
            try:
                os.utime(path, (member.mtime, member.mtime))
            except (OverflowError, OSError, ValueError):
                pass
            self._names[name] = opaque
            self._add_dirs(name)

    def _write_container(self, filename, fileobj):
        """Write all the members in a new container"""
        with self.container_class(filename, mode='wb', fileobj=fileobj,
            **self.container_params,
        ) as tff:
            for member in self.getmembers():
                tff.add(member.path, arcname=member.name)

    @staticmethod
    def _fsync_path(path, directory=False):
        """Flush a file (or a directory) to the disk"""
        if directory is True and os.name == 'nt':
            # Windows can't os.open a directory : the fsync of the file
            # itself plus the atomic os.replace are the guarantee there
            return
        flags = os.O_RDONLY
        if directory:
            flags |= getattr(os, 'O_DIRECTORY', 0)
        elif os.name == 'nt':
            # Windows fsync needs a writable file descriptor : opening
            # the file read-only fails with EBADF
            flags = os.O_RDWR | getattr(os, 'O_BINARY', 0)
        fd = os.open(path, flags)
        try:
            os.fsync(fd)
        except OSError:  # pragma: no cover
            # Some filesystems don't allow fsync on a directory
            if directory is False:
                raise
        finally:
            os.close(fd)

    def _write_store(self):
        """Write the store in filename.

        The container is written in a new file (mode 600, same directory)
        which replaces the coffer only when it is completely written and
        flushed to the disk : a crash, a full disk or an exception while
        writing never destroys the previous version of the coffer.
        """
        self._check_can_write()
        if self.fileobj is not None:
            # A file object can't be replaced : write in it
            self._write_container(self.filename, self.fileobj)
            self.dirctime = self.dirmtime = time.time_ns()
            return

        dirname = os.path.dirname(os.path.abspath(self.filename))
        fd, tmpname = tempfile.mkstemp(dir=dirname, prefix=f'.{os.path.basename(self.filename)}.', suffix='.tmp')
        os.close(fd)
        try:
            self._write_container(tmpname, None)
            self._fsync_path(tmpname)
            if os.path.isfile(self.filename) is True:
                # Same rights as the previous version
                shutil.copymode(self.filename, tmpname)
                if self.backup is not None:
                    backup = self.filename + self.backup
                    if os.path.isfile(backup) is True:
                        os.remove(backup)
                    try:
                        os.link(self.filename, backup)
                    except OSError:  # pragma: no cover
                        shutil.copy2(self.filename, backup)
            os.replace(tmpname, self.filename)
        except BaseException:
            if os.path.exists(tmpname):
                os.remove(tmpname)
            raise
        self._fsync_path(dirname, directory=True)
        self.dirctime = self.dirmtime = time.time_ns()

    def getmembers(self):
        """Get members or the store (sorted by name)"""
        self._check_not_closed()
        members = []
        for name in sorted(self._names):
            info = CofferInfo(name, store_path=self.dirpath, path=os.path.join(self.dirpath, self._names[name]))
            if os.path.isfile(info.path):
                members.append(info)
        # Never log the names
        log.debug("Get members : %d", len(members))

        return members

    # ----------------------------------------------------------------------
    # The index of the names : the files in the clear directory are opaque
    # ----------------------------------------------------------------------

    def _info(self, arcname):
        """The :class:`CofferInfo` of a member, from its name or from another info.

        Its path is the opaque path of the file in the clear directory. If the
        member doesn't exist, this is the path where it would be created
        (the member exists only when :meth:`_register` is called).

        The path of an info given by the caller is never used : it doesn't
        know the opaque names, and it must not be trusted."""
        self._check_not_closed()
        name = _normalize_name(arcname.name if isinstance(arcname, CofferInfo) else arcname)
        opaque = self._names.get(name)
        if opaque is None:
            opaque = self._new_opaque()
        return CofferInfo(name, store_path=self.dirpath, path=os.path.join(self.dirpath, opaque))

    def _exists(self, finfo):
        """True if the member exists in the coffer"""
        return finfo.name in self._names and os.path.isfile(finfo.path)

    def _check_tree(self, name):
        """A file can't have the name of a directory, nor be in a file"""
        if name in self._names:
            return
        if name in self._dirs:
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR))
        parts = name.split('/')
        for i in range(1, len(parts)):
            if '/'.join(parts[:i]) in self._names:
                raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR))

    def _add_dirs(self, name):
        parts = name.split('/')
        for i in range(1, len(parts)):
            d = '/'.join(parts[:i])
            self._dirs[d] = self._dirs.get(d, 0) + 1

    def _register(self, finfo):
        """The file of finfo exists (it has been created) : the member is in the coffer"""
        if finfo.name not in self._names:
            self._names[finfo.name] = os.path.basename(finfo.path)
            self._add_dirs(finfo.name)

    def _unregister(self, name):
        """The member is not in the coffer anymore"""
        if self._names.pop(name, None) is None:
            return
        parts = name.split('/')
        for i in range(1, len(parts)):
            d = '/'.join(parts[:i])
            n = self._dirs.get(d, 0) - 1
            if n > 0:
                self._dirs[d] = n
            else:
                self._dirs.pop(d, None)

    def _copy_in(self, source, finfo):
        """Copy the external file source in the coffer (without lock and flush)"""
        self._check_can_write()
        self._check_tree(finfo.name)
        mtime = os.path.getmtime(source)
        atime = os.path.getatime(source)
        with _open(source, 'rb') as ff, self.secure_open(finfo.path, mode='wb', **self._secure_kwargs('wb')) as sf:
            self._register(finfo)
            sf.write(ff.read())
        os.utime(finfo.path, (atime, mtime))

    def close(self, commit=True):
        """Close the store. If file is open for writing, the store is rewriting.

        :param commit: If False, the coffer file is not written : what was not
            yet written (or flushed) is lost. Used when leaving a ``with`` block by an exception."""
        if self.dirpath is None:
            # Already closed : like files, close is idempotent
            return
        if self._owner_pid != os.getpid():
            # We are a forked child : the clear directory, the lock and the
            # coffer belong to the parent. Forget them without touching anything.
            if self._dirfd is not None:
                os.close(self._dirfd)
                self._dirfd = None
            self.dirpath = None
            self.dirctime = None
            self.dirmtime = None
            self._names = {}
            self._dirs = {}
            return
        try:
            if commit is True and self.writable:
                with self._lock:
                    self._write_store()
        finally:
            # Whatever happens (ie a full disk when writing), the clear
            # directory is removed and the lock released
            shutil.rmtree(self.dirpath, ignore_errors=True)
            with _open_dirs_lock:
                _open_dirs.pop(self.dirpath, None)
            if self._dirfd is not None:
                os.close(self._dirfd)
                self._dirfd = None
            self.dirpath = None
            self.dirctime = None
            self.dirmtime = None
            self._names = {}
            self._dirs = {}
            self._flock_release_safe()

    def flush(self, force=True):
        """Flush data to store if needed. Unless force is True """
        with self._lock:
            self._flush(force=force)

    def _flush(self, force=True):
        """Flush data to store if needed. Unless force is True """
        if force is False and self.modified is False:
            return
        self._write_store()

    @contextmanager
    def file(self, arcname=None, mode='rb', encoding=None):
        """Return a file descriptor on arcname"""
        fffile = None
        with self._lock:
            finfo = self._info(arcname)
            writing = mode.startswith(('w', 'a', 'x'))
            exists = self._exists(finfo)
            if writing:
                if exists is True and mode.startswith('x'):
                    raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST))
                self._check_tree(finfo.name)
            elif exists is False:
                raise FileNotFoundError(errno.ENOENT, 'No such file in coffer')
            try:
                fffile = ffile = self.secure_open(finfo.path, mode=mode, encoding=encoding, **self._secure_kwargs(mode))
                if writing:
                    self._register(finfo)
                yield ffile
                ffile.close()
                ffile = None
                if writing:
                    self._stamp()
            finally:
                if fffile is not None:
                    fffile.close()
                    fffile = None

            if self.auto_flush is True and writing:
                self._flush()

    def add(self, filename, arcname=None, replace=True):
        """Add file/dir in the store. arcname the is dest . If arcname exists, it is replaced by default.
        Otherwise an exception is raised"""
        with self._lock:
            self._check_can_write()
            infos = []
            if os.path.isdir(filename):
                if arcname is None:
                    arcname = os.path.basename(os.path.normpath(filename))
                for root, dirs, files in os.walk(filename):
                    rel = os.path.relpath(root, filename)
                    for fname in files:
                        if rel == '.':
                            aname = os.path.join(arcname, fname)
                        else:
                            aname = os.path.join(arcname, rel, fname)
                        sname = os.path.join(root, fname)
                        infos.append((sname, self._info(aname)))
            else:
                if arcname is None:
                    arcname = os.path.basename(filename)
                infos.append((filename, self._info(arcname)))

            # Never log the names
            log.debug("Add file(s) to coffer : %d", len(infos))

            for fname, finfo in infos:

                file_exists = self._exists(finfo)

                if file_exists is True and replace is False:
                    raise FileExistsError(f'File already exists {self.filename}')

                if file_exists is True:
                    self.delete_raw(arcinfo=finfo)

                self._copy_in(fname, finfo)

            self._stamp()

            if self.auto_flush is True:
                self._flush()

    def extractall(self, path='.', members=None):
        """Extract all files (or only members) to path.

        The files are created with the rights 0600 (and the new directories
        with 0700) : decrypted data are not readable by the other users,
        whatever the umask."""
        with self._lock:
            self._check_can_read()
            if members is None:
                members = self.getmembers()
            else:
                members = [self._info(member) for member in members]
                for member in members:
                    if not self._exists(member):
                        raise FileNotFoundError(errno.ENOENT, 'No such file in coffer')
            # Check everything before writing anything
            for member in members:
                _check_windows_path(member.name)
            _makedirs_private(path)
            for member in members:
                if member.subdir is not None:
                    _makedirs_private(os.path.join(path, member.subdir))

                with self.secure_open(member.path, mode='rb', **self._secure_kwargs('rb')) as fin, \
                        _create_private(os.path.join(path, member.name)) as fout:
                    fout.write(fin.read())

                mtime = os.path.getmtime(member.path)
                atime = os.path.getatime(member.path)
                os.utime(os.path.join(path, member.name), (atime, mtime))

    def extract(self, arcname, path='.'):
        """Extract arcname to path (see :meth:`extractall` for the rights)"""
        self.extractall(path=path, members=[self._info(arcname)])

    def delete_raw(self, arcinfo=None):
        """Delete file in store without lock"""
        self._check_can_write()
        finfo = self._info(arcinfo)
        if not self._exists(finfo):
            raise FileNotFoundError(errno.ENOENT, 'No such file in coffer')
        os.remove(finfo.path)
        self._unregister(finfo.name)
        self._stamp()

    def delete(self, arcname=None):
        """Delete file in store"""
        with self._lock:
            self.delete_raw(arcinfo=arcname)

            if self.auto_flush is True:
                self._flush()

    def append(self, data, arcname=None):
        """Append data to arcname"""
        self._check_can_write()
        with self.file(arcname=arcname, mode='ab') as nf:
            nf.write(data)

    def write(self, data, arcname=None):
        """Write data to arcname"""
        self._check_can_write()
        with self.file(arcname=arcname, mode='wb') as nf:
            nf.write(data)

    def _write(self, data, arcinfo=None):
        """Write data to coffer without lock (used by :meth:`plugin`)"""
        arcinfo = self._info(arcinfo)
        self._check_tree(arcinfo.name)
        with self.secure_open(arcinfo.path, mode='wb', **self._secure_kwargs('wb')) as f:
            self._register(arcinfo)
            f.write(data)

        self._stamp()

    def read(self, arcname=None):
        """Read data from arcname"""
        self._check_can_read()
        with self.file(arcname=arcname, mode='rb') as nf:
            return nf.read()

    def readlines(self, arcname=None, encoding='UTF-8'):
        """Read a list of lines from arcname"""
        self._check_can_read()
        lines = []
        with self.file(arcname=arcname, mode='rt', encoding=encoding) as nf:
            for line in nf:
                lines.append(line.rstrip())
        return lines

    def writelines(self, lines, arcname=None, encoding='UTF-8'):
        """Write a list of lines to arcname"""
        self._check_can_write()
        with self.file(arcname=arcname, mode='wt', encoding=encoding) as nf:
            for line in lines:
                nf.write(line + '\n')

    @property
    def mtime(self):
        """Last modification time read from stream, or None."""
        if os.path.isfile(self.filename) is True:
            return os.path.getmtime(self.filename)
        return None

    def _stamp(self):
        """Mark the coffer as modified (a new dirmtime, strictly after the
        dirctime of the open). The wall clock has a coarse resolution on
        Windows (~15 ms with the python < 3.13 time) : two events in the
        same tick must still mark the coffer as modified."""
        self.dirmtime = max(time.time_ns(), self.dirmtime + 1)

    @property
    def modified(self):
        """Archive has been updated but not flushed."""
        self._check_not_closed()
        return self.dirctime < self.dirmtime

    @property
    def closed(self):
        """True if this file is closed."""
        return self.dirpath is None

    @property
    def readable(self):
        """Return whether the file was opened for reading."""
        self._check_not_closed()
        return self.mode == READ or self.writable

    @property
    def writable(self):
        """Return whether the file was opened for writing."""
        self._check_not_closed()
        return self.mode == WRITE or self.mode == APPEND \
            or self.mode == EXCLUSIVE

    def pickle_dump(self, data, arcname=None):
        """Dump pickle to coffer.

        The standard ``pickle`` is used (not ``dill``) : what is dumped can
        be loaded back by :meth:`pickle_load`, as long as it only contains
        builtin types, ``datetime``, ``OrderedDict``, ``Decimal`` and the
        classes given in ``allowed`` when loading."""
        with self._lock:
            self._pickle_dump(data, arcinfo=self._info(arcname))

    def _pickle_dump(self, data, arcinfo=None):
        """Dump pickle to coffer without lock"""
        arcinfo = self._info(arcinfo)
        self._check_tree(arcinfo.name)
        with self.secure_open(arcinfo.path, mode='wb', **self._secure_kwargs('wb')) as f:
            self._register(arcinfo)
            safepickle.dump(data, f)

        self._stamp()

    def pickle_load(self, arcname=None, allowed=()):
        """Load pickle from coffer.

        The loading is restricted (see :mod:`pycoffer.safepickle`) : a pickle
        can't run code. Only builtin types, ``datetime``, ``OrderedDict`` and
        ``Decimal`` can be loaded, plus the classes given in ``allowed``.
        Anything else raises a :class:`pycoffer.safepickle.UnsafePickleError`.

        :param arcname: The name in the coffer.
        :param allowed: A list of classes which can be loaded (your own data classes).
        """
        with self._lock:
            return self._pickle_load(arcinfo=self._info(arcname), allowed=allowed)

    def _pickle_load(self, arcinfo=None, allowed=()):
        """Load pickle from coffer without lock"""
        arcinfo = self._info(arcinfo)
        if self._exists(arcinfo) is False:
            return None
        with self.secure_open(arcinfo.path, mode='rb', **self._secure_kwargs('rb')) as f:
            return safepickle.load(f, allowed=allowed)

    @contextmanager
    def plugin(self, name=None, group='cofferfile.plugin'):
        """Return a plugin.

        The plugin is found by its name in the entry points of ``group``.
        It must be a subclass of :class:`pycoffer.plugins.Plugin` with a known
        category, otherwise a :class:`pycoffer.plugins.PluginError` is raised.
        """
        plgcls = Plugin.collect(name=name, group=group)
        if len(plgcls) != 1:
            raise PluginNotFoundError(f"Problem loading {name} : found {len(plgcls)} matches")
        plgcls = plgcls[0]
        Plugin.check(plgcls, name=name)
        plg = plgcls()

        if plg.category == 'coffer':
            # These plugins have total control on coffer and locks
            plg.coffer_file = self

            yield plg

            if plg.modified is True and self.auto_flush is True:
                self._flush()

        elif plg.category == 'file':
            with self._lock:
                # These plugins have access to a pickle storage, restricted to
                # the classes they declare (a coffer can be hostile)
                finfo = self._info(plg.arcname)
                if self._exists(finfo) is True:
                    plg.store_load(self._pickle_load(finfo, allowed=plg.store_allowed()))

                yield plg

                if plg.modified is True:
                    self._pickle_dump(plg.store_dump(), finfo)
                    manifest = plg.manifest_data()
                    if manifest is not None:
                        self._write(json.dumps(manifest, ensure_ascii=False, indent=2,
                            sort_keys=True, default=str).encode('utf-8'),
                            arcinfo=self._info(plg.arcname + '.json'))
                    if self.auto_flush is True:
                        self._flush()

        elif plg.category == 'other':
            with self._lock:
                plg.crypt_open = self.crypt_open

                yield plg

        elif plg.category == 'auth':
            with self._lock:

                yield plg

    @classmethod
    def derive(cls, config):
        """Derive a config"""
        raise NotImplementedError()

def open(filename, mode="rb", secret_key=None,
        chunk_size=CHUNK_SIZE,
        auto_flush=True, backup=None,
        secure_open=None, secure_params=None,
        container_class=None, container_params=None,
        **kwargs):
    """Open a Coffer file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    """
    return _open_cls(filename, mode=mode,
        chunk_size=chunk_size,
        coffer_cls = Coffer,
        auto_flush=auto_flush, backup=backup,
        secure_open=secure_open, secure_params=secure_params,
        container_class=container_class, container_params=container_params,
        **kwargs)
