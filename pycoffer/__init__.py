"""A secure storage

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import io
import logging
import os
import shutil
import tempfile
import threading
import time
import warnings
from contextlib import contextmanager

from cofferfile import APPEND, CHUNK_SIZE, EXCLUSIVE, READ, WRITE, _open_cls
from filelock import FileLock

from . import safepickle
from .plugins import Plugin, PluginNotFoundError

_open = open

log = logging.getLogger( __name__ )

class InsecureCofferWarning(UserWarning):
    """The coffer type used is for tests only : it must not protect real data.

    Raised (as a warning) when opening a coffer type which does not give the
    guaranties of a real coffer (no encryption, public metadata, ...).
    To silence it in your tests :
    ``warnings.simplefilter('ignore', InsecureCofferWarning)``."""


class CofferInfo:
    """A member of a coffer : its name in the coffer and its path in the clear temporary directory."""

    def __init__(self, name, store_path=None):
        """A representation of the file in tmp"""
        self.store_path = store_path
        sname = str(name)
        if sname == '':
            raise ValueError("Invalid name: empty")
        if sname[0] == '/':
            self.name = sname[1:]
        else:
            self.name = sname
        if self.name == '':
            raise ValueError(f"Invalid name: {sname!r}")
        if store_path is not None:
            # Never escape the (clear) directory of the coffer
            root = os.path.realpath(store_path)
            target = os.path.realpath(os.path.join(store_path, self.name))
            if os.path.commonpath([root, target]) != root or target == root:
                raise ValueError(f"Invalid name (outside of coffer): {sname!r}")
        dirs = self.name.rsplit('/', 1)
        if len(dirs) > 1 :
            self.subdir = f'{dirs[0]}'
            self.dirpath = os.path.join(self.store_path, self.subdir)
        else:
            self.subdir = None
            self.dirpath = self.store_path
        self.path = os.path.join(self.store_path, f'{self.name}')

    @property
    def mtime(self):
        """The mtime of the file in tmp"""
        if os.path.isfile(self.path):
            return os.path.getmtime(self.path)
        return None

    @property
    def atime(self):
        """The atime of the file in tmp"""
        if os.path.isfile(self.path):
            return os.path.getatime(self.path)
        return None

    @property
    def filesize(self):
        """The size of the file in tmp"""
        if os.path.isfile(self.path):
            return os.path.getsize(self.path)
        return None

    def __repr__(self):
        """A repr of the member (name only)"""
        s = repr(self.name)
        return '<CofferInfo ' + s[1:-1] + ' ' + hex(id(self)) + '>'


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
            lock_timeout=1, lock_type='rw', temp_dir=None, **kwargs):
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

    def __repr__(self):
        """A repr of the store"""
        s = repr(self.filename)
        return '<Coffer ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    def _flock_acquire(self):
        """Acquire the file lock depending of lock type"""
        if self.lock_type == 'w':
            if self.mode != READ:
                self._lockfile.acquire()
        else:
            self._lockfile.acquire()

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
        try:
            self._flock_release()
        except Exception:  # pragma: no cover
            log.debug("Can't release lock", exc_info=True)
        if os.path.isfile(self._lockfile.lock_file) is True:
            try:
                os.remove(self._lockfile.lock_file)
            except OSError:  # pragma: no cover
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
        """Exit context manager"""
        self.close()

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
            dirpath = tempfile.mkdtemp(prefix=".coff_", dir=self.temp_dir)
            if file_exists and self.mode != WRITE:
                # The containers of cofferfile/aesfile/naclfile/... use the
                # safe 'data' extraction filter by default
                with self.container_class(self.filename, mode='rb', fileobj=self.fileobj,
                    **self.container_params,
                ) as tff:
                    tff.extractall(dirpath)
        except BaseException:
            # Wrong key, corrupted file, lock timeout, ... : don't leave
            # clear data in tmp nor a lock behind us
            if dirpath is not None:
                shutil.rmtree(dirpath, ignore_errors=True)
            if acquired:
                # Never touch the lock of someone else (timeout)
                self._flock_release_safe()
            raise
        self.dirpath = dirpath
        self.dirctime = self.dirmtime = time.time_ns()
        return self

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
        fd = os.open(path, os.O_RDONLY | (getattr(os, 'O_DIRECTORY', 0) if directory else 0))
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
        """Get members or the store"""
        members = []
        for root, dirs, files in os.walk(self.dirpath):
            for fname in files:
                aname = os.path.join( root[len(self.dirpath):], fname )
                members.append(CofferInfo(aname, store_path=self.dirpath))
        log.debug("Get members : %s", members)

        return members

    def close(self):
        """Close the store. If file is open for writing, the store is rewriting"""
        if self.dirpath is None:
            # Already closed : like files, close is idempotent
            return
        try:
            if self.writable:
                with self._lock:
                    self._write_store()
        finally:
            # Whatever happens (ie a full disk when writing), the clear
            # directory is removed and the lock released
            shutil.rmtree(self.dirpath, ignore_errors=True)
            self.dirpath = None
            self.dirctime = None
            self.dirmtime = None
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
            if isinstance(arcname, CofferInfo):
                finfo = arcname
            else:
                finfo = CofferInfo(arcname, store_path=self.dirpath)
            try:
                if finfo.subdir is not None:
                    os.makedirs(os.path.join(self.dirpath, finfo.subdir), exist_ok=True)
                fffile = ffile = self.secure_open(finfo.path, mode=mode, encoding=encoding, **self._secure_kwargs(mode))
                yield ffile
                ffile.close()
                ffile = None
                if mode.startswith(('w', 'a', 'x')):
                    self.dirmtime = time.time_ns()
            finally:
                if fffile is not None:
                    fffile.close()
                    fffile = None

            if self.auto_flush is True and mode.startswith(('w', 'a', 'x')):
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
                        infos.append((sname, CofferInfo(aname, store_path=self.dirpath)))
            else:
                if arcname is None:
                    arcname = os.path.basename(filename)
                if isinstance(arcname, CofferInfo):
                    infos.append((filename, arcname))
                else:
                    infos.append((filename, CofferInfo(arcname, store_path=self.dirpath)))

            log.debug("Add file(s) to coffer : %s", infos)

            for fname, finfo in infos:

                file_exists = os.path.isfile(finfo.path)

                if file_exists is True and replace is False:
                    raise FileExistsError(f'File already exists {self.filename}')

                if file_exists is True:
                    self.delete_raw(arcinfo=finfo)

                if finfo.subdir is not None:
                    os.makedirs(os.path.join(self.dirpath, finfo.subdir), exist_ok=True)

                mtime = os.path.getmtime(fname)
                atime = os.path.getatime(fname)

                with _open(fname, 'rb') as ff, self.secure_open(finfo.path, mode='wb', **self._secure_kwargs('wb')) as sf:
                    sf.write(ff.read())

                os.utime(finfo.path, (atime, mtime))

            self.dirmtime = time.time_ns()

            if self.auto_flush is True:
                self._flush()

    def extractall(self, path='.', members=None):
        """Extract all files (or only members) to path"""
        with self._lock:
            self._check_can_read()
            os.makedirs(path, exist_ok=True)
            if members is None:
                members = self.getmembers()
            for member in members:
                if member.subdir is not None:
                    os.makedirs(os.path.join(path, member.subdir), exist_ok=True)

                with self.secure_open(member.path, mode='rb', **self._secure_kwargs('rb')) as fin, \
                        _open(os.path.join(path, member.name), mode='wb') as fout:
                    fout.write(fin.read())

                mtime = os.path.getmtime(member.path)
                atime = os.path.getatime(member.path)
                os.utime(os.path.join(path, member.name), (atime, mtime))

    def extract(self, arcname, path='.'):
        """Extract arcname to path"""
        if isinstance(arcname, CofferInfo):
            finfo = arcname
        else:
            finfo = CofferInfo(arcname, store_path=self.dirpath)
        self.extractall(path=path, members=[finfo])

    def delete_raw(self, arcinfo=None):
        """Delete file in store without lock"""
        self._check_can_write()
        os.remove(arcinfo.path)
        self.dirmtime = time.time_ns()

    def delete(self, arcname=None):
        """Delete file in store"""
        with self._lock:
            if isinstance(arcname, CofferInfo):
                finfo = arcname
            else:
                finfo = CofferInfo(arcname, store_path=self.dirpath)
            self.delete_raw(arcinfo=finfo)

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
        if isinstance(arcname, CofferInfo):
            finfo = arcname
        else:
            finfo = CofferInfo(arcname, store_path=self.dirpath)
        with self._lock:
            self._pickle_dump(data, arcinfo=finfo)

    def _pickle_dump(self, data, arcinfo=None):
        """Dump pickle to coffer without lock"""
        if arcinfo.subdir is not None:
            os.makedirs(os.path.join(self.dirpath, arcinfo.subdir), exist_ok=True)

        with self.secure_open(arcinfo.path, mode='wb', **self._secure_kwargs('wb')) as f:
            safepickle.dump(data, f)

        self.dirmtime = time.time_ns()

    def pickle_load(self, arcname=None, allowed=()):
        """Load pickle from coffer.

        The loading is restricted (see :mod:`pycoffer.safepickle`) : a pickle
        can't run code. Only builtin types, ``datetime``, ``OrderedDict`` and
        ``Decimal`` can be loaded, plus the classes given in ``allowed``.
        Anything else raises a :class:`pycoffer.safepickle.UnsafePickleError`.

        :param arcname: The name in the coffer.
        :param allowed: A list of classes which can be loaded (your own data classes).
        """
        if isinstance(arcname, CofferInfo):
            finfo = arcname
        else:
            finfo = CofferInfo(arcname, store_path=self.dirpath)
        with self._lock:
            return self._pickle_load(arcinfo=finfo, allowed=allowed)

    def _pickle_load(self, arcinfo=None, allowed=()):
        """Load pickle from coffer without lock"""
        if os.path.isfile(arcinfo.path) is False:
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
                finfo = CofferInfo(plg.arcname, store_path=self.dirpath)
                if os.path.isfile(finfo.path) is True:
                    plg.store_load(self._pickle_load(finfo, allowed=plg.store_allowed()))

                yield plg

                if plg.modified is True:
                    self._pickle_dump(plg.store_dump(), finfo)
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
