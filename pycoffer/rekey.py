"""Create and re-encrypt a coffer with its key file, safely if interrupted.

The coffer and its key file must change together. Both are first written
completely in '.new' files, then a '.commit' marker is created, then they are
renamed. recover() finishes (marker) or cancels (no marker) an interrupted run.
"""
import os
import shutil
from contextlib import contextmanager

from filelock import FileLock

from pycoffer import CHUNK_SIZE, keyfile
from pycoffer.coffers.bank import CofferBank


def _targets(coffer):
    return (coffer, keyfile.path_for(coffer))


def recover(coffer: str):
    marker = coffer + '.commit'
    committed = os.path.exists(marker)
    for target in _targets(coffer):
        new = target + '.new'
        if os.path.exists(new):
            if committed:
                os.replace(new, target)
            else:
                os.remove(new)
    if committed:
        _sync_dir(coffer)
        os.remove(marker)


@contextmanager
def locked(coffer: str):
    """One key operation at a time, on a coffer in a consistent state"""
    with FileLock(keyfile.path_for(coffer) + '.lock', timeout=1):
        recover(coffer)
        yield


def _sync_dir(coffer):
    CofferBank._fsync_path(os.path.dirname(os.path.abspath(coffer)), directory=True)


def _write_keys(coffer, slots):
    with open(keyfile.path_for(coffer) + '.new', 'wb') as ff:
        ff.write(slots.to_bytes())
        ff.flush()
        os.fsync(ff.fileno())


def _commit(coffer):
    for target in _targets(coffer):
        CofferBank._fsync_path(target + '.new')
    with open(coffer + '.commit', 'xb') as ff:
        os.fsync(ff.fileno())
    _sync_dir(coffer)
    recover(coffer)


def create(coffer: str, slots, master: bytes):
    """Write a new empty coffer. Never overwrite one."""
    for target in _targets(coffer):
        if os.path.exists(target):
            raise FileExistsError(f'{target} already exists')
    with CofferBank(coffer + '.new', 'wb', **keyfile.coffer_keys(master)):
        pass
    _write_keys(coffer, slots)
    _commit(coffer)


def rekey(coffer: str, slots, old_master: bytes, new_master: bytes):
    """Encrypt every file and the container with new keys. Nothing is
    decrypted on disk."""
    old, new = keyfile.coffer_keys(old_master), keyfile.coffer_keys(new_master)
    new_path = coffer + '.new'
    # 'a' locks the coffer ; close(commit=False) never writes the old one
    ff = CofferBank(coffer, 'a', **old)
    ff.open()
    try:
        names = [m.name for m in ff.getmembers()]
        old_params = ff._secure_kwargs('rb')
        ff.secure_params = {**ff.secure_params, 'secret_key': new['secure_key']}
        for member in ff.getmembers():
            times = (os.path.getatime(member.path), os.path.getmtime(member.path))
            tmp = member.path + '.up'
            with ff.secure_open(member.path, mode='rb', **old_params) as src, \
                    ff.secure_open(tmp, mode='wb', **ff._secure_kwargs('wb')) as dst:
                shutil.copyfileobj(src, dst, CHUNK_SIZE)
            os.utime(tmp, times)
            os.replace(tmp, member.path)
        ff.container_params = {**ff.container_params, 'aes_key': new['coffer_key']}
        ff._write_container(new_path, None)
        # Read everything back before replacing the only good copy
        with CofferBank(new_path, 'rb', **new) as check:
            if [m.name for m in check.getmembers()] != names:
                raise OSError('The new coffer is incomplete : nothing changed')
            for name in names:
                check.read(name)
        _write_keys(coffer, slots)
        _commit(coffer)
    finally:
        ff.close(commit=False)
