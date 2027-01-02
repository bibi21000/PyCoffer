"""Key slots stored next to the coffer : <coffer>.keys"""
import os
import tempfile

from pycoffer.keyslots import KeySlots


def path_for(coffer) -> str:
    return os.fspath(coffer) + '.keys'


def coffer_keys(master: bytes) -> dict:
    """Split the master key for CofferBank : random keys, no KDF needed"""
    return {'coffer_key': master[:32], 'secure_key': master[32:]}


def save(coffer, slots: KeySlots):
    """Atomic write : an unplugged USB stick must not leave half a file"""
    target = path_for(coffer)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target) or '.', suffix='.tmp')
    try:
        with os.fdopen(fd, 'wb') as ff:
            ff.write(slots.to_bytes())
            ff.flush()
            os.fsync(ff.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load(coffer) -> KeySlots:
    with open(path_for(coffer), 'rb') as ff:
        return KeySlots.from_bytes(ff.read())


def create(coffer, hmac_output: bytes, cred_id: bytes, label: str) -> dict:
    """Create the key file of a new coffer. Never overwrite one."""
    if os.path.exists(path_for(coffer)):
        raise FileExistsError(path_for(coffer))
    slots, master = KeySlots.create(hmac_output, cred_id, label)
    save(coffer, slots)
    return coffer_keys(master)


def unlock(coffer, hmac_output: bytes, cred_id: bytes) -> dict:
    return coffer_keys(load(coffer).open(hmac_output, cred_id))
