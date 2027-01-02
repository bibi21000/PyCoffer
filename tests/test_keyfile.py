import os

import pytest

from pycoffer import keyfile
from pycoffer.coffers.bank import open as bank_open

A, B = os.urandom(32), os.urandom(32)


def test_write_with_a_read_with_b(tmp_path):
    coffer = str(tmp_path / 'usb.pcof')
    keys = keyfile.create(coffer, A, b'cred-a', 'yubikey A')
    slots = keyfile.load(coffer)
    master = slots.open(A, b'cred-a')
    slots.add(master, B, b'cred-b', 'yubikey B')
    keyfile.save(coffer, slots)

    with bank_open(coffer, 'wb', **keys) as ff:
        ff.write(b'secret', 'note.txt')
    with bank_open(coffer, 'rb', **keyfile.unlock(coffer, B, b'cred-b')) as ff:
        assert ff.read('note.txt') == b'secret'


def test_never_overwrite(tmp_path):
    coffer = str(tmp_path / 'usb.pcof')
    keyfile.create(coffer, A, b'cred-a', 'yubikey A')
    with pytest.raises(FileExistsError):
        keyfile.create(coffer, B, b'cred-b', 'yubikey B')
