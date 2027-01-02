import os

import pytest

from pycoffer.keyslots import KeySlots, KeySlotError

A, B, C = (os.urandom(32) for _ in range(3))


@pytest.fixture
def two_keys():
    ks, master = KeySlots.create(A, b'cred-a', 'yubikey A')
    ks.add(master, B, b'cred-b', 'yubikey B')
    return ks, master


def test_both_keys_open_after_reload(two_keys):
    ks, master = two_keys
    ks = KeySlots.from_bytes(ks.to_bytes())
    assert ks.open(A, b'cred-a') == master
    assert ks.open(B, b'cred-b') == master


def test_unknown_or_wrong_key_refused(two_keys):
    ks, _ = two_keys
    with pytest.raises(KeySlotError):
        ks.open(C, b'cred-c')
    with pytest.raises(KeySlotError):
        ks.open(C, b'cred-a')


def test_tampered_header_refused(two_keys):
    ks, _ = two_keys
    ks.slots[1]['label'] = 'intrus'
    with pytest.raises(KeySlotError, match='authentication'):
        ks.open(A, b'cred-a')


def test_remove_rotates_master(two_keys):
    ks, master = two_keys
    new = ks.remove(master, b'cred-b')
    assert new != master
    assert ks.open(A, b'cred-a') == new
    with pytest.raises(KeySlotError):
        ks.open(B, b'cred-b')
    with pytest.raises(KeySlotError, match='last'):
        ks.remove(new, b'cred-a')


def test_duplicate_and_bad_input(two_keys):
    ks, master = two_keys
    with pytest.raises(KeySlotError):
        ks.add(master, C, b'cred-a', 'doublon')
    with pytest.raises(KeySlotError):
        ks.add(master, b'short', b'cred-d', 'court')
    with pytest.raises(KeySlotError):
        KeySlots.from_bytes(b'[]')
