"""Cross-OS check with fake keys : create DIR | open ROOT"""
import glob
import hashlib
import os
import sys

from pycoffer import keyfile
from pycoffer.coffers.bank import open as bank_open

# Test values only, they protect nothing
A = hashlib.sha256(b'fake key A').digest()
B = hashlib.sha256(b'fake key B').digest()


def create(directory):
    os.makedirs(directory, exist_ok=True)
    coffer = os.path.join(directory, 'test.pcof')
    keys = keyfile.create(coffer, A, b'cred-a', 'key A')
    slots = keyfile.load(coffer)
    slots.add(slots.open(A, b'cred-a'), B, b'cred-b', 'key B')
    keyfile.save(coffer, slots)
    with bank_open(coffer, 'wb', **keys) as ff:
        ff.write(b'It works', 'test.txt')


def check(coffer):
    for secret, cred_id in ((A, b'cred-a'), (B, b'cred-b')):
        with bank_open(coffer, 'rb', **keyfile.unlock(coffer, secret, cred_id)) as ff:
            assert ff.read('test.txt') == b'It works'


if __name__ == '__main__':
    command, path = sys.argv[1:]
    if command == 'create':
        create(path)
    else:
        coffers = glob.glob(os.path.join(path, '**', 'test.pcof'), recursive=True)
        assert len(coffers) == 3, f'3 coffers expected : {coffers}'
        for found in coffers:
            check(found)
            print('OK', found)
