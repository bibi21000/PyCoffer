"""Real keys test : python hwdemo.py init|add|open FILE"""
import sys

from pycoffer import hwkey, keyfile
from pycoffer.coffers.bank import open as bank_open


def main(command, coffer):
    if command == 'init':
        print('Key A : registration, then opening')
        cred_id, secret = hwkey.derive([hwkey.register()])
        keys = keyfile.create(coffer, secret, cred_id, 'key A')
        with bank_open(coffer, 'wb', **keys) as ff:
            ff.write(b'It works', 'test.txt')
    elif command == 'add':
        slots = keyfile.load(coffer)
        input('Plug an ENROLLED key only, then Enter')
        cred_id, secret = hwkey.derive(slots.cred_ids)
        master = slots.open(secret, cred_id)
        input('Plug the NEW key only, then Enter')
        cred_id, secret = hwkey.derive([hwkey.register(exclude=slots.cred_ids)])
        slots.add(master, secret, cred_id, f'key {len(slots.cred_ids) + 1}')
        keyfile.save(coffer, slots)
    elif command != 'open':
        sys.exit(__doc__)
    cred_id, secret = hwkey.derive(keyfile.load(coffer).cred_ids)
    with bank_open(coffer, 'rb', **keyfile.unlock(coffer, secret, cred_id)) as ff:
        print(ff.read('test.txt').decode())


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
