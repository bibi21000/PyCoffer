"""pycoffer keys : coffers opened by several FIDO2 keys"""
import tarfile
from contextlib import contextmanager

import click
from filelock import Timeout
from nacl.exceptions import CryptoError

from . import keyfile, main_cli, rekey
from .keyslots import KeySlotError, KeySlots

coffer_argument = click.argument('coffer', type=click.Path(dir_okay=False))


def _errors():
    """Expected errors, shown as a message"""
    errors = [KeySlotError, OSError, ValueError, tarfile.TarError, CryptoError]
    try:
        from fido2.client import ClientError

        from .hwkey import HwKeyError
        errors += [ClientError, HwKeyError]
    except ImportError:
        pass
    return tuple(errors)


def _hwkey():
    try:
        from . import hwkey
    except ImportError:
        raise click.ClickException('Install FIDO2 support : pip install "fido2>=2,<3"') from None
    return hwkey


@contextmanager
def _session(coffer):
    """Lock the coffer and turn errors into messages"""
    try:
        with rekey.locked(coffer):
            yield
    except Timeout:
        raise click.ClickException('The coffer is in use') from None
    except _errors() as exc:
        raise click.ClickException(f'{type(exc).__name__}: {exc}') from None


def _unlock(hwkey, slots):
    click.pause('Plug an enrolled key only, then press a key')
    cred_id, secret = hwkey.derive(slots.cred_ids)
    return slots.open(secret, cred_id)


@main_cli.cli.group(help='Coffers (bank type) opened by several FIDO2 keys.')
def keys():
    pass


@keys.command(help='Create an empty coffer and enroll its first key.')
@coffer_argument
@click.option('--label', default='key 1', show_default=True)
def init(coffer, label):
    hwkey = _hwkey()
    with _session(coffer):
        cred_id, secret = hwkey.derive([hwkey.register()])
        slots, master = KeySlots.create(secret, cred_id, label)
        rekey.create(coffer, slots, master)
    click.echo(f'Created {coffer}. Enroll a second key now : pycoffer keys add {coffer}')


@keys.command(help='Enroll another key.')
@coffer_argument
@click.option('--label', help='Name of the new key.')
def add(coffer, label):
    hwkey = _hwkey()
    with _session(coffer):
        slots = keyfile.load(coffer)
        master = _unlock(hwkey, slots)
        click.pause('Plug the NEW key only, then press a key')
        cred_id, secret = hwkey.derive([hwkey.register(exclude=slots.cred_ids)])
        slots.add(master, secret, cred_id, label or f'key {len(slots.slots) + 1}')
        keyfile.save(coffer, slots)
    click.echo('Key added.')


@keys.command(name='list', help='List the enrolled keys (no key needed, not authenticated).')
@coffer_argument
def list_keys(coffer):
    with _session(coffer):
        slots = keyfile.load(coffer)
        for number, slot in enumerate(slots.slots, 1):
            click.echo(f"{number}  {slot['label']}  {slots.cred_ids[number - 1].hex()[:16]}")


@keys.command(help='Remove key NUMBER (see list) and re-encrypt the coffer.')
@coffer_argument
@click.argument('number', type=click.IntRange(min=1))
@click.option('--yes', is_flag=True, help="Don't ask for confirmation.")
def remove(coffer, number, yes):
    hwkey = _hwkey()
    with _session(coffer):
        slots = keyfile.load(coffer)
        if number > len(slots.slots):
            raise click.ClickException(f'No key number {number}')
        if len(slots.slots) == 1:
            raise KeySlotError("Can't remove the last key")
        if not yes:
            click.confirm(f"Remove {slots.slots[number - 1]['label']!r} ?", abort=True)
        master = _unlock(hwkey, slots)
        new_master = slots.remove(master, slots.cred_ids[number - 1])
        rekey.rekey(coffer, slots, master, new_master)
    click.echo('Key removed. Older copies of the coffer can still be opened with it.')
