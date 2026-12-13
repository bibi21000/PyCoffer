"""Tests for the applemail plugin (macOS only, mbox mailboxes)

"""
import os

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.applemail_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.applemail import AppleMail

MBOX_SENT = b"From bob@example.com Thu Jan 01 00:00:00 2026\nSubject: hello\n\nbody\n\n"
MBOX_INBOX = b"From alice@example.com Fri Jan 02 00:00:00 2026\nSubject: hi\n\nbody\n\n" \
    b"From carol@example.com Sat Jan 03 00:00:00 2026\nSubject: re\n\nbody\n\n"


@pytest.fixture
def mail_base(random_path):
    """Build a fake ~/Library/Mail tree with two local mailboxes"""
    base = os.path.join(random_path, 'Library', 'Mail')
    for name, content in (('Sent Messages.mbox', MBOX_SENT), ('INBOX.mbox', MBOX_INBOX)):
        mbox_dir = os.path.join(base, 'V2', 'Mailboxes', name)
        os.makedirs(mbox_dir)
        with open(os.path.join(mbox_dir, 'mbox'), 'wb') as f:
            f.write(content)
    return base


def test_applemail_lib(mail_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_applemail.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            assert plg.import_file('mail', mail_base) == 2
            sent = plg.get(('mail', 'V2/Mailboxes/Sent Messages'))
            assert sent.data['messages'] == 1
            inbox = plg.get(('mail', 'V2/Mailboxes/INBOX'))
            assert inbox.data['messages'] == 2
            assert inbox.data['size'] == len(MBOX_INBOX)

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            assert len(plg.getmembers()) == 2


def test_applemail_discover_and_profiles(mail_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    assert AppleMail().base_dir() == mail_base
    assert AppleMail().profiles() == [mail_base]
    assert AppleMail().discover() == {'mail': mail_base}


def test_applemail_without_mailboxes(monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    os.makedirs(os.path.join(random_path, 'Library', 'Mail'))
    assert AppleMail().discover() == {'mail': None}
