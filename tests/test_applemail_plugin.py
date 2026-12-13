"""Tests for the applemail plugin (macOS only, mbox mailboxes and IMAP caches)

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
EML_ONE = b"From: dave@example.com\nSubject: imap one\n\nbody one\n"
EML_TWO = b"From: erin@example.com\nSubject: imap two\n\nbody two"
EML_THREE = b"From: frank@example.com\nSubject: imap three\n\nbody three\n"


@pytest.fixture
def mail_base(random_path):
    """Build a fake ~/Library/Mail tree with two local mailboxes and an IMAP cache"""
    base = os.path.join(random_path, 'Library', 'Mail')
    for name, content in (('Sent Messages.mbox', MBOX_SENT), ('INBOX.mbox', MBOX_INBOX)):
        mbox_dir = os.path.join(base, 'V2', 'Mailboxes', name)
        os.makedirs(mbox_dir)
        with open(os.path.join(mbox_dir, 'mbox'), 'wb') as f:
            f.write(content)
    messages = os.path.join(base, 'V2', 'IMAP-user@example.com', 'INBOX.mbox', 'Data', 'Messages')
    os.makedirs(messages)
    with open(os.path.join(messages, '1.eml'), 'wb') as f:
        f.write(EML_ONE)
    with open(os.path.join(messages, '2.eml'), 'wb') as f:
        f.write(EML_TWO)
    with open(os.path.join(messages, '3.EMLX'), 'wb') as f:
        f.write(b'not an eml\n')
    with open(os.path.join(messages, '.DS_Store'), 'wb') as f:
        f.write(b'noise\n')
    return base


@pytest.fixture
def imap_only_base(random_path):
    """Build a fake ~/Library/Mail tree with only an IMAP cache (no mbox file)"""
    base = os.path.join(random_path, 'Library', 'Mail')
    messages = os.path.join(base, 'V3', 'IMAP-user@example.com', 'Archive.mbox', 'Data', 'Messages')
    os.makedirs(messages)
    with open(os.path.join(messages, '1.eml'), 'wb') as f:
        f.write(EML_ONE)
    with open(os.path.join(messages, '2.eml'), 'wb') as f:
        f.write(EML_THREE)
    return base


def test_applemail_lib(mail_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_applemail.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            assert plg.import_file('mail', mail_base) == 3
            sent = plg.get(('mail', 'V2/Mailboxes/Sent Messages'))
            assert sent.data['messages'] == 1
            inbox = plg.get(('mail', 'V2/Mailboxes/INBOX'))
            assert inbox.data['messages'] == 2
            assert inbox.data['size'] == len(MBOX_INBOX)
            imap = plg.get(('mail', 'V2/IMAP-user@example.com/INBOX'))
            assert imap.data['messages'] == 2
            assert EML_ONE in imap.data['content']
            assert imap.data['content'].count(b'\nFrom ') == 1

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            assert len(plg.getmembers()) == 3


def test_applemail_imap_only(imap_only_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_applemail_imap.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            assert plg.import_file('mail', imap_only_base) == 1
            entry = plg.get(('mail', 'V3/IMAP-user@example.com/Archive'))
            assert entry.data['messages'] == 2
            assert EML_ONE in entry.data['content']
            assert EML_THREE in entry.data['content']


def test_applemail_discover_and_profiles(mail_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    assert AppleMail().base_dir() == mail_base
    assert AppleMail().profiles() == [mail_base]
    assert AppleMail().discover() == {'mail': mail_base}


def test_applemail_discover_imap_only(imap_only_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    assert AppleMail().discover() == {'mail': imap_only_base}


def test_applemail_without_mailboxes(monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    os.makedirs(os.path.join(random_path, 'Library', 'Mail'))
    assert AppleMail().discover() == {'mail': None}
