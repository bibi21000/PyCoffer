"""Tests for the evolution plugin (Linux only, mbox folders)

"""
import os
from types import SimpleNamespace

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.evolution_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.evolution import Evolution

MBOX_LOCAL = b"From bob@example.com Thu Jan 01 00:00:00 2026\nSubject: hello\n\nbody\n\n"
MBOX_LIST = b"From alice@example.com Fri Jan 02 00:00:00 2026\nSubject: hi\n\nbody\n\n" \
    b"From carol@example.com Sat Jan 03 00:00:00 2026\nSubject: re\n\nbody\n\n"


@pytest.fixture
def evolution_base(random_path):
    """Build a fake ~/.local/share/evolution tree with mail folders"""
    base = os.path.join(random_path, '.local', 'share', 'evolution')
    folders = os.path.join(base, 'mail', 'account-uid', 'folders')
    os.makedirs(os.path.join(folders, 'sub'))
    with open(os.path.join(folders, 'INBOX'), 'wb') as f:
        f.write(MBOX_LOCAL)
    with open(os.path.join(folders, 'sub', 'Lists'), 'wb') as f:
        f.write(MBOX_LIST)
    with open(os.path.join(folders, 'INBOX.cmeta'), 'wt', encoding='utf-8') as f:
        f.write('metadata')
    with open(os.path.join(folders, 'folders.db'), 'wt', encoding='utf-8') as f:
        f.write('index')
    return base


def test_evolution_lib(evolution_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_evolution.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('evolution') as plg:
            assert plg.import_file('mail',
                os.path.join(evolution_base, 'mail')) == 2
            inbox = plg.get(('mail', 'account-uid/folders/INBOX'))
            assert inbox.data['messages'] == 1
            lists = plg.get(('mail', 'account-uid/folders/sub/Lists'))
            assert lists.data['messages'] == 2
            with pytest.raises(KeyError):
                plg.get(('mail', 'account-uid/folders/INBOX.cmeta'))

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('evolution') as plg:
            assert len(plg.getmembers()) == 2


def test_evolution_discover_and_profiles(evolution_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Evolution().base_dir() == evolution_base
    assert Evolution().profiles() == [evolution_base]
    assert Evolution().discover() == {'mail': os.path.join(evolution_base, 'mail')}


def test_evolution_without_mail(monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    os.makedirs(os.path.join(random_path, '.local', 'share', 'evolution'))
    assert Evolution().discover() == {'mail': None}


def test_evolution_needs_linux(monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    with pytest.raises(FileNotFoundError):
        Evolution().discover()
