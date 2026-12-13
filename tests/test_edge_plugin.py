"""Tests for the edge plugin (shares the Chromium layout with chrome)

"""
import os
from types import SimpleNamespace

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.edge_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.edge import Edge


@pytest.fixture
def edge_base(random_path, chromium_profile_factory):
    """Build a fake Edge base dir with a Default profile (Chromium layout),
    where Edge would look for it on Linux"""
    base = os.path.join(random_path, '.config', 'microsoft-edge')
    chromium_profile_factory(os.path.join(base, 'Default'))
    chromium_profile_factory(os.path.join(base, 'Profile 1'))
    return base


def test_edge_lib(edge_base, random_path):
    profile = os.path.join(edge_base, 'Default')
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_edge.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('edge') as plg:
            assert plg.import_file('bookmarks', os.path.join(profile, 'Bookmarks')) == 1
            assert plg.import_file('addresses', os.path.join(profile, 'Web Data')) == 1
            assert plg.import_file('autofill', os.path.join(profile, 'Web Data')) == 1
            assert plg.import_file('history', os.path.join(profile, 'History')) == 1
            assert plg.import_file('search', os.path.join(profile, 'Web Data')) == 1
            assert plg.import_file('preferences', os.path.join(profile, 'Preferences')) == 1
            assert plg.import_file('extensions', os.path.join(profile, 'Extensions')) == 1
            assert plg.get(('bookmarks', 'Example')).data['folder'] == 'Bookmarks bar'
            assert plg.get(('extensions', 'Adblock')).data['id'] == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('edge') as plg:
            assert len(plg.getmembers()) == 7


def test_edge_profiles(edge_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.delenv('LOCALAPPDATA', raising=False)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Edge().base_dir() == edge_base
    assert Edge().default_profile() == os.path.join(edge_base, 'Default')
    profiles = Edge().profiles()
    assert os.path.join(edge_base, 'Default') in profiles
    assert os.path.join(edge_base, 'Profile 1') in profiles


@pytest.mark.parametrize('platform,expected', [
    ('nt', os.path.join('AppData', 'Local', 'Microsoft', 'Edge', 'User Data')),
    ('darwin', os.path.join('Library', 'Application Support', 'Microsoft Edge')),
    ('linux', os.path.join('.config', 'microsoft-edge')),
])
def test_edge_base_dirs(monkeypatch, random_path, platform, expected):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.delenv('LOCALAPPDATA', raising=False)
    if platform == 'nt':
        monkeypatch.setattr(os, 'name', 'nt')
    elif platform == 'darwin':
        monkeypatch.setattr(os, 'name', 'posix')
        monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
    else:
        monkeypatch.setattr(os, 'name', 'posix')
        monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Edge().base_dir() == os.path.join(random_path, expected)
