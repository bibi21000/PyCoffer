"""Tests for the brave plugin (shares the Chromium layout with chrome)

"""
import os
from types import SimpleNamespace

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.brave_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.brave import Brave


@pytest.fixture
def brave_base(random_path, chromium_profile_factory):
    """Build a fake Brave base dir with a Default profile (Chromium layout),
    where Brave would look for it on Linux"""
    base = os.path.join(random_path, '.config', 'BraveSoftware', 'Brave-Browser')
    chromium_profile_factory(os.path.join(base, 'Default'))
    chromium_profile_factory(os.path.join(base, 'Profile 1'))
    return base


def test_brave_lib(brave_base, random_path):
    profile = os.path.join(brave_base, 'Default')
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_brave.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('brave') as plg:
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
        with ff.plugin('brave') as plg:
            assert len(plg.getmembers()) == 7


def test_brave_profiles(brave_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.delenv('LOCALAPPDATA', raising=False)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Brave().base_dir() == brave_base
    assert Brave().default_profile() == os.path.join(brave_base, 'Default')
    profiles = Brave().profiles()
    assert os.path.join(brave_base, 'Default') in profiles
    assert os.path.join(brave_base, 'Profile 1') in profiles


@pytest.mark.parametrize('platform,expected', [
('nt', os.path.join('AppData', 'Local', 'BraveSoftware', 'Brave-Browser', 'User Data')),
    ('darwin', os.path.join('Library', 'Application Support', 'BraveSoftware', 'Brave-Browser')),
    ('linux', os.path.join('.config', 'BraveSoftware', 'Brave-Browser')),
])
def test_brave_base_dirs(monkeypatch, random_path, platform, expected):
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
    assert Brave().base_dir() == os.path.join(random_path, expected)
