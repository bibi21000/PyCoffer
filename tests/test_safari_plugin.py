"""Tests for the safari plugin (macOS only, Apple formats)

"""
import os
import plistlib
import sqlite3

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.safari_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.safari import Safari, core_time


@pytest.fixture
def safari_base(random_path):
    """Build a fake Safari data dir where Safari would look for it on macOS"""
    base = os.path.join(random_path, 'Library', 'Safari')
    os.makedirs(base)
    bookmarks = {
        'Title': 'Bookmarks', 'WebBookmarkFileVersion': 1,
        'WebBookmarkType': 'WebBookmarkTypeList',
        'Children': [
            {'Title': 'BookmarksBar', 'WebBookmarkType': 'WebBookmarkTypeFolder',
             'Children': [
                 {'WebBookmarkType': 'WebBookmarkTypeLeaf',
                  'URLString': 'https://www.example.com/',
                  'URIDictionary': {'title': 'Example'},
                  'WebBookmarkUUID': 'uuid-leaf'},
             ]},
            {'Title': 'Read Later', 'WebBookmarkType': 'WebBookmarkTypeFolder',
             'Children': []},
        ],
    }
    with open(os.path.join(base, 'Bookmarks.plist'), 'wb') as f:
        plistlib.dump(bookmarks, f)

    conn = sqlite3.connect(os.path.join(base, 'History.db'))
    conn.execute('CREATE TABLE history_items (id INTEGER PRIMARY KEY, '
        'url VARCHAR NOT NULL, visit_count INTEGER NOT NULL DEFAULT 0)')
    conn.execute('CREATE TABLE history_visits (id INTEGER PRIMARY KEY, '
        'history_item INTEGER NOT NULL, visit_date REAL, title VARCHAR)')
    conn.execute("INSERT INTO history_items (id, url, visit_count) VALUES (1, "
        "'https://www.example.com/', 4)")
    conn.execute("INSERT INTO history_visits (history_item, visit_date, title) "
        "VALUES (1, 700000000, 'Example')")
    conn.commit()
    conn.close()
    return base


def test_core_time():
    assert core_time(0) is None
    assert core_time(700000000).year == 2023


def test_safari_lib(safari_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_safari.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('safari') as plg:
            assert plg.import_file('bookmarks',
                os.path.join(safari_base, 'Bookmarks.plist')) == 1
            assert plg.import_file('history',
                os.path.join(safari_base, 'History.db')) == 1
            bookmark = plg.get(('bookmarks', 'Example'))
            assert bookmark.data['url'] == 'https://www.example.com/'
            assert bookmark.data['folder'] == 'Bookmarks/BookmarksBar'
            history = plg.get(('history', 'https://www.example.com/'))
            assert history.data['visit_count'] == 4
            assert history.data['last_visit'].year == 2023

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('safari') as plg:
            assert len(plg.getmembers()) == 2


def test_safari_discover_and_profiles(safari_base, monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    assert Safari().base_dir() == safari_base
    assert Safari().default_profile() == safari_base
    assert Safari().profiles() == [safari_base]
    found = Safari().discover()
    assert found == {'bookmarks': os.path.join(safari_base, 'Bookmarks.plist'),
        'history': os.path.join(safari_base, 'History.db')}
    assert Safari().categories == ('bookmarks', 'history')


def test_safari_needs_macos(monkeypatch, random_path):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    with pytest.raises(FileNotFoundError):
        Safari().discover()


def test_safari_history_without_visits(safari_base, random_path):
    os.remove(os.path.join(safari_base, 'History.db'))
    conn = sqlite3.connect(os.path.join(safari_base, 'History.db'))
    conn.execute('CREATE TABLE history_items (id INTEGER PRIMARY KEY, '
        'url VARCHAR NOT NULL, visit_count INTEGER NOT NULL DEFAULT 0)')
    conn.execute('CREATE TABLE history_visits (id INTEGER PRIMARY KEY, '
        'history_item INTEGER NOT NULL, visit_date REAL, title VARCHAR)')
    conn.execute("INSERT INTO history_items (id, url, visit_count) VALUES (1, "
        "'https://www.example.org/', 1)")
    conn.commit()
    conn.close()
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_safari_empty.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('safari') as plg:
            assert plg.import_file('history',
                os.path.join(safari_base, 'History.db')) == 1
            history = plg.get(('history', 'https://www.example.org/'))
            assert history.data['last_visit'] is None
