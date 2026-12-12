# -*- encoding: utf-8 -*-
"""Tests for the opera plugin (shares the Chromium layout with chrome)

"""
import json
import os
import sqlite3

import pytest
from click.testing import CliRunner
from nacl import utils
from nacl.secret import SecretBox

import pycoffer.plugins.opera_cli
from pycoffer import Coffer
from pycoffer.plugins.opera import Opera
from naclfile.tar import TarFile as TarZstdNaclFile


@pytest.fixture
def opera_profile(random_path):
    """Build a fake Opera profile directory (Chromium layout)"""
    profile = os.path.join(random_path, 'opera')
    os.makedirs(profile)

    bookmarks = {
        'roots': {
            'bookmark_bar': {
                'type': 'folder', 'name': 'Bookmarks bar', 'children': [
                    {'type': 'url', 'name': 'Example', 'url': 'https://www.example.com/',
                     'date_added': '13360000000000000'},
                ],
            },
            'other': {'type': 'folder', 'name': 'Other', 'children': []},
        },
    }
    with open(os.path.join(profile, 'Bookmarks'), 'wt', encoding='utf-8') as f:
        json.dump(bookmarks, f)

    preferences = {'homepage': 'https://www.example.com/'}
    with open(os.path.join(profile, 'Preferences'), 'wt', encoding='utf-8') as f:
        json.dump(preferences, f)

    conn = sqlite3.connect(os.path.join(profile, 'Web Data'))
    conn.execute('CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, '
        'date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1)')
    conn.execute("INSERT INTO autofill (name, value, value_lower, date_created, count) "
        "VALUES ('email', 'user1@example.com', 'user1@example.com', 13360000000000000, 3)")
    conn.execute('CREATE TABLE keywords (short_name VARCHAR NOT NULL, keyword VARCHAR NOT NULL, '
        'favicon_url VARCHAR, url VARCHAR NOT NULL, safe_for_autoreplace INTEGER)')
    conn.execute("INSERT INTO keywords (short_name, keyword, favicon_url, url, safe_for_autoreplace) "
        "VALUES ('DuckDuckGo', 'duckduckgo.com', '', 'https://duckduckgo.com/?q={searchTerms}', 1)")
    conn.execute('CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, date_modified INTEGER, '
        'use_date INTEGER, use_count INTEGER DEFAULT 0, record_type INTEGER DEFAULT 0)')
    conn.execute('CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR)')
    conn.execute("INSERT INTO addresses (guid, date_modified, use_date, use_count, record_type) "
        "VALUES ('guid1', 1600000000, 1600000001, 2, 0)")
    conn.execute("INSERT INTO address_type_tokens (guid, type, value) VALUES "
        "('guid1', 3, 'John'), ('guid1', 5, 'Doe'), ('guid1', 9, 'john.doe@example.com'), "
        "('guid1', 77, '1 rue du Code')")
    conn.commit()
    conn.close()

    conn = sqlite3.connect(os.path.join(profile, 'History'))
    conn.execute('CREATE TABLE urls (id INTEGER PRIMARY KEY, url VARCHAR NOT NULL, '
        'title VARCHAR, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, '
        'last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)')
    conn.execute("INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) "
        "VALUES ('https://www.example.com/', 'Example', 4, 2, 13360000000000000, 0)")
    conn.commit()
    conn.close()

    manifest = {'name': 'Adblock', 'version': '2.0.0', 'description': 'A blocker'}
    ext_dir = os.path.join(profile, 'Extensions', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '2.0.0')
    os.makedirs(ext_dir)
    with open(os.path.join(ext_dir, 'manifest.json'), 'wt', encoding='utf-8') as f:
        json.dump(manifest, f)

    return profile


def test_opera_lib(opera_profile):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(os.path.dirname(opera_profile), 'test_opera.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('opera') as plg:
            assert plg.import_file('bookmarks', os.path.join(opera_profile, 'Bookmarks')) == 1
            assert plg.import_file('addresses', os.path.join(opera_profile, 'Web Data')) == 1
            assert plg.import_file('autofill', os.path.join(opera_profile, 'Web Data')) == 1
            assert plg.import_file('history', os.path.join(opera_profile, 'History')) == 1
            assert plg.import_file('search', os.path.join(opera_profile, 'Web Data')) == 1
            assert plg.import_file('preferences', os.path.join(opera_profile, 'Preferences')) == 1
            assert plg.import_file('extensions', os.path.join(opera_profile, 'Extensions')) == 1
            assert plg.get(('bookmarks', 'Example')).data['folder'] == 'Bookmarks bar'
            assert plg.get(('extensions', 'Adblock')).data['id'] == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('opera') as plg:
            assert len(plg.getmembers()) == 7
            assert plg.get(('addresses', 'John Doe')).data['street_address'] == '1 rue du Code'
            assert plg.get(('autofill', 'email')).data['value'] == 'user1@example.com'


def test_opera_discover(opera_profile):
    plg = Opera()
    found = plg.discover(opera_profile)
    assert found['bookmarks'] == os.path.join(opera_profile, 'Bookmarks')
    assert found['autofill'] == found['search']
    assert found['addresses'] == found['search']
    assert found['preferences'].endswith('Preferences')
    assert found['extensions'].endswith('Extensions')
    assert found['passwords'] is None
    with pytest.raises(FileNotFoundError):
        plg.discover(os.path.join(opera_profile, 'nowhere'))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Opera, 'default_profile', classmethod(lambda cls: opera_profile))
        assert plg.discover()['history'] == os.path.join(opera_profile, 'History')


def test_opera_cli(coffer_conf, opera_profile):
    runner = CliRunner()
    result = runner.invoke(pycoffer.plugins.opera_cli.categories, [])
    assert result.exit_code == 0
    for category in Opera.categories:
        assert category in result.output

    result = runner.invoke(pycoffer.plugins.opera_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', opera_profile, '--list-only'])
    assert result.exit_code == 0
    assert 'would import' in result.output
    assert 'passwords: not available' in result.output

    result = runner.invoke(pycoffer.plugins.opera_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', opera_profile])
    assert result.exit_code == 0
    assert 'bookmarks: imported 1 entries' in result.output

    result = runner.invoke(pycoffer.plugins.opera_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test'])
    assert result.exit_code == 0
    assert 'bookmarks Example' in result.output

    result = runner.invoke(pycoffer.plugins.opera_cli.show,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'autofill', '--name', 'email'])
    assert result.exit_code == 0
    assert 'user1@example.com' in result.output

    result = runner.invoke(pycoffer.plugins.opera_cli.delete,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'bookmarks', '--name', 'Example'])
    assert result.exit_code == 0
    result = runner.invoke(pycoffer.plugins.opera_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'bookmarks'])
    assert 'Example' not in result.output
