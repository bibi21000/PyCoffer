# -*- encoding: utf-8 -*-
"""Tests for the chrome plugin

"""
import json
import os
import sqlite3

import pytest
from click.testing import CliRunner
from nacl import utils
from nacl.secret import SecretBox

import pycoffer.plugins.chrome_cli
from pycoffer import Coffer
from pycoffer.plugins.chrome import Chrome, ChromeInfo
from naclfile.zstd import NaclFile as ZstdNaclFile, open as naclz_open
from naclfile.tar import TarFile as TarZstdNaclFile


@pytest.fixture
def chrome_profile(random_path):
    """Build a fake Chrome profile directory with exportable data"""
    profile = os.path.join(random_path, 'chrome', 'Default')
    os.makedirs(profile)

    bookmarks = {
        'roots': {
            'bookmark_bar': {
                'type': 'folder', 'name': 'Bookmarks bar', 'children': [
                    {'type': 'url', 'name': 'Example', 'url': 'https://www.example.com/',
                     'date_added': '13360000000000000'},
                    {'type': 'folder', 'name': 'Search', 'children': [
                        {'type': 'url', 'name': 'Toto', 'url': 'https://www.totoaucongo.com/',
                         'date_added': '13360000000000001'},
                    ]},
                ],
            },
            'other': {'type': 'folder', 'name': 'Other', 'children': []},
            'synced': {'type': 'folder', 'name': 'Mobile', 'children': []},
        },
    }
    with open(os.path.join(profile, 'Bookmarks'), 'wt', encoding='utf-8') as f:
        json.dump(bookmarks, f)

    preferences = {'homepage': 'https://www.example.com/', 'session': {'restore_on_startup': 1}}
    with open(os.path.join(profile, 'Preferences'), 'wt', encoding='utf-8') as f:
        json.dump(preferences, f)

    conn = sqlite3.connect(os.path.join(profile, 'Web Data'))
    conn.execute('CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, '
        'date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1)')
    conn.execute("INSERT INTO autofill (name, value, value_lower, date_created, count) "
        "VALUES ('email', 'user1@example.com', 'user1@example.com', 13360000000000000, 3)")
    conn.execute("INSERT INTO autofill (name, value, value_lower, date_created, count) "
        "VALUES ('phone', '+33123456789', '+33123456789', 13360000000000001, 1)")
    conn.execute('CREATE TABLE keywords (short_name VARCHAR NOT NULL, keyword VARCHAR NOT NULL, '
        'favicon_url VARCHAR, url VARCHAR NOT NULL, safe_for_autoreplace INTEGER)')
    conn.execute("INSERT INTO keywords (short_name, keyword, favicon_url, url, safe_for_autoreplace) "
        "VALUES ('DuckDuckGo', 'duckduckgo.com', '', 'https://duckduckgo.com/?q={searchTerms}', 1)")
    conn.execute('CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, date_modified INTEGER, '
        'use_date INTEGER, use_count INTEGER DEFAULT 0, record_type INTEGER DEFAULT 0)')
    conn.execute('CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR)')
    conn.execute("INSERT INTO addresses (guid, date_modified, use_date, use_count, record_type) "
        "VALUES ('guid1', 1600000000, 1600000001, 4, 0)")
    conn.execute("INSERT INTO address_type_tokens (guid, type, value) VALUES "
        "('guid1', 3, 'John'), ('guid1', 5, 'Doe'), ('guid1', 9, 'john.doe@example.com'), "
        "('guid1', 14, '+33123456789'), ('guid1', 77, '1 rue du Code'), ('guid1', 33, 'Paris'), "
        "('guid1', 35, '75001'), ('guid1', 36, 'FR')")
    conn.commit()
    conn.close()

    conn = sqlite3.connect(os.path.join(profile, 'History'))
    conn.execute('CREATE TABLE urls (id INTEGER PRIMARY KEY, url VARCHAR NOT NULL, '
        'title VARCHAR, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, '
        'last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)')
    conn.execute("INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) "
        "VALUES ('https://www.example.com/', 'Example', 4, 2, 13360000000000000, 0)")
    conn.execute("INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) "
        "VALUES ('https://www.totoaucongo.com/', 'Toto', 1, 1, 13360000000000001, 0)")
    conn.commit()
    conn.close()

    manifest = {'name': 'uBlock Origin', 'version': '1.0.0', 'description': 'An efficient blocker'}
    ext_dir = os.path.join(profile, 'Extensions', 'cjpalhdlnbpafiamejdnhcphjbkeijigm', '1.0.0')
    os.makedirs(ext_dir)
    with open(os.path.join(ext_dir, 'manifest.json'), 'wt', encoding='utf-8') as f:
        json.dump(manifest, f)

    return profile


def test_chrome_categories():
    assert 'bookmarks' in Chrome.categories
    assert 'passwords' in Chrome.categories
    assert repr(ChromeInfo()).startswith('<PluginInfo')


def test_plugin_chrome_lib(chrome_profile):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(os.path.dirname(chrome_profile), 'test_chrome.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            assert plg.import_file('bookmarks', os.path.join(chrome_profile, 'Bookmarks')) == 2
            assert plg.import_file('addresses', os.path.join(chrome_profile, 'Web Data')) == 1
            assert plg.import_file('autofill', os.path.join(chrome_profile, 'Web Data')) == 2
            assert plg.import_file('history', os.path.join(chrome_profile, 'History')) == 2
            assert plg.import_file('search', os.path.join(chrome_profile, 'Web Data')) == 1
            assert plg.import_file('preferences', os.path.join(chrome_profile, 'Preferences')) == 1
            assert plg.import_file('extensions', os.path.join(chrome_profile, 'Extensions')) == 1
            assert plg.import_file('passwords', 'tests/chrome-password.csv') == 4
            members = plg.getmembers()
            assert {m.category for m in members} == set(Chrome.categories)
            bm = plg.get(('bookmarks', 'Example'))
            assert bm.data['url'] == 'https://www.example.com/'
            assert bm.data['folder'] == 'Bookmarks bar'
            nested = plg.get(('bookmarks', 'Toto'))
            assert nested.data['folder'] == 'Bookmarks bar/Search'
            assert plg.get(('autofill', 'email')).data['value'] == 'user1@example.com'
            addr = plg.get(('addresses', 'John Doe'))
            assert addr.data['email'] == 'john.doe@example.com'
            assert addr.data['phone'] == '+33123456789'
            assert addr.data['street_address'] == '1 rue du Code'
            assert addr.data['city'] == 'Paris'
            assert addr.data['zipcode'] == '75001'
            assert addr.data['country'] == 'FR'
            assert addr.data['guid'] == 'guid1'
            assert addr.data['use_count'] == 4
            assert addr.data['date_modified'].year == 2020
            assert addr.data['date_last_used'].year == 2020
            assert plg.get(('history', 'https://www.example.com/')).data['visit_count'] == 4
            assert plg.get(('search', 'DuckDuckGo')).data['keyword'] == 'duckduckgo.com'
            assert plg.get(('extensions', 'uBlock Origin')).data['id'] == \
                'cjpalhdlnbpafiamejdnhcphjbkeijigm'
            assert plg.get(('passwords', 'tata.com')).data['password'] == '123456'
            with pytest.raises(IndexError):
                plg.add(plg.Info(name='Example', category='bookmarks', data={}), replace=False)

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            assert len(plg.getmembers()) == 14
            assert plg.get(('passwords', 'tata.com')).data['password'] == '123456'
            public = plg.get(('passwords', 'tata.com')).to_public()
            assert 'password' not in public.data
            with pytest.raises(ValueError):
                plg.add(plg.Info(name='bad', category='badcat', data={}))


def test_plugin_chrome_replace_and_delete(chrome_profile):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(os.path.dirname(chrome_profile), 'test_chrome2.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            bookmarks = os.path.join(chrome_profile, 'Bookmarks')
            plg.import_file('bookmarks', bookmarks)
            plg.import_file('bookmarks', bookmarks)
            names = sorted(m.name for m in plg.getmembers(category='bookmarks'))
            assert names == ['Example', 'Example#2', 'Toto', 'Toto#2']
            plg.delete(plg.get(('bookmarks', 'Example#2')).to_public())
            assert [m.name for m in plg.getmembers(category='bookmarks')] == ['Example', 'Toto', 'Toto#2']
            info = plg.Info(name='Added', category='bookmarks', data={'url': 'https://new.example/'})
            plg.add(info, replace=False)
            plg.add(info)
            assert plg.get(('bookmarks', 'Added')).data['url'] == 'https://new.example/'
            assert len(plg.getmembers(category='autofill')) == 0


def test_plugin_chrome_addresses_layouts(chrome_profile, random_path):
    """The two other layouts of the Chromium addresses (legacy and 113-133)"""
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_chrome_layouts.stzf')

    legacy = os.path.join(random_path, 'legacy-webdata')
    conn = sqlite3.connect(legacy)
    conn.execute('CREATE TABLE autofill_profiles (guid VARCHAR PRIMARY KEY, company_name VARCHAR, '
        'street_address VARCHAR, dependent_locality VARCHAR, city VARCHAR, state VARCHAR, '
        'zipcode VARCHAR, sorting_code VARCHAR, country_code VARCHAR, date_modified INTEGER, '
        'use_date INTEGER, use_count INTEGER DEFAULT 0)')
    conn.execute('CREATE TABLE autofill_profile_names (guid VARCHAR, first_name VARCHAR, '
        'middle_name VARCHAR, last_name VARCHAR, full_name VARCHAR)')
    conn.execute('CREATE TABLE autofill_profile_emails (guid VARCHAR, email VARCHAR)')
    conn.execute('CREATE TABLE autofill_profile_phones (guid VARCHAR, number VARCHAR)')
    conn.execute("INSERT INTO autofill_profiles (guid, company_name, street_address, city, zipcode, "
        "country_code, date_modified, use_count) VALUES "
        "('guid2', 'Example SARL', '2 avenue du Test', 'Lyon', '69001', 'FR', 1600000002, 2)")
    conn.execute("INSERT INTO autofill_profile_names (guid, first_name, last_name, full_name) "
        "VALUES ('guid2', 'Jeanne', 'Dame', 'Jeanne Dame')")
    conn.execute("INSERT INTO autofill_profile_emails (guid, email) "
        "VALUES ('guid2', 'jeanne.dame@example.com')")
    conn.execute("INSERT INTO autofill_profile_phones (guid, number) "
        "VALUES ('guid2', '+33412345678')")
    conn.commit()
    conn.close()

    local = os.path.join(random_path, 'local-webdata')
    conn = sqlite3.connect(local)
    conn.execute('CREATE TABLE local_addresses (guid VARCHAR PRIMARY KEY, date_modified INTEGER, '
        'use_date INTEGER, use_count INTEGER DEFAULT 0)')
    conn.execute('CREATE TABLE local_addresses_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR)')
    conn.execute("INSERT INTO local_addresses (guid, date_modified, use_date, use_count) "
        "VALUES ('guid3', 1600000003, 0, 1)")
    conn.execute("INSERT INTO local_addresses_type_tokens (guid, type, value) VALUES "
        "('guid3', 7, 'Jean Dupont'), ('guid3', 9, 'jean.dupont@example.com'), "
        "('guid3', 77, '3 boulevard du Code')")
    conn.commit()
    conn.close()

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            assert plg.import_file('addresses', legacy) == 1
            assert plg.import_file('addresses', local) == 1
            legacy_addr = plg.get(('addresses', 'Jeanne Dame'))
            assert legacy_addr.data['full_name'] == 'Jeanne Dame'
            assert legacy_addr.data['organization'] == 'Example SARL'
            assert legacy_addr.data['email'] == 'jeanne.dame@example.com'
            assert legacy_addr.data['phone'] == '+33412345678'
            assert legacy_addr.data['city'] == 'Lyon'
            assert legacy_addr.data['use_count'] == 2
            local_addr = plg.get(('addresses', 'Jean Dupont'))
            assert local_addr.data['email'] == 'jean.dupont@example.com'
            assert local_addr.data['street_address'] == '3 boulevard du Code'
            assert 'date_last_used' not in local_addr.data
            assert local_addr.data['date_modified'].year == 2020

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            assert len(plg.getmembers(category='addresses')) == 2


def test_plugin_chrome_errors(chrome_profile):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(os.path.dirname(chrome_profile), 'test_chrome3.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            with pytest.raises(ValueError):
                plg.import_file('badcategory', 'whatever')
            with pytest.raises(FileNotFoundError):
                plg.import_file('bookmarks', 'does-not-exist')
            with pytest.raises(ValueError):
                plg.add('not a ChromeInfo')
            with pytest.raises(KeyError):
                plg.get(('bookmarks', 'unknown'))


def test_plugin_chrome_discover(chrome_profile):
    plg = Chrome()
    found = plg.discover(chrome_profile)
    assert found['bookmarks'] == os.path.join(chrome_profile, 'Bookmarks')
    assert found['autofill'] == found['search']
    assert found['addresses'] == found['search']
    assert found['history'].endswith('History')
    assert found['preferences'].endswith('Preferences')
    assert found['extensions'].endswith('Extensions')
    assert found['passwords'] is None
    with pytest.raises(FileNotFoundError):
        plg.discover(os.path.join(chrome_profile, 'nowhere'))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Chrome, 'default_profile', classmethod(lambda cls: chrome_profile))
        assert plg.discover()['bookmarks'] == os.path.join(chrome_profile, 'Bookmarks')


def test_chrome_ls_categories_and_scan(coffer_conf, chrome_profile):
    runner = CliRunner()
    result = runner.invoke(pycoffer.plugins.chrome_cli.categories, [])
    assert result.exit_code == 0
    for category in Chrome.categories:
        assert category in result.output

    result = runner.invoke(pycoffer.plugins.chrome_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', chrome_profile, '--list-only'])
    assert result.exit_code == 0
    assert 'would import' in result.output
    assert 'passwords: not available' in result.output

    result = runner.invoke(pycoffer.plugins.chrome_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', chrome_profile])
    assert result.exit_code == 0
    assert 'bookmarks: imported 2 entries' in result.output
    assert 'history: imported 2 entries' in result.output

    result = runner.invoke(pycoffer.plugins.chrome_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test'])
    assert result.exit_code == 0
    assert 'bookmarks Example' in result.output

    result = runner.invoke(pycoffer.plugins.chrome_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'history'])
    assert result.exit_code == 0
    assert 'bookmarks' not in result.output

    result = runner.invoke(pycoffer.plugins.chrome_cli.show,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'autofill', '--name', 'email'])
    assert result.exit_code == 0
    assert 'user1@example.com' in result.output

    result = runner.invoke(pycoffer.plugins.chrome_cli.delete,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'bookmarks', '--name', 'Example'])
    assert result.exit_code == 0
    result = runner.invoke(pycoffer.plugins.chrome_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'bookmarks'])
    assert 'Example' not in result.output


def test_chrome_import_cli(coffer_conf):
    runner = CliRunner()
    result = runner.invoke(pycoffer.plugins.chrome_cli.import_,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'passwords',
         '--file', 'tests/chrome-password.csv'])
    assert result.exit_code == 0
    assert 'Imported 4 passwords entries' in result.output
    result = runner.invoke(pycoffer.plugins.chrome_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'passwords'])
    assert 'passwords tata.com' in result.output
    result = runner.invoke(pycoffer.plugins.chrome_cli.show,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'passwords',
         '--name', 'tata.com'])
    assert result.exit_code == 0
    assert 'password: 123456' in result.output
