# -*- encoding: utf-8 -*-
"""Tests for the firefox plugin

"""
import json
import os
import sqlite3

import pytest
from click.testing import CliRunner
from nacl import utils
from nacl.secret import SecretBox

import pycoffer.plugins.firefox_cli
from pycoffer import Coffer
from pycoffer.plugins.firefox import Firefox
from naclfile.tar import TarFile as TarZstdNaclFile


@pytest.fixture
def firefox_profile(random_path):
    """Build a fake Firefox profile directory"""
    profile = os.path.join(random_path, 'firefox', 'abcd1234.default-release')
    os.makedirs(profile)

    conn = sqlite3.connect(os.path.join(profile, 'places.sqlite'))
    conn.execute('CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url VARCHAR NOT NULL, '
        'title VARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0, '
        'last_visit_date INTEGER)')
    conn.execute("INSERT INTO moz_places (url, title, visit_count, last_visit_date, hidden) "
        "VALUES ('https://www.example.com/', 'Example', 4, 1500000000000000, 0)")
    conn.execute("INSERT INTO moz_places (url, title, visit_count, last_visit_date, hidden) "
        "VALUES ('https://www.totoaucongo.com/', 'Toto', 1, 1500000000000001, 0)")
    conn.execute('CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, '
        'parent INTEGER, title VARCHAR, fk INTEGER, dateAdded INTEGER)')
    conn.execute("INSERT INTO moz_bookmarks (id, type, parent, title) "
        "VALUES (1, 2, 0, 'root')")
    conn.execute("INSERT INTO moz_bookmarks (id, type, parent, title) "
        "VALUES (2, 2, 1, 'menu')")
    conn.execute("INSERT INTO moz_bookmarks (id, type, parent, title) "
        "VALUES (3, 2, 2, 'toolbar')")
    conn.execute("INSERT INTO moz_bookmarks (id, type, parent, title, fk, dateAdded) "
        "VALUES (4, 1, 3, 'Example', 1, 1500000000000000)")
    conn.execute("INSERT INTO moz_bookmarks (id, type, parent, title, fk, dateAdded) "
        "VALUES (5, 1, 2, 'Toto', 2, 1500000000000001)")
    conn.commit()
    conn.close()

    conn = sqlite3.connect(os.path.join(profile, 'formhistory.sqlite'))
    conn.execute('CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname VARCHAR, '
        'value VARCHAR, timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER)')
    conn.execute("INSERT INTO moz_formhistory (fieldname, value, timesUsed, firstUsed, lastUsed) "
        "VALUES ('email', 'user1@example.com', 3, 1500000000000000, 1500000000000001)")
    conn.execute('CREATE TABLE moz_addresses (guid VARCHAR PRIMARY KEY, "given-name" VARCHAR, '
        '"additional-name" VARCHAR, "family-name" VARCHAR, name VARCHAR, organization VARCHAR, '
        '"street-address" VARCHAR, "address-level1" VARCHAR, "address-level2" VARCHAR, '
        '"address-level3" VARCHAR, "postal-code" VARCHAR, country VARCHAR, tel VARCHAR, '
        'email VARCHAR, timeCreated INTEGER, timeLastUsed INTEGER, timesUsed INTEGER)')
    conn.execute('INSERT INTO moz_addresses (guid, "given-name", "family-name", name, '
        'organization, "street-address", "address-level2", "postal-code", country, tel, '
        'email, timeCreated, timeLastUsed, timesUsed) VALUES '
        "('guid1', 'Jean', 'Dupont', 'Jean Dupont', 'Example SARL', '1 rue du Code', "
        "'Paris', '75001', 'FR', '+33123456789', 'jean.dupont@example.com', "
        "1500000000000, 1500000000001, 2)")
    conn.commit()
    conn.close()

    with open(os.path.join(profile, 'prefs.js'), 'wt', encoding='utf-8') as f:
        f.write('// a comment\n')
        f.write('user_pref("browser.startup.homepage", "https://www.example.com/");\n')
        f.write('user_pref("browser.session.restore", true);\n')
        f.write('user_pref("network.buffer.cache.size", 32768);\n')

    extensions = {'addons': [
        {'id': 'uBlock0@raymondhill.net', 'version': '1.59.0', 'active': True,
         'type': 'webextension', 'visible': True,
         'defaultLocale': {'name': 'uBlock Origin', 'description': 'An efficient blocker'}},
        {'id': 'adblocker@adblocker.org', 'version': '3.0', 'active': False,
         'type': 'webextension', 'visible': True,
         'defaultLocale': {'name': 'Adblock', 'description': ''}},
    ]}
    with open(os.path.join(profile, 'extensions.json'), 'wt', encoding='utf-8') as f:
        json.dump(extensions, f)

    csv_path = os.path.join(random_path, 'firefox-passwords.csv')
    with open(csv_path, 'wt', encoding='utf-8') as f:
        f.write('"url","username","password","httpRealm","formActionOrigin","guid",'
            '"timeCreated","timeLastUsed","timePasswordChanged"\n')
        f.write('"https://www.example.com/","user1","azerty",,,'
            '"{guid1}","1500000000000000","1500000000000000","1500000000000000"\n')
        f.write('"https://www.totoaucongo.com/","user","123456",,"https://www.totoaucongo.com/login",'
            '"{guid2}","1500000000000000","1500000000000000","1500000000000000"\n')

    return profile


def test_plugin_firefox_addresses_json(firefox_profile, random_path):
    """The saved addresses of the recent Firefox versions (autofill-profiles.json)"""
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_firefox_addresses.stzf')
    profiles_json = os.path.join(firefox_profile, 'autofill-profiles.json')
    with open(profiles_json, 'wt', encoding='utf-8') as f:
        json.dump({'version': 1, 'addresses': [
            {'guid': 'guid2', 'name': 'Jeanne Dame', 'street-address': '2 avenue du Test',
             'address-level2': 'Lyon', 'postal-code': '69001', 'country': 'FR',
             'email': 'jeanne.dame@example.com', 'timeCreated': 1500000000000,
             'timeLastUsed': 1500000000001, 'timesUsed': 1},
        ], 'creditCards': []}, f)

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('firefox') as plg:
            assert plg.import_file('addresses', profiles_json) == 1
            addr = plg.get(('addresses', 'Jeanne Dame'))
            assert addr.data['email'] == 'jeanne.dame@example.com'
            assert addr.data['street_address'] == '2 avenue du Test'
            assert addr.data['address_level2'] == 'Lyon'
            assert addr.data['use_count'] == 1
            assert addr.data['date_created'].year == 2017


def test_firefox_lib(firefox_profile, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_firefox.stzf')
    places = os.path.join(firefox_profile, 'places.sqlite')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('firefox') as plg:
            assert plg.import_file('bookmarks', places) == 2
            assert plg.import_file('history', places) == 2
            assert plg.import_file('addresses', os.path.join(firefox_profile, 'formhistory.sqlite')) == 1
            assert plg.import_file('autofill', os.path.join(firefox_profile, 'formhistory.sqlite')) == 1
            assert plg.import_file('preferences', os.path.join(firefox_profile, 'prefs.js')) == 1
            assert plg.import_file('extensions', os.path.join(firefox_profile, 'extensions.json')) == 2
            assert plg.import_file('passwords', os.path.join(random_path, 'firefox-passwords.csv')) == 2

            bm = plg.get(('bookmarks', 'Example'))
            assert bm.data['url'] == 'https://www.example.com/'
            assert bm.data['folder'] == 'menu/toolbar'
            assert plg.get(('bookmarks', 'Toto')).data['folder'] == 'menu'
            hist = plg.get(('history', 'https://www.example.com/'))
            assert hist.data['visit_count'] == 4
            assert hist.data['last_visit'].year == 2017
            assert plg.get(('autofill', 'email')).data['value'] == 'user1@example.com'
            addr = plg.get(('addresses', 'Jean Dupont'))
            assert addr.data['email'] == 'jean.dupont@example.com'
            assert addr.data['tel'] == '+33123456789'
            assert addr.data['street_address'] == '1 rue du Code'
            assert addr.data['address_level2'] == 'Paris'
            assert addr.data['postal_code'] == '75001'
            assert addr.data['country'] == 'FR'
            assert addr.data['organization'] == 'Example SARL'
            assert addr.data['given_name'] == 'Jean'
            assert addr.data['family_name'] == 'Dupont'
            assert addr.data['use_count'] == 2
            assert addr.data['date_created'].year == 2017
            assert addr.data['date_last_used'].year == 2017
            prefs = plg.get(('preferences', 'preferences')).data
            assert prefs['browser.startup.homepage'] == 'https://www.example.com/'
            assert prefs['browser.session.restore'] is True
            assert prefs['network.buffer.cache.size'] == 32768
            assert plg.get(('extensions', 'uBlock Origin')).data['id'] == 'uBlock0@raymondhill.net'
            assert plg.get(('extensions', 'uBlock Origin')).data['active'] is True
            pwd = plg.get(('passwords', 'www.example.com'))
            assert pwd.data['password'] == 'azerty'
            assert pwd.data['username'] == 'user1'

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile, container_params={'secret_key': key}) as ff:
        with ff.plugin('firefox') as plg:
            assert len(plg.getmembers()) == 11
            assert plg.get(('passwords', 'www.example.com')).data['password'] == 'azerty'
            assert 'password' not in plg.get(('passwords', 'www.example.com')).to_public().data


def test_firefox_errors(firefox_profile):
    with open(firefox_profile + '.noprefs', 'wt', encoding='utf-8') as f:
        f.write('not a pref file\n')
    plg = Firefox()
    with pytest.raises(ValueError):
        plg.import_file('preferences', firefox_profile + '.noprefs')
    with pytest.raises(ValueError):
        plg.import_file('badcategory', 'whatever')
    with pytest.raises(FileNotFoundError):
        plg.import_file('bookmarks', 'does-not-exist')
    bad_csv = firefox_profile + '.badcsv'
    with open(bad_csv, 'wt', encoding='utf-8') as f:
        f.write('"name","login"\n')
        f.write('"x","y"\n')
    with pytest.raises(ValueError):
        plg.import_file('passwords', bad_csv)


def test_firefox_discover(firefox_profile):
    plg = Firefox()
    found = plg.discover(firefox_profile)
    assert found['bookmarks'] == found['history']
    assert found['bookmarks'].endswith('places.sqlite')
    assert found['autofill'].endswith('formhistory.sqlite')
    assert found['preferences'].endswith('prefs.js')
    assert found['extensions'].endswith('extensions.json')
    assert found['passwords'] is None
    with pytest.raises(FileNotFoundError):
        plg.discover(os.path.join(firefox_profile, 'nowhere'))


def test_firefox_default_profile(random_path, monkeypatch):
    base = os.path.join(random_path, 'firefox')
    profile = os.path.join(base, 'abcd1234.default-release')
    os.makedirs(profile)
    with open(os.path.join(profile, 'places.sqlite'), 'wt') as f:
        f.write('')
    with open(os.path.join(base, 'profiles.ini'), 'wt') as f:
        f.write('[Install4F96D1932A9F858E]\nDefault=abcd1234.default-release\n')
        f.write('[Profile1]\nName=default\nIsRelative=1\nPath=abcd1234.default-release\nDefault=1\n')
    monkeypatch.setattr(Firefox, 'profiles_base', staticmethod(lambda: base))
    assert Firefox().default_profile() == profile
    monkeypatch.setattr(Firefox, 'profiles_base', staticmethod(lambda: os.path.join(random_path, 'nowhere')))
    assert Firefox().default_profile() is None


def test_firefox_cli(coffer_conf, firefox_profile, random_path):
    runner = CliRunner()
    result = runner.invoke(pycoffer.plugins.firefox_cli.categories, [])
    assert result.exit_code == 0
    for category in Firefox.categories:
        assert category in result.output

    result = runner.invoke(pycoffer.plugins.firefox_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', firefox_profile, '--list-only'])
    assert result.exit_code == 0
    assert 'would import' in result.output
    assert 'passwords: not available' in result.output

    result = runner.invoke(pycoffer.plugins.firefox_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', firefox_profile])
    assert result.exit_code == 0
    assert 'bookmarks: imported 2 entries' in result.output
    assert 'history: imported 2 entries' in result.output

    result = runner.invoke(pycoffer.plugins.firefox_cli.import_,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'passwords',
         '--file', os.path.join(random_path, 'firefox-passwords.csv')])
    assert result.exit_code == 0
    assert 'Imported 2 passwords entries' in result.output

    result = runner.invoke(pycoffer.plugins.firefox_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test'])
    assert result.exit_code == 0
    assert 'bookmarks Example' in result.output
    assert 'passwords www.example.com' in result.output

    result = runner.invoke(pycoffer.plugins.firefox_cli.show,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'passwords',
         '--name', 'www.example.com'])
    assert result.exit_code == 0
    assert 'password: azerty' in result.output

    result = runner.invoke(pycoffer.plugins.firefox_cli.delete,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'bookmarks', '--name', 'Example'])
    assert result.exit_code == 0
    result = runner.invoke(pycoffer.plugins.firefox_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'bookmarks'])
    assert 'Example' not in result.output
