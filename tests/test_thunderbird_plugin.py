# -*- encoding: utf-8 -*-
"""Tests for the thunderbird plugin

"""
import json
import os
import sqlite3
import sys
from types import SimpleNamespace

import pytest
from click.testing import CliRunner
from nacl import utils
from nacl.secret import SecretBox

import pycoffer.plugins.thunderbird_cli
from pycoffer import Coffer
from pycoffer.plugins.thunderbird import Thunderbird
from naclfile.tar import TarFile as TarZstdNaclFile


MBOX = b'From - Mon Jan 01 00:00:00 2024\n'
MBOX += b'From: alice@example.com\nSubject: Hello\n\nHi Bob\n\n'
MBOX += b'From - Mon Jan 01 00:01:00 2024\n'
MBOX += b'From: bob@example.com\nSubject: Re: Hello\n\nHi Alice\n\n'


@pytest.fixture
def thunderbird_profile(random_path):
    """Build a fake Thunderbird profile directory"""
    profile = os.path.join(random_path, 'thunderbird', 'abcd1234.default')
    os.makedirs(profile)

    with open(os.path.join(profile, 'prefs.js'), 'wt', encoding='utf-8') as f:
        f.write('user_pref("mail.identity.id1.fullName", "Alice A.");\n')
        f.write('user_pref("mail.server.server1.type", "imap");\n')

    with open(os.path.join(profile, 'extensions.json'), 'wt', encoding='utf-8') as f:
        json.dump({'addons': [
            {'id': 'tb@example.com', 'version': '1.0', 'active': True,
             'defaultLocale': {'name': 'Tb Ext', 'description': 'A test addon'}},
        ]}, f)

    conn = sqlite3.connect(os.path.join(profile, 'abook.sqlite'))
    conn.execute('CREATE TABLE properties (card TEXT, name TEXT, value TEXT)')
    conn.executemany('INSERT INTO properties VALUES (?, ?, ?)', [
        ('card-1', 'DisplayName', 'Bob B.'),
        ('card-1', 'PrimaryEmail', 'bob@example.com'),
        ('card-2', 'PrimaryEmail', 'carol@example.com'),
        ('card-2', 'FirstName', 'Carol'),
    ])
    conn.execute('CREATE TABLE lists (uid TEXT PRIMARY KEY, name TEXT, '
        'nickName TEXT, description TEXT)')
    conn.execute("INSERT INTO lists VALUES ('list-1', 'Friends', 'amis', 'My friends')")
    conn.execute('CREATE TABLE list_cards (list TEXT, card TEXT)')
    conn.execute("INSERT INTO list_cards VALUES ('list-1', 'card-1')")
    conn.commit()
    conn.close()

    os.makedirs(os.path.join(profile, 'calendar-data'))
    conn = sqlite3.connect(os.path.join(profile, 'calendar-data', 'local.sqlite'))
    conn.execute('CREATE TABLE cal_events (cal_id TEXT, id TEXT, title TEXT, '
        'event_start INTEGER, event_end INTEGER)')
    conn.execute("INSERT INTO cal_events VALUES ('cal', 'evt-1', 'Meeting', "
        '1700000000000000, 1700003600000000)')
    conn.execute('CREATE TABLE cal_todos (cal_id TEXT, id TEXT, title TEXT, '
        'todo_entry INTEGER, todo_due INTEGER)')
    conn.execute("INSERT INTO cal_todos VALUES ('cal', 'todo-1', 'Write report', "
        '1700000000000000, NULL)')
    conn.commit()
    conn.close()

    mail = os.path.join(profile, 'ImapMail', 'imap.example.com')
    os.makedirs(mail)
    with open(os.path.join(mail, 'INBOX'), 'wb') as f:
        f.write(MBOX)
    with open(os.path.join(mail, 'INBOX.msf'), 'wb') as f:
        f.write(b'an index file\n')
    mail_local = os.path.join(profile, 'Mail', 'Local Folders')
    os.makedirs(mail_local)
    with open(os.path.join(mail_local, 'Archives'), 'wb') as f:
        f.write(MBOX)
    with open(os.path.join(profile, 'logins.json'), 'wt', encoding='utf-8') as f:
        json.dump({'logins': [
            {'hostname': 'https://www.example.com',
             'encryptedUsername': 'MDIEEPgAAAAAAAAAAAAAAAAAAAEw',
             'encryptedPassword': 'MDIEEPgAAAAAAAAAAAAAAAAAAAEw'}],
            'disabledHosts': []}, f)
    with open(os.path.join(profile, 'key4.db'), 'wb') as f:
        f.write(b'key4 database bytes')
    return profile


def test_thunderbird_lib(thunderbird_profile):
    plg = Thunderbird()
    found = plg.discover(thunderbird_profile)
    assert found['preferences'].endswith('prefs.js')
    assert found['addressbook'].endswith('abook.sqlite')
    assert found['calendar'].endswith('local.sqlite')
    assert found['mail'] == thunderbird_profile
    assert found['passwords'].endswith('logins.json')
    assert plg.import_file('preferences', found['preferences']) == 1
    assert plg.import_file('extensions', found['extensions']) == 1
    assert plg.import_file('addressbook', found['addressbook']) == 3
    assert plg.import_file('calendar', found['calendar']) == 2
    assert plg.import_file('mail', found['mail']) == 2
    assert plg.import_file('passwords', found['passwords']) == 1

    prefs = plg.get(('preferences', 'preferences')).data
    assert prefs['mail.identity.id1.fullName'] == 'Alice A.'
    assert plg.get(('extensions', 'Tb Ext')).data['active'] is True
    bob = plg.get(('addressbook', 'Bob B.')).data
    assert bob['PrimaryEmail'] == 'bob@example.com'
    friends = plg.get(('addressbook', 'Friends')).data
    assert friends['members'] == ['card-1']
    meeting = plg.get(('calendar', 'Meeting')).data
    assert meeting['event'] is True and meeting['start'].year == 2023
    inbox = plg.get(('mail', os.path.join('imap.example.com', 'INBOX'))).data
    assert inbox['messages'] == 2
    assert inbox['content'] == MBOX
    logins = plg.get(('passwords', 'logins')).data
    assert logins['logins']['logins'][0]['hostname'] == 'https://www.example.com'
    assert logins['key4'] == b'key4 database bytes'


def test_thunderbird_mail_single_file_and_msf(thunderbird_profile):
    plg = Thunderbird()
    archives = os.path.join(thunderbird_profile, 'Mail', 'Local Folders', 'Archives')
    assert plg.import_file('mail', archives) == 1
    entry = plg.getmembers(category='mail')[0]
    assert entry.name == 'Archives'
    msf = os.path.join(thunderbird_profile, 'ImapMail', 'imap.example.com', 'INBOX.msf')
    assert plg.import_file('mail', msf) == 0


def test_thunderbird_passwords_without_key4(thunderbird_profile, tmp_path):
    plg = Thunderbird()
    logins = os.path.join(thunderbird_profile, 'logins.json')
    moved = tmp_path / 'logins.json'
    moved.write_text(open(logins, encoding='utf-8').read())
    assert plg.import_file('passwords', str(moved)) == 1
    data = plg.get(('passwords', 'logins')).data
    assert 'key4' not in data


def test_thunderbird_errors(thunderbird_profile):
    plg = Thunderbird()
    with pytest.raises(ValueError):
        plg.import_file('badcategory', 'whatever')
    with pytest.raises(FileNotFoundError):
        plg.import_file('mail', 'does-not-exist')
    with pytest.raises(FileNotFoundError):
        plg.discover(os.path.join(thunderbird_profile, 'nowhere'))
    with pytest.raises(ValueError):
        plg.add('not a ThunderbirdInfo')


def test_thunderbird_profiles_base_platforms(monkeypatch):
    home = os.path.expanduser('~')
    with monkeypatch.context() as m:
        m.setenv('APPDATA', os.path.join(home, 'RAD'))
        m.setattr(os, 'name', 'nt')
        assert Thunderbird.profiles_base().endswith(os.path.join('RAD', 'Thunderbird'))
    with monkeypatch.context() as m:
        m.setattr(os, 'name', 'posix')
        m.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
        assert Thunderbird.profiles_base().endswith(os.path.join('Library', 'Thunderbird'))
    if sys.platform.startswith('linux'):
        assert Thunderbird.profiles_base().endswith('.thunderbird')

def test_thunderbird_profiles_and_default(random_path, monkeypatch):
    base = os.path.join(random_path, 'tb')
    profile = os.path.join(base, 'abcd1234.default')
    os.makedirs(profile)
    with open(os.path.join(profile, 'prefs.js'), 'wt') as f:
        f.write('')
    monkeypatch.setattr(Thunderbird, 'profiles_base', staticmethod(lambda: base))
    plg = Thunderbird()
    assert plg.profiles() == [profile]
    assert plg.default_profile() == profile
    assert plg.profile_info(profile) == {'name': '', 'email': ''}
    monkeypatch.setattr(Thunderbird, 'profiles_base', staticmethod(
        lambda: os.path.join(random_path, 'nowhere')))
    assert plg.profiles() == []
    assert plg.default_profile() is None


def test_thunderbird_discover_without_profile(monkeypatch):
    monkeypatch.setattr(Thunderbird, 'default_profile', lambda self: None)
    with pytest.raises(FileNotFoundError):
        Thunderbird().discover()


def test_thunderbird_plugin_roundtrip(thunderbird_profile, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(os.path.dirname(thunderbird_profile), 'test_tb.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('thunderbird') as plg:
            plg.import_file('mail', os.path.join(thunderbird_profile, 'ImapMail'))
            plg.import_file('passwords',
                os.path.join(thunderbird_profile, 'logins.json'))
    with Coffer(dataf, mode='r', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('thunderbird') as plg:
            inbox = plg.get(('mail', os.path.join('imap.example.com', 'INBOX')))
            assert inbox.data['content'] == MBOX
            assert plg.get(('passwords', 'logins')).data['key4'] == b'key4 database bytes'


def test_thunderbird_cli(coffer_conf, thunderbird_profile):
    runner = CliRunner()
    result = runner.invoke(pycoffer.plugins.thunderbird_cli.categories, [])
    assert result.exit_code == 0
    for category in Thunderbird.categories:
        assert category in result.output

    result = runner.invoke(pycoffer.plugins.thunderbird_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', thunderbird_profile,
         '--list-only'])
    assert result.exit_code == 0
    assert 'mail: would import' in result.output

    result = runner.invoke(pycoffer.plugins.thunderbird_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', thunderbird_profile])
    assert result.exit_code == 0
    assert 'addressbook: imported 3 entries' in result.output
    assert 'calendar: imported 2 entries' in result.output
    assert 'mail: imported 2 entries' in result.output
    assert 'passwords: imported 1 entries' in result.output

    result = runner.invoke(pycoffer.plugins.thunderbird_cli.ls,
        ['--conf', coffer_conf, '--coffer', 'test'])
    assert result.exit_code == 0
    assert 'addressbook Bob B.' in result.output
    assert 'mail' in result.output

    result = runner.invoke(pycoffer.plugins.thunderbird_cli.show,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'addressbook',
         '--name', 'Bob B.'])
    assert result.exit_code == 0
    assert 'PrimaryEmail: bob@example.com' in result.output

    result = runner.invoke(pycoffer.plugins.thunderbird_cli.delete,
        ['--conf', coffer_conf, '--coffer', 'test', '--category', 'addressbook',
         '--name', 'Bob B.'])
    assert result.exit_code == 0
