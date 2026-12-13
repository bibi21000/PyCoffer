"""Tests for the storage format of the browser plugins : the readable JSON
manifest in the coffer, the version of the client and the restore command
(standard formats and native files in another profile).

"""
import json
import os

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.applemail_cli  # noqa: F401
import pycoffer.plugins.chrome_cli  # noqa: F401
import pycoffer.plugins.thunderbird_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.applemail import AppleMail

MBOX_INBOX = b"From alice@example.com Fri Jan 02 00:00:00 2026\nSubject: hi\n\nbody\n\n"


@pytest.fixture
def chrome_profile(random_path, chromium_profile_factory):
    return chromium_profile_factory(os.path.join(random_path, 'chrome-profile'))


@pytest.fixture
def chrome_coffer(chrome_profile, random_path):
    """A coffer holding the data of the fake Chrome profile (+ its passwords)"""
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_restore.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            plg.import_file('bookmarks', os.path.join(chrome_profile, 'Bookmarks'))
            plg.import_file('history', os.path.join(chrome_profile, 'History'))
            plg.import_file('preferences', os.path.join(chrome_profile, 'Preferences'))
            plg.import_file('passwords', 'tests/chrome-password.csv')
    return key, dataf


def test_manifest_in_coffer(chrome_coffer, random_path):
    """The coffer holds a readable JSON manifest next to the pickle store"""
    key, dataf = chrome_coffer
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        manifest = json.loads(ff.read('.plugins/chrome.json'))
    assert manifest['plugin'] == 'chrome'
    assert manifest['format'] == 1
    names = {(e['category'], e['name']) for e in manifest['entries']}
    assert ('bookmarks', 'Example') in names
    assert ('history', 'https://www.example.com/') in names
    passwords = [e for e in manifest['entries'] if e['category'] == 'passwords']
    assert passwords
    assert all('password' not in e['data'] for e in passwords)
    example = [e for e in manifest['entries']
        if (e['category'], e['name']) == ('bookmarks', 'Example')][0]
    assert example['data']['url'] == 'https://www.example.com/'


def test_manifest_updated_on_delete(chrome_coffer, random_path):
    key, dataf = chrome_coffer
    with Coffer(dataf, mode='a', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            plg.delete(plg.get(('bookmarks', 'Example')).to_public())
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        manifest = json.loads(ff.read('.plugins/chrome.json'))
    assert ('bookmarks', 'Example') not in {(e['category'], e['name'])
        for e in manifest['entries']}


def test_no_manifest_without_changes(random_path):
    """No manifest is written while the store doesn't change"""
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'no_manifest.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        ff.write(b'pickled-data', '.plugins/chrome')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with pytest.raises(OSError):
            ff.read('.plugins/chrome.json')


def test_chrome_restore_standard_formats(chrome_coffer, random_path):
    key, dataf = chrome_coffer
    target = os.path.join(random_path, 'restored')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            written = plg.restore('bookmarks', target=target)
            assert written == [os.path.join(target, 'bookmarks.html')]
            html = open(written[0], encoding='utf-8').read()
            assert '<!DOCTYPE NETSCAPE-Bookmark-file-1>' in html
            assert '<DT><A HREF="https://www.example.com/">Example</A>' in html
            assert '<DT><H3>Bookmarks bar</H3>' in html

            written = plg.restore('history', target=target)
            data = json.loads(open(written[0], encoding='utf-8').read())
            assert data['plugin'] == 'chrome'
            assert data['entries'][0]['data']['visit_count'] >= 1

            written = plg.restore('passwords', target=target)
            assert written == [os.path.join(target, 'passwords.csv')]
            assert oct(os.stat(written[0]).st_mode & 0o777) == '0o600'
            lines = open(written[0], encoding='utf-8').read().strip().splitlines()
            assert lines[0] == 'name,url,username,password,note'
            assert len(lines) == 5


def test_chrome_restore_into_new_profile(chrome_coffer, random_path):
    """The native files are written in an other (empty) profile"""
    key, dataf = chrome_coffer
    target = os.path.join(random_path, 'other-profile')
    os.makedirs(target)
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            written = plg.restore('bookmarks', target=target, into_profile=True)
            assert os.path.join(target, 'Bookmarks') in written
            data = json.loads(open(os.path.join(target, 'Bookmarks'), encoding='utf-8').read())
            assert data['roots']['bookmark_bar']['children'][0]['url'] == \
                'https://www.example.com/'

            written = plg.restore('preferences', target=target, into_profile=True)
            assert os.path.join(target, 'Preferences') in written
            assert json.loads(open(os.path.join(target, 'Preferences'),
                encoding='utf-8').read())['homepage'] == 'https://www.example.com/'


def test_chrome_restore_never_overwrites(chrome_coffer, random_path, chrome_profile):
    """An existing native file of the target profile is never overwritten"""
    key, dataf = chrome_coffer
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            written = plg.restore('bookmarks', target=chrome_profile, into_profile=True)
            assert os.path.join(chrome_profile, 'Bookmarks') not in written
            assert os.path.join(chrome_profile, 'bookmarks.html') in written
            with open(os.path.join(chrome_profile, 'Bookmarks'), encoding='utf-8') as f:
                assert json.load(f)['roots']['bookmark_bar']['children'][0]['name'] == 'Example'


def test_chrome_version_in_coffer(chrome_profile, random_path):
    """The version of the browser is stored with the entries"""
    with open(os.path.join(os.path.dirname(chrome_profile), 'Last Version'), 'wt') as f:
        f.write('120.0.6099.129\n')
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_version.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            plg.import_file('bookmarks', os.path.join(chrome_profile, 'Bookmarks'))
            assert plg.get(('bookmarks', 'Example')).data['source_version'] == \
                'Chrome 120.0.6099.129'
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        manifest = json.loads(ff.read('.plugins/chrome.json'))
        example = [e for e in manifest['entries']
            if (e['category'], e['name']) == ('bookmarks', 'Example')][0]
        assert example['data']['source_version'] == 'Chrome 120.0.6099.129'


def test_chrome_restore_cli(coffer_conf, random_path):
    from click.testing import CliRunner
    target = os.path.join(random_path, 'cli-restored')
    runner = CliRunner()
    common = ['--conf', coffer_conf, '--coffer', 'test']
    result = runner.invoke(pycoffer.plugins.chrome_cli.import_,
        common + ['--category', 'passwords', '--file', 'tests/chrome-password.csv'])
    assert result.exit_code == 0
    result = runner.invoke(pycoffer.plugins.chrome_cli.restore,
        common + ['--category', 'passwords', '--to', target])
    assert result.exit_code == 0
    assert 'Restored' in result.output
    assert os.path.isfile(os.path.join(target, 'passwords.csv'))
    result = runner.invoke(pycoffer.plugins.chrome_cli.restore,
        common + ['--category', 'passwords', '--name', 'tata.com',
         '--to', os.path.join(random_path, 'cli-restored-2')])
    assert result.exit_code == 0
    result = runner.invoke(pycoffer.plugins.chrome_cli.restore,
        common + ['--category', 'passwords', '--name', 'does-not-exist',
         '--to', os.path.join(random_path, 'cli-restored-3')])
    assert result.exit_code != 0


def test_applemail_restore_mbox(random_path, monkeypatch):
    """The mail folders are restored as plain mbox files (readable by any client)"""
    base = os.path.join(random_path, 'Library', 'Mail')
    mbox_dir = os.path.join(base, 'V2', 'Mailboxes', 'INBOX.mbox')
    os.makedirs(mbox_dir)
    with open(os.path.join(mbox_dir, 'mbox'), 'wb') as f:
        f.write(MBOX_INBOX)
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_mail_restore.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            plg.import_file('mail', base)

    target = os.path.join(random_path, 'other-user', 'Mail')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('applemail') as plg:
            written = plg.restore('mail', target=os.path.join(random_path, 'plain'))
            assert written == [os.path.join(random_path, 'plain', 'V2', 'Mailboxes', 'INBOX.mbox')]
            assert open(written[0], 'rb').read() == MBOX_INBOX

            monkeypatch.setattr(os, 'name', 'posix')
            written = plg.restore('mail', target=target, into_profile=True)
            assert written == [os.path.join(target, 'V2', 'Mailboxes', 'INBOX.mbox', 'mbox')]
            assert open(written[0], 'rb').read() == MBOX_INBOX

            written = plg.restore('mail', target=target, into_profile=True)
            assert written == []


def test_thunderbird_restore_into_profile(random_path):
    """Thunderbird folders are restored in the 'Mail/Local Folders' tree"""
    import pycoffer.plugins.thunderbird as tb
    profile = os.path.join(random_path, 'tb-profile')
    plg = tb.Thunderbird()
    path = plg._mail_into_profile('Lists/mylist', MBOX_INBOX, profile)
    assert path == os.path.join(profile, 'Mail', 'Local Folders', 'Lists.sbd', 'mylist')
    assert open(path, 'rb').read() == MBOX_INBOX
    assert plg._mail_into_profile('Lists/mylist', MBOX_INBOX, profile) is None


def test_thunderbird_version(random_path):
    """The Thunderbird version is read from compatibility.ini"""
    profile = os.path.join(random_path, 'tb-profile')
    os.makedirs(profile)
    with open(os.path.join(profile, 'compatibility.ini'), 'wt') as f:
        f.write('[Compatibility]\nLastVersion=128.5.0_64bit\n')
    import pycoffer.plugins.thunderbird as tb
    assert tb.Thunderbird()._detect_version(os.path.join(profile, 'prefs.js')) == \
        'Thunderbird 128.5.0'
    assert tb.Thunderbird()._detect_version(profile) == 'Thunderbird 128.5.0'


def test_applemail_version_not_detected_outside_macos(random_path, monkeypatch):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    assert AppleMail()._detect_version(random_path) is None


def test_restore_errors(chrome_coffer, random_path):
    key, dataf = chrome_coffer
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('chrome') as plg:
            with pytest.raises(ValueError):
                plg.restore('unknown-category', target=random_path)
            with pytest.raises(ValueError):
                plg.restore('bookmarks', target=None)
            with pytest.raises(KeyError):
                plg.restore('bookmarks', name='does-not-exist', target=random_path)
