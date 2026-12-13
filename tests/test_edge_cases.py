# -*- encoding: utf-8 -*-
"""Edge cases : browsers plugins, config, locks, fido mocked flows

Everything here works without a browser or a key : files are faked, devices
are mocked. The goal is the error paths and the limits of the data.

"""
import json
import os
import secrets
import sqlite3
from types import SimpleNamespace
from unittest import mock

import pytest
from filelock import FileLock
from fido2.client import ClientError
from fido2.hid import CAPABILITY

from pycoffer import _lock_is_current, _locked_fd
from pycoffer.coffers.null import CofferNull
from pycoffer.config import Config
from pycoffer.plugins.browser import (Browser, BrowserInfo, BrowserInfoPublic,
    ChromiumBrowser, chrome_time, unix_micro_time)
from pycoffer.plugins.chrome import Chrome, ChromeInfo
from pycoffer.plugins.fido import Fido
from pycoffer.plugins.firefox import Firefox
from pycoffer.plugins.opera import Opera


# --------------------------------------------------------------------------
# browser.py : timestamps, store validation, base classes
# --------------------------------------------------------------------------

def test_chrome_time_limits():
    assert chrome_time(None) is None
    assert chrome_time(0) is None
    assert chrome_time(1).year == 1601
    assert chrome_time('13360000000000000').year == 2024
    assert chrome_time(10**20) is None

def test_unix_micro_time_limits():
    assert unix_micro_time(None) is None
    assert unix_micro_time(0) is None
    assert unix_micro_time(1).year == 1970
    assert unix_micro_time(10**20) is None

def test_browser_base_classes():
    assert Browser.Info is BrowserInfo
    assert Browser.InfoPublic is BrowserInfoPublic
    info = BrowserInfo(name='x', category='bookmarks', data={'password': 'p', 'url': 'u'})
    public = info.to_public()
    assert isinstance(public, BrowserInfoPublic)
    assert 'password' not in public.data
    assert public.data['url'] == 'u'

def test_browser_cli_lazy_loader():
    assert Chrome.cli() is not None
    assert Firefox.cli() is not None
    assert Opera.cli() is not None

@pytest.mark.parametrize('store', [
    1,
    {('bookmarks',): 'bad key'},
    {('bookmarks', 'x'): 'not an info'},
    {('badcat', 'x'): ChromeInfo(name='x', category='badcat', data={})},
    {('bookmarks', 'x'): ChromeInfo(name='x', category='bookmarks', data='not a dict')},
])
def test_browser_store_is_validated(store):
    with pytest.raises(ValueError):
        Chrome().store_load(store)

def test_browser_add_get_delete_edges():
    plg = Chrome()
    with pytest.raises(ValueError):
        plg.add(ChromeInfo(name='x', category='bookmarks', data='not a dict'))
    plg.add(ChromeInfo(name='x', category='bookmarks', data={'url': 'u'}))
    public = plg.get(plg.InfoPublic(name='x', category='bookmarks'))
    assert public.name == 'x'
    with pytest.raises(ValueError):
        plg.delete('not an info')
    with pytest.raises(KeyError):
        plg.delete(plg.InfoPublic(name='unknown', category='bookmarks'))

def test_browser_unique_name_deep_suffix():
    plg = Chrome()
    plg.store[('bookmarks', 'x')] = ChromeInfo(name='x', category='bookmarks', data={})
    plg.store[('bookmarks', 'x#2')] = ChromeInfo(name='x#2', category='bookmarks', data={})
    plg._add_entry('bookmarks', 'x', {'url': 'u'})
    assert ('bookmarks', 'x#3') in plg.store

def test_browser_import_file_errors(tmp_path):
    plg = Chrome()
    with pytest.raises(ValueError):
        plg.import_file('badcat', 'whatever')
    with pytest.raises(FileNotFoundError):
        plg.import_file('bookmarks', str(tmp_path / 'nope'))

def test_browser_report_filters_categories():
    plg = Chrome()
    found = {'bookmarks': 'b', 'history': 'h', 'passwords': None}
    assert list(plg._report(found, ('bookmarks',))) == [('bookmarks', 'b')]
    assert list(plg._report(found, None)) == [
        ('bookmarks', 'b'), ('history', 'h'), ('passwords', None)]

def test_chromiumbrowser_default_profile_not_implemented():
    with pytest.raises(NotImplementedError):
        ChromiumBrowser().default_profile()

# --------------------------------------------------------------------------
# browser.py : sqlite copy (with a pending -wal), bookmarks, extensions, csv
# --------------------------------------------------------------------------

def test_open_sqlite_copies_wal(tmp_path):
    db = tmp_path / 'Web Data'
    conn = sqlite3.connect(str(db))
    conn.execute('PRAGMA journal_mode=wal')
    conn.execute('CREATE TABLE t (x INTEGER)')
    conn.commit()
    conn.execute('INSERT INTO t VALUES (1)')
    rows = Chrome._open_sqlite(str(db), 'SELECT x FROM t')
    assert rows == []
    conn.rollback()
    conn.close()

def _write_bookmarks(path, children):
    data = {'roots': {'bookmark_bar': {'type': 'folder', 'name': 'bar', 'children': children}}}
    with open(path, 'wt', encoding='utf-8') as f:
        json.dump(data, f)
    return path

def test_import_bookmarks_weird_nodes(tmp_path):
    plg = Chrome()
    path = _write_bookmarks(tmp_path / 'Bookmarks', [
        None,
        'a string node',
        {'type': 'folder', 'name': 'empty'},
        {'type': 'url', 'name': '', 'url': 'https://noname.example/'},
        {'type': 'weird', 'name': '??'},
    ])
    assert plg.import_file('bookmarks', path) == 1
    assert plg.get(('bookmarks', 'https://noname.example/')).data['folder'] == 'bar'

def test_import_passwords_bad_header(tmp_path):
    plg = Chrome()
    path = tmp_path / 'passwords.csv'
    with open(path, 'wt', encoding='utf-8') as f:
        f.write('bad,url,username,password,note\na,b,c,d,e\n')
    with pytest.raises(ValueError):
        plg.import_file('passwords', path)

def _write_extensions(path, entries):
    os.makedirs(path, exist_ok=True)
    for name, content in entries.items():
        ext_dir = os.path.join(path, name, '1.0')
        os.makedirs(ext_dir)
        if content is not None:
            with open(os.path.join(ext_dir, 'manifest.json'), 'wt', encoding='utf-8') as f:
                f.write(content)
    return path

def test_import_extensions_edge_cases(tmp_path):
    plg = Chrome()
    path = _write_extensions(tmp_path / 'Extensions', {
        'nomanifest': None,
        'badjson': '{not json',
        'msg': json.dumps({'name': '__MSG_appName__', 'version': '1.0'}),
        'ok': json.dumps({'name': 'Good', 'version': '1.0', 'description': 'd'}),
    })
    with open(os.path.join(path, 'loosefile.txt'), 'wt') as f:
        f.write('I am a file\n')
    assert plg.import_file('extensions', path) == 2
    names = {member.name for member in plg.getmembers(category='extensions')}
    assert 'Good' in names
    assert 'msg' in names

# --------------------------------------------------------------------------
# chrome.py / opera.py : default profile on every platform
# --------------------------------------------------------------------------

def test_chrome_default_profile_platforms(monkeypatch):
    plg = Chrome()
    home = os.path.expanduser('~')
    with monkeypatch.context() as m:
        m.setenv('LOCALAPPDATA', os.path.join(home, 'LAD'))
        m.setattr(os, 'name', 'nt')
        assert plg.default_profile().endswith(
            os.path.join('LAD', 'Google', 'Chrome', 'User Data', 'Default'))
    with monkeypatch.context() as m:
        m.setattr(os, 'name', 'posix')
        m.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
        assert 'Library/Application Support/Google/Chrome/Default' in plg.default_profile()
    assert plg.default_profile().endswith(os.path.join('.config', 'google-chrome', 'Default'))

def test_opera_default_profile_platforms(monkeypatch):
    plg = Opera()
    home = os.path.expanduser('~')
    with monkeypatch.context() as m:
        m.setenv('APPDATA', os.path.join(home, 'RAD'))
        m.setattr(os, 'name', 'nt')
        assert plg.default_profile().endswith(
            os.path.join('RAD', 'Opera Software', 'Opera Stable'))
    with monkeypatch.context() as m:
        m.setattr(os, 'name', 'posix')
        m.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
        assert 'com.operasoftware.Opera' in plg.default_profile()
    assert plg.default_profile().endswith(os.path.join('.config', 'opera'))

# --------------------------------------------------------------------------
# firefox.py : profiles.ini, prefs.js, extensions.json
# --------------------------------------------------------------------------

def test_firefox_profiles_base_platforms(monkeypatch):
    home = os.path.expanduser('~')
    with monkeypatch.context() as m:
        m.setenv('APPDATA', os.path.join(home, 'RAD'))
        m.setattr(os, 'name', 'nt')
        assert Firefox.profiles_base().endswith(os.path.join('RAD', 'Mozilla', 'Firefox'))
    with monkeypatch.context() as m:
        m.setattr(os, 'name', 'posix')
        m.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
        assert 'Library/Application Support/Firefox' in Firefox.profiles_base()
    assert Firefox.profiles_base().endswith(os.path.join('.mozilla', 'firefox'))

def _write_profiles_ini(base, content):
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, 'profiles.ini'), 'wt', encoding='utf-8') as f:
        f.write(content)

def test_firefox_default_profile_install_section(tmp_path, monkeypatch):
    plg = Firefox()
    base = str(tmp_path / 'firefox')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: base)
    profile = os.path.join(base, 'abcd.default-release')
    os.makedirs(profile)
    with open(os.path.join(profile, 'places.sqlite'), 'wt') as f:
        f.write('')
    _write_profiles_ini(base, '[Install4F96D1932A9F858E]\nDefault=abcd.default-release\n')
    assert plg.default_profile() == profile

def test_firefox_default_profile_path_with_default_1(tmp_path, monkeypatch):
    plg = Firefox()
    base = str(tmp_path / 'firefox')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: base)
    profile = os.path.join(base, 'profiles', 'xyz.default')
    os.makedirs(profile)
    with open(os.path.join(profile, 'places.sqlite'), 'wt') as f:
        f.write('')
    _write_profiles_ini(base, '[Profile0]\nName=default\nIsRelative=1\n'
        'Path=profiles/xyz.default\nDefault=1\n')
    assert plg.default_profile() == profile

def test_firefox_default_profile_ignores_non_default_profiles(tmp_path, monkeypatch):
    plg = Firefox()
    base = str(tmp_path / 'firefox')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: base)
    os.makedirs(os.path.join(base, 'a.default'))
    _write_profiles_ini(base, '[Profile0]\nPath=a.default\nDefault=0\n')
    assert plg.default_profile() is None

def test_firefox_default_profile_falls_back_to_places_dir(tmp_path, monkeypatch):
    plg = Firefox()
    base = str(tmp_path / 'firefox')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: base)
    profile = os.path.join(base, 'zzz.default')
    os.makedirs(profile)
    with open(os.path.join(profile, 'places.sqlite'), 'wt') as f:
        f.write('')
    os.makedirs(os.path.join(base, 'aaa-empty'))
    _write_profiles_ini(base, '')
    assert plg.default_profile() == profile

def test_firefox_default_profile_absolute_path(tmp_path, monkeypatch):
    plg = Firefox()
    base = str(tmp_path / 'firefox')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: base)
    profile = str(tmp_path / 'elsewhere')
    os.makedirs(profile)
    _write_profiles_ini(base, f'[InstallX]\nDefault={profile}\n')
    assert plg.default_profile() == profile

def test_firefox_discover_without_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(Firefox, 'default_profile', lambda self: None)
    with pytest.raises(FileNotFoundError):
        Firefox().discover()

def test_firefox_prefs_bad_lines_are_skipped(tmp_path):
    plg = Firefox()
    path = tmp_path / 'prefs.js'
    with open(path, 'wt', encoding='utf-8') as f:
        f.write('user_pref("good.one", "value");\n')
        f.write('user_pref("bad.one", <not parseable>);\n')
        f.write('garbage line\n')
    assert plg.import_file('preferences', path) == 1
    assert plg.get(('preferences', 'preferences')).data == {'good.one': 'value'}

def test_firefox_extensions_list_format_and_garbage(tmp_path):
    plg = Firefox()
    path = tmp_path / 'extensions.json'
    with open(path, 'wt', encoding='utf-8') as f:
        json.dump([
            {'id': 'x@y', 'version': '1', 'active': True,
             'defaultLocale': {'name': 'X'}},
            'garbage',
            {'id': 'noname@y'},
        ], f)
    assert plg.import_file('extensions', path) == 2
    assert plg.get(('extensions', 'X')).data['active'] is True
    assert plg.get(('extensions', 'noname@y')).data['active'] is False

def test_firefox_bookmarks_parent_cycle_is_safe(tmp_path):
    plg = Firefox()
    path = tmp_path / 'places.sqlite'
    conn = sqlite3.connect(str(path))
    conn.execute('CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url VARCHAR)')
    conn.execute("INSERT INTO moz_places (url) VALUES ('https://www.example.com/')")
    conn.execute('CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, '
        'parent INTEGER, title VARCHAR, fk INTEGER, dateAdded INTEGER)')
    conn.execute("INSERT INTO moz_bookmarks VALUES (1, 2, 2, 'loop', NULL, NULL)")
    conn.execute("INSERT INTO moz_bookmarks VALUES (2, 2, 1, 'loop', NULL, NULL)")
    conn.execute("INSERT INTO moz_bookmarks VALUES (3, 1, 1, 'Example', 1, 1500000000000000)")
    conn.commit()
    conn.close()
    assert plg.import_file('bookmarks', path) == 1
    assert plg.get(('bookmarks', 'Example')).data['folder'] == 'loop/loop'

# --------------------------------------------------------------------------
# config.py
# --------------------------------------------------------------------------

def test_config_get_defaults():
    assert Config._get_defaults(parser={}) == {'ext': '.pcof', 'auth': 'file'}
    assert Config._get_defaults() == {'ext': '.pcof', 'auth': 'file'}

def test_config_generate_no_name_is_refused():
    with pytest.raises(ValueError):
        Config.generate(None, type='null')

def test_config_generate_no_type_is_refused():
    with pytest.raises(ValueError):
        Config.generate('test', type=None)

def test_config_generate_variants():
    ret = Config.generate('test', type='null', location='/tmp/x', backup='mybackup')
    assert ret['test']['type'] == 'null'
    assert ret['test']['location'] == '/tmp/x'
    assert ret['test']['backup'] == 'mybackup'

def test_config_generate_from_class_with_filename(tmp_path):
    conffile = tmp_path / 'defaults.yaml'
    with open(conffile, 'wt') as f:
        f.write('location: /from/defaults\n')
    ret = Config.generate('test', type='null', location=None, filename=str(conffile))
    assert ret['test']['type'] == 'null'
    assert Config.Defaults(str(conffile)) == {'ext': '.pcof', 'auth': 'file'}

def test_config_generate_instance(tmp_path):
    conffile = tmp_path / 'defaults.yaml'
    with open(conffile, 'wt') as f:
        f.write('location: /from/defaults\n')
    os.chmod(conffile, 0o600)
    conf = Config(str(conffile))
    assert conf.get_defaults() == {'ext': '.pcof', 'auth': 'file'}
    ret = conf.generate('test', type='null', location=None)
    assert ret['test']['type'] == 'null'
    assert 'location' not in ret['test']

# --------------------------------------------------------------------------
# pycoffer/__init__.py : locks on edge cases
# --------------------------------------------------------------------------

class _FakeLock:
    def __init__(self, fd=None, lock_file=None, old_style=False):
        if old_style:
            self._lock_file_fd = fd
        else:
            self._context = SimpleNamespace(lock_file_fd=fd)
        self.lock_file = lock_file

def test_locked_fd_styles():
    assert _locked_fd(_FakeLock(fd=42)) == 42
    assert _locked_fd(_FakeLock(fd=42, old_style=True)) == 42
    assert _locked_fd(_FakeLock(fd=None)) is None
    assert _locked_fd(object()) is None

def test_lock_is_current(tmp_path):
    path = tmp_path / 'lock'
    with open(path, 'wt') as f:
        f.write('')
    fd = os.open(path, os.O_RDONLY)
    try:
        assert _lock_is_current(_FakeLock(fd=fd, lock_file=str(path))) is True
    finally:
        os.close(fd)
    fd = os.open(path, os.O_RDONLY)
    os.unlink(path)
    try:
        assert _lock_is_current(_FakeLock(fd=fd, lock_file=str(path))) is False
    finally:
        os.close(fd)
    assert _lock_is_current(_FakeLock(fd=None, lock_file=str(path))) is True

def test_flock_release_safe_skips_when_not_ours(random_path):
    fname = os.path.join(random_path, 'f.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'a', 'a')
    holder = FileLock(fname + '.lock')
    holder.acquire()
    try:
        with CofferNull(fname, mode='r', lock_type='w') as ff2:
            assert ff2.read('a') == b'a'
            ff2._flock_release_safe()
        assert os.path.exists(fname + '.lock')
    finally:
        holder.release()
    ff3 = CofferNull(fname, mode='w').open()
    ff3.close()
    assert ff3._lockfile.is_locked is not True
    ff3._flock_release_safe()

# --------------------------------------------------------------------------
# fido.py : mocked flows (no key needed)
# --------------------------------------------------------------------------

def test_fido_get_client(mocker):
    client = mock.MagicMock()
    client.info = SimpleNamespace(extensions=['hmac-secret'])
    fake_module = SimpleNamespace(
        Fido2Client=mock.MagicMock(return_value=client),
        DefaultClientDataCollector=mock.MagicMock(),
    )
    mocker.patch.object(Fido, '_imp_fido2_client', fake_module)
    mocker.patch.object(Fido, '_imp_fido2_ctap2_extensions',
        SimpleNamespace(HmacSecretExtension=mock.MagicMock()))
    got, info = Fido.get_client('device', origin='rp', extra='kw')
    assert got is client and info is client.info
    args, kwargs = fake_module.Fido2Client.call_args
    assert args[0] == 'device' and kwargs['extra'] == 'kw'

def test_fido_get_devices(mocker):
    devices = [SimpleNamespace(capabilities=1), SimpleNamespace(capabilities=1)]
    fake_hid = SimpleNamespace(CtapHidDevice=SimpleNamespace(
        list_devices=lambda: iter(devices)))
    mocker.patch.object(Fido, '_imp_fido2_hid', fake_hid)
    mocker.patch.object(Fido, 'get_client',
        side_effect=lambda dev: (None, SimpleNamespace(
            extensions=['hmac-secret'] if dev is devices[0] else [])))
    assert list(Fido.get_devices()) == [devices[0]]
    assert list(Fido.get_devices(extension=None)) == devices

def test_fido_get_infos(mocker):
    fake_ctap2 = mock.MagicMock()
    fake_ctap2.get_info.return_value = SimpleNamespace(versions=['FIDO_2_0'])
    mocker.patch.object(Fido, '_imp_fido2_ctap2', SimpleNamespace(Ctap2=lambda dev: fake_ctap2))
    device = mock.MagicMock()
    device.capabilities = int(CAPABILITY.CBOR)
    device.descriptor.vid = 0x1234
    device.descriptor.pid = 0x5678
    device.descriptor.path = '/dev/hidraw0'
    ret = Fido.get_infos(device)
    assert ret['info'].versions == ['FIDO_2_0']
    assert ret['capabilities']['CBOR'] is True
    assert ret['capabilities']['WINK'] is False
    device.capabilities = 0
    assert Fido.get_infos(device)['info'] is None

def _register_mocks(mocker, result):
    mocker.patch.object(Fido, 'generate_config',
        return_value=({'rp_id': 'rp', 'rp_name': 'RP', 'user_ident': 'uid',
                       'user_name': 'user', 'user_display_name': 'User'},
                      {'credential_id': []}))
    client = mock.MagicMock()
    client.make_credential.return_value = result
    mocker.patch.object(Fido, 'get_client', return_value=(client, SimpleNamespace()))
    mocker.patch.object(Fido, '_imp_fido2_webauthn', mock.MagicMock())
    mocker.patch.object(Fido, '_imp_fido2_cose', mock.MagicMock())
    return client

def test_fido_register_without_hmac_secret_is_refused(mocker):
    _register_mocks(mocker, SimpleNamespace(client_extension_results={}))
    with pytest.raises(RuntimeError, match='Failed to create credential'):
        Fido.register('device')

def test_fido_register_credential_not_found(mocker):
    _register_mocks(mocker, SimpleNamespace(
        client_extension_results={'hmacCreateSecret': True},
        attestation_object=SimpleNamespace(auth_data=SimpleNamespace(credential_data=None))))
    with pytest.raises(RuntimeError, match="Can't get credential"):
        Fido.register('device')

def test_fido_derive_error_paths(mocker):
    mocker.patch.object(Fido, 'get_devices', side_effect=lambda: iter([object()]))
    mocker.patch.object(Fido, 'derive_from_device',
        side_effect=ClientError(ClientError.ERR.DEVICE_INELIGIBLE))
    with pytest.raises(ValueError):
        Fido.derive(b'cred', 'rp', secrets.token_bytes(32))
    mocker.patch.object(Fido, 'derive_from_device', side_effect=IndexError)
    with pytest.raises(ValueError):
        Fido.derive(b'cred', 'rp', secrets.token_bytes(32))
    mocker.patch.object(Fido, 'derive_from_device',
        side_effect=ClientError(ClientError.ERR.TIMEOUT))
    with pytest.raises(ClientError):
        Fido.derive(b'cred', 'rp', secrets.token_bytes(32))

def test_fido_derive_from_device(mocker):
    client = mock.MagicMock()
    client.get_assertion.return_value.get_response.return_value = SimpleNamespace(
        client_extension_results={'hmacGetSecret': {
            'output1': b'k1' * 16, 'output2': b'k2' * 16}})
    mocker.patch.object(Fido, 'get_client', return_value=(client, None))
    mocker.patch.object(Fido, '_imp_fido2_webauthn', mock.MagicMock())
    key1, key2 = Fido.derive_from_device('device', cred_id=b'cred', rp_id='rp',
        salt1=secrets.token_bytes(32), salt2=secrets.token_bytes(32))
    assert key1 == b'k1' * 16 and key2 == b'k2' * 16
    client.get_assertion.return_value.get_response.return_value = SimpleNamespace(
        extension_results={'hmacGetSecret': {'output1': b'k3' * 16}})
    key1, key2 = Fido.derive_from_device('device', cred_id=b'cred', rp_id='rp',
        salt1=secrets.token_bytes(32))
    assert key1 == b'k3' * 16 and key2 is None

def test_fido_derive_from_device_without_hmac_is_refused(mocker):
    client = mock.MagicMock()
    client.get_assertion.return_value.get_response.return_value = SimpleNamespace(
        client_extension_results=None)
    mocker.patch.object(Fido, 'get_client', return_value=(client, None))
    mocker.patch.object(Fido, '_imp_fido2_webauthn', mock.MagicMock())
    with pytest.raises(RuntimeError, match="Can't get HmacSecret"):
        Fido.derive_from_device('device', cred_id=b'cred', rp_id='rp',
            salt1=secrets.token_bytes(32))

def test_fido_authorize_config_validation(mocker):
    with pytest.raises(ValueError, match='rp_id'):
        Fido.authorize({})
    with pytest.raises(ValueError, match='credential_id'):
        Fido.authorize({'fido_rp_id': 'rp'})
    with pytest.raises(ValueError, match='No fido config'):
        Fido.authorize({'fido_rp_id': 'rp', 'fido_credential_id': [b'cred']})
    mocker.patch.object(Fido, 'get_devices', side_effect=lambda: iter([object()]))
    key = secrets.token_bytes(32)
    mocker.patch.object(Fido, 'derive_from_device', return_value=(key, None))
    out = Fido.authorize({'fido_rp_id': 'rp', 'fido_credential_id': [b'cred'],
        'fido_coffer': secrets.token_bytes(32)})
    assert out['coffer_hmac'] == key
    assert out['secure_hmac'] is None

def _register_success(mocker):
    credential = SimpleNamespace(credential_id=b'cred-id-0123456789abcdef')
    _register_mocks(mocker, SimpleNamespace(
        client_extension_results={'hmacCreateSecret': True},
        attestation_object=SimpleNamespace(
            auth_data=SimpleNamespace(credential_data=credential))))
    client = mock.MagicMock()
    client.make_credential.return_value = SimpleNamespace(
        extension_results={'hmacCreateSecret': True},
        response=SimpleNamespace(attestation_object=SimpleNamespace(
            auth_data=SimpleNamespace(credential_data=credential))))
    mocker.patch.object(Fido, 'get_client', return_value=(client, SimpleNamespace()))
    return client

def test_fido_register_happy_path_legacy_shapes(mocker):
    client = _register_success(mocker)
    private, cert = Fido.register('device')
    assert private['rp_id'] == 'rp'
    assert cert['credential_id'] == b'cred-id-0123456789abcdef'
    client.make_credential.assert_called_once()

def test_firefox_default_profile_ignores_sections_without_option(tmp_path, monkeypatch):
    plg = Firefox()
    base = str(tmp_path / 'firefox')
    profile = os.path.join(base, 'abcd.default-release')
    os.makedirs(profile)
    with open(os.path.join(profile, 'places.sqlite'), 'wt') as f:
        f.write('')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: base)
    _write_profiles_ini(base, '[General]\nStartWithLastProfile=1\n\n'
        '[Install4F96D1932A9F858E]\nDefault=abcd.default-release\n')
    assert plg.default_profile() == profile

def test_chrome_scan_missing_files(coffer_conf, tmp_path):
    from click.testing import CliRunner
    import pycoffer.plugins.chrome_cli
    profile = tmp_path / 'empty-profile'
    profile.mkdir()
    result = CliRunner().invoke(pycoffer.plugins.chrome_cli.scan,
        ['--conf', coffer_conf, '--coffer', 'test', '--profile', str(profile)])
    assert result.exit_code == 0
    assert 'bookmarks: not found in the profile' in result.output
    assert 'passwords: not available' in result.output

# --------------------------------------------------------------------------
# browser profiles of the current user
# --------------------------------------------------------------------------

def test_chrome_profiles(tmp_path, monkeypatch):
    plg = Chrome()
    base = tmp_path / 'User Data'
    for name in ('Default', 'Profile 1', 'Profile 2', 'weird'):
        (base / name).mkdir(parents=True)
    (base / 'weird' / 'Preferences').write_text('{}')
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(base))
    assert plg.profiles() == [str(base / 'Default'), str(base / 'Profile 1'),
        str(base / 'Profile 2'), str(base / 'weird')]
    assert plg.default_profile() == str(base / 'Default')
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(tmp_path / 'nowhere'))
    assert plg.profiles() == []

def test_opera_profiles(tmp_path, monkeypatch):
    plg = Opera()
    base = tmp_path / 'opera'
    base.mkdir()
    (base / 'Bookmarks').write_text('{}')
    monkeypatch.setattr(Opera, 'base_dir', lambda self: str(base))
    assert plg.profiles() == [str(base)]
    assert plg.default_profile() == str(base)
    monkeypatch.setattr(Opera, 'base_dir', lambda self: str(tmp_path / 'nowhere'))
    assert plg.profiles() == []

def test_firefox_profiles(tmp_path, monkeypatch):
    plg = Firefox()
    base = tmp_path / 'firefox'
    abs_profile = tmp_path / 'elsewhere'
    abs_profile.mkdir()
    (base / 'one').mkdir(parents=True)
    _write_profiles_ini(str(base), f'[InstallX]\nDefault=one\n\n'
        f'[Profile0]\nPath={abs_profile}\n\n'
        f'[Profile1]\nPath=missing\n')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: str(base))
    assert plg.profiles() == [str(base / 'one'), str(abs_profile)]
    import configparser as _cp
    for name in list((base).iterdir()):
        pass
    (base / 'profiles.ini').unlink()
    (base / 'aaa').mkdir()
    (base / 'aaa' / 'places.sqlite').write_text('')
    (base / 'zzz').mkdir()
    assert plg.profiles() == [str(base / 'aaa')]
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: str(tmp_path / 'nowhere'))
    assert plg.profiles() == []

def test_cli_profiles_chrome(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import pycoffer.plugins.chrome_cli
    base = tmp_path / 'User Data'
    (base / 'Default').mkdir(parents=True)
    (base / 'Profile 1').mkdir()
    (base / 'Profile 1' / 'History').write_text('')
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(base))
    result = CliRunner().invoke(pycoffer.plugins.chrome_cli.profiles, [])
    assert result.exit_code == 0
    assert f'{base / "Default"} (default)' in result.output
    assert f'{base / "Profile 1"}\n' in result.output

def test_cli_profiles_firefox(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import pycoffer.plugins.firefox_cli
    base = tmp_path / 'firefox'
    (base / 'one').mkdir(parents=True)
    (base / 'two').mkdir()
    _write_profiles_ini(str(base), '[InstallX]\nDefault=one\n\n[Profile0]\nPath=two\n')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: str(base))
    result = CliRunner().invoke(pycoffer.plugins.firefox_cli.profiles, [])
    assert result.exit_code == 0
    assert f'{base / "one"} (default)' in result.output
    assert f'{base / "two"}\n' in result.output

def test_cli_profiles_opera(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import pycoffer.plugins.opera_cli
    base = tmp_path / 'opera'
    base.mkdir()
    monkeypatch.setattr(Opera, 'base_dir', lambda self: str(base))
    result = CliRunner().invoke(pycoffer.plugins.opera_cli.profiles, [])
    assert result.exit_code == 0
    assert f'{base} (default)' in result.output

def test_cli_profiles_none_found(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import pycoffer.plugins.firefox_cli
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: str(tmp_path / 'nowhere'))
    result = CliRunner().invoke(pycoffer.plugins.firefox_cli.profiles, [])
    assert result.exit_code == 0
    assert 'No firefox profile found' in result.output

# --------------------------------------------------------------------------
# profile identification (name, email)
# --------------------------------------------------------------------------

def test_chromium_profile_info_from_local_state(tmp_path, monkeypatch):
    plg = Chrome()
    base = tmp_path / 'User Data'
    (base / 'Default').mkdir(parents=True)
    (base / 'Profile 1').mkdir()
    (base / 'Local State').write_text(json.dumps({'profile': {'info_cache': {
        'Default': {'name': 'Perso', 'user_name': 'me@example.com'},
        'Profile 1': {'name': 'Travail'},
    }}}))
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(base))
    assert plg.profile_info(str(base / 'Default')) == {
        'name': 'Perso', 'email': 'me@example.com'}
    assert plg.profile_info(str(base / 'Profile 1')) == {'name': 'Travail', 'email': ''}

def test_chromium_profile_info_from_preferences(tmp_path, monkeypatch):
    plg = Chrome()
    base = tmp_path / 'User Data'
    profile = base / 'Default'
    profile.mkdir(parents=True)
    (profile / 'Preferences').write_text(json.dumps(
        {'profile': {'name': 'Local name'}, 'account_info': [{'email': 'a@b.c'}]}))
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(base))
    assert plg.profile_info(str(profile)) == {'name': 'Local name', 'email': 'a@b.c'}
    (profile / 'Preferences').write_text('not json')
    assert plg.profile_info(str(profile)) == {'name': '', 'email': ''}
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(tmp_path / 'nowhere'))
    assert plg.profile_info(str(profile)) == {'name': '', 'email': ''}

def test_opera_profile_info_falls_back_to_preferences(tmp_path, monkeypatch):
    plg = Opera()
    base = tmp_path / 'opera'
    base.mkdir()
    (base / 'Preferences').write_text(json.dumps({'profile': {'name': 'Mon opera'}}))
    monkeypatch.setattr(Opera, 'base_dir', lambda self: str(base))
    assert plg.profile_info(str(base)) == {'name': 'Mon opera', 'email': ''}

def test_firefox_profile_info(tmp_path, monkeypatch):
    plg = Firefox()
    base = tmp_path / 'firefox'
    (base / 'abcd.default-release').mkdir(parents=True)
    _write_profiles_ini(str(base), '[Profile0]\nName=default-release\n'
        'Path=abcd.default-release\n')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: str(base))
    assert plg.profile_info(str(base / 'abcd.default-release')) == {
        'name': 'default-release', 'email': ''}
    assert plg.profile_info(str(base / 'unknown')) == {'name': '', 'email': ''}
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: None)
    assert plg.profile_info(str(base / 'abcd.default-release')) == {'name': '', 'email': ''}

def test_cli_profiles_shows_names(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import pycoffer.plugins.chrome_cli
    base = tmp_path / 'User Data'
    (base / 'Default').mkdir(parents=True)
    (base / 'Profile 1').mkdir()
    (base / 'Local State').write_text(json.dumps({'profile': {'info_cache': {
        'Default': {'name': 'Perso', 'user_name': 'me@example.com'},
        'Profile 1': {'name': 'Travail'},
    }}}))
    monkeypatch.setattr(Chrome, 'base_dir', lambda self: str(base))
    result = CliRunner().invoke(pycoffer.plugins.chrome_cli.profiles, [])
    assert result.exit_code == 0
    assert f'{base / "Default"} (default)' in result.output
    assert '    Perso (me@example.com)' in result.output
    assert '    Travail' in result.output

def test_cli_profiles_firefox_shows_names(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import pycoffer.plugins.firefox_cli
    base = tmp_path / 'firefox'
    (base / 'abcd.default-release').mkdir(parents=True)
    (base / 'dev').mkdir()
    _write_profiles_ini(str(base), '[Profile0]\nName=default-release\n'
        'Path=abcd.default-release\n\n[Profile1]\nName=dev\nPath=dev\n')
    monkeypatch.setattr(Firefox, 'profiles_base', lambda *a: str(base))
    result = CliRunner().invoke(pycoffer.plugins.firefox_cli.profiles, [])
    assert result.exit_code == 0
    assert '    default-release' in result.output
    assert '    dev' in result.output


# --------------------------------------------------------------------------
# addresses : hostile databases and limits (see AUDITS.md, report v1.0)
# --------------------------------------------------------------------------

def test_chromium_addresses_hostile_token_rows(tmp_path):
    """NULL / blob / unknown tokens of a 'Web Data' database never break the import"""
    path = str(tmp_path / 'Web Data')
    conn = sqlite3.connect(path)
    conn.execute('CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, date_modified INTEGER, '
        'use_date INTEGER, use_count INTEGER DEFAULT 0, record_type INTEGER)')
    conn.execute('CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR)')
    conn.execute("INSERT INTO addresses (guid, date_modified, use_date, use_count, record_type) "
        "VALUES ('g1', 1600000000, 1600000001, 3, 0), (NULL, NULL, NULL, NULL, NULL), "
        "('g2', NULL, NULL, NULL, NULL)")
    conn.execute("INSERT INTO address_type_tokens (guid, type, value) VALUES "
        "('g1', 7, 'Jane Doe'), ('g1', 7, 'Jane D.'), ('g1', 999, 'unknown'), "
        "('g1', 3, 42), (NULL, 3, 'orphan'), ('g1', 9, NULL), ('g1', 5, x'00ff')")
    conn.commit()
    conn.close()
    plg = Chrome()
    assert plg.import_file('addresses', path) == 3
    jane = plg.get(('addresses', 'Jane Doe; Jane D.'))
    assert jane.data['full_name'] == 'Jane Doe; Jane D.'
    assert jane.data['type_999'] == 'unknown'
    assert jane.data['first_name'] == '42'
    assert 'email' not in jane.data
    assert 'last_name' not in jane.data
    assert jane.data['guid'] == 'g1'
    assert jane.data['use_count'] == 3
    assert jane.data['date_modified'].year == 2020
    assert plg.get(('addresses', 'address#2')).data == {'guid': 'g2'}
    assert plg.get(('addresses', 'address')).data == {}

def test_chromium_addresses_non_numeric_token_type_is_a_known_limit(tmp_path):
    """A token type which is not a number breaks the whole import (audit finding P-3)"""
    path = str(tmp_path / 'Web Data')
    conn = sqlite3.connect(path)
    conn.execute('CREATE TABLE addresses (guid VARCHAR PRIMARY KEY)')
    conn.execute('CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR)')
    conn.execute("INSERT INTO addresses (guid) VALUES ('g1')")
    conn.execute("INSERT INTO address_type_tokens (guid, type, value) VALUES ('g1', 'garbage', 'x')")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError):
        Chrome().import_file('addresses', path)

def test_chromium_addresses_partial_layouts_and_empty(tmp_path):
    """Missing tables of every layout are skipped, a minimal legacy row still imports"""
    empty = str(tmp_path / 'empty')
    conn = sqlite3.connect(empty)
    conn.execute('CREATE TABLE autofill (name TEXT)')
    conn.commit()
    conn.close()
    assert Chrome().import_file('addresses', empty) == 0

    half = str(tmp_path / 'half')
    conn = sqlite3.connect(half)
    conn.execute('CREATE TABLE addresses (guid VARCHAR PRIMARY KEY)')
    conn.execute("INSERT INTO addresses (guid) VALUES ('g1')")
    conn.commit()
    conn.close()
    assert Chrome().import_file('addresses', half) == 0

    noguid = str(tmp_path / 'noguid')
    conn = sqlite3.connect(noguid)
    conn.execute('CREATE TABLE autofill_profiles (company_name VARCHAR)')
    conn.commit()
    conn.close()
    assert Chrome().import_file('addresses', noguid) == 0

    minimal = str(tmp_path / 'minimal')
    conn = sqlite3.connect(minimal)
    conn.execute('CREATE TABLE autofill_profiles (guid VARCHAR PRIMARY KEY)')
    conn.execute('CREATE TABLE autofill_profile_emails (email VARCHAR)')
    conn.execute("INSERT INTO autofill_profiles (guid) VALUES ('g9')")
    conn.commit()
    conn.close()
    plg = Chrome()
    assert plg.import_file('addresses', minimal) == 1
    assert plg.get(('addresses', 'address')).data == {'guid': 'g9'}

def test_chromium_addresses_corrupt_database_is_refused(tmp_path):
    """A file which is not a database surfaces the raw sqlite error (audit finding P-4)"""
    path = str(tmp_path / 'Web Data')
    with open(path, 'wb') as f:
        f.write(b'not a sqlite database at all' * 10)
    with pytest.raises(sqlite3.DatabaseError):
        Chrome().import_file('addresses', path)

def test_firefox_addresses_json_hostile(tmp_path):
    """A malformed autofill-profiles.json imports only what it can"""
    def write(content):
        target = tmp_path / 'autofill-profiles.json'
        target.write_text(content)
        return str(target)

    plg = Firefox()
    assert plg.import_file('addresses', write('[]')) == 0
    assert plg.import_file('addresses', write('{"version": 1}')) == 0
    assert plg.import_file('addresses', write('{"addresses": "not-a-list"}')) == 0
    assert plg.import_file('addresses', write('{"addresses": [1, "x", null]}')) == 0
    with pytest.raises(ValueError):
        plg.import_file('addresses', write('{oops'))
    assert plg.import_file('addresses', write('{"addresses": [{"guid": "g1"}]}')) == 1
    assert plg.get(('addresses', 'g1')).data == {'guid': 'g1'}
    assert plg.import_file('addresses', write(json.dumps({'addresses': [
        {'guid': 'g2', 'name': 'Ann', 'timeCreated': 1600000000000, 'timesUsed': 2},
        {'guid': 'g2', 'name': 'Ann'},
    ]}))) == 2
    names = sorted(name for category, name in plg.store if category == 'addresses')
    assert names == ['Ann', 'Ann#2', 'g1']
    ann = plg.get(('addresses', 'Ann'))
    assert ann.data['use_count'] == 2
    assert ann.data['date_created'].year == 2020
