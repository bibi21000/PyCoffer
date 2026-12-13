"""Tests for the steam plugin (config, ssfn tokens, userdata)

"""
import os
from types import SimpleNamespace

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.steam_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.steam import Steam

CONFIG_VDF = '"InstallConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n\t\t\t"Steam"\n\t\t\t{\n\t\t\t\t"AutoLoginUser"\t\t"player"\n\t\t\t}\n\t\t}\n\t}\n}\n'
LOGINUSERS_VDF = '"users"\n{\n\t"12345678"\n\t{\n\t\t"AccountName"\t\t"player"\n\t\t"PersonaName"\t\t"Player"\n\t\t"MostRecent"\t\t"1"\n\t}\n}\n'
LIBRARY_VDF = '"libraryfolders"\n{\n\t"0"\n\t{\n\t\t"path"\t\t"/steamgames"\n\t}\n}\n'
LOCALCONFIG_VDF = '"UserLocalConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n\t\t\t"Steam"\n\t\t\t{\n\t\t\t\t"Games"\t\t{}\n\t\t\t}\n\t\t}\n\t}\n}\n'
SSFN = b'\x01ssfnpayload\x00\x02'


@pytest.fixture
def steam_base(random_path):
    """Build a fake Steam directory in ~/.local/share/Steam (config, ssfn, userdata)"""
    root = os.path.join(random_path, '.local', 'share', 'Steam')
    config = os.path.join(root, 'config')
    os.makedirs(config)
    for name, content in (('config.vdf', CONFIG_VDF), ('loginusers.vdf', LOGINUSERS_VDF)):
        with open(os.path.join(config, name), 'w', encoding='utf-8') as f:
            f.write(content)
    with open(os.path.join(root, 'libraryfolders.vdf'), 'w', encoding='utf-8') as f:
        f.write(LIBRARY_VDF)
    with open(os.path.join(root, 'ssfn881234567'), 'wb') as f:
        f.write(SSFN)
    localconfig = os.path.join(root, 'userdata', '12345678', 'config')
    os.makedirs(localconfig)
    with open(os.path.join(localconfig, 'localconfig.vdf'), 'w', encoding='utf-8') as f:
        f.write(LOCALCONFIG_VDF)
    return root


def test_steam_lib(steam_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_steam.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            assert plg.import_file('config', steam_base) == 3
            assert plg.import_file('ssfn', steam_base) == 1
            assert plg.import_file('userdata', steam_base) == 1
            entry = plg.get(('config', 'config/config.vdf'))
            assert entry.data['content'] == CONFIG_VDF
            assert entry.data['size'] == len(CONFIG_VDF)
            assert plg.get(('config', 'libraryfolders.vdf')).data['content'] == LIBRARY_VDF
            assert plg.get(('config', 'config/loginusers.vdf')).data['content'] == LOGINUSERS_VDF
            ssfn = plg.get(('ssfn', 'ssfn881234567'))
            assert ssfn.data['content'] == SSFN
            localconfig = plg.get(('userdata', 'userdata/12345678/config/localconfig.vdf'))
            assert localconfig.data['content'] == LOCALCONFIG_VDF

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            assert len(plg.getmembers()) == 5


def test_steam_discover(steam_base, random_path, monkeypatch):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Steam().base_dir() == steam_base
    assert Steam().discover() == {
        'config': steam_base, 'ssfn': steam_base, 'userdata': os.path.join(steam_base, 'userdata')}
    assert Steam().profiles() == [steam_base]


def test_steam_discover_empty(random_path, monkeypatch):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    root = os.path.join(random_path, '.local', 'share', 'Steam')
    os.makedirs(os.path.join(root, 'steamapps'))
    assert Steam().discover() == {'config': None, 'ssfn': None, 'userdata': None}
    assert Steam().profiles() == [root]


def test_steam_base_dirs(random_path, monkeypatch):
    home = random_path
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    monkeypatch.setattr(os, 'name', 'nt')
    monkeypatch.setenv('PROGRAMFILES(X86)', os.path.join(random_path, 'Program Files (x86)'))
    assert Steam().base_dir() == os.path.join(
        random_path, 'Program Files (x86)', 'Steam')
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
    assert Steam().base_dir() == os.path.join(
        home, 'Library', 'Application Support', 'Steam')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Steam().base_dir() == os.path.join(home, '.local', 'share', 'Steam')
    os.makedirs(os.path.join(home, '.steam', 'steam'))
    assert Steam().base_dir() == os.path.join(home, '.steam', 'steam')


def test_steam_version(steam_base, random_path):
    package = os.path.join(steam_base, 'package')
    os.makedirs(package)
    with open(os.path.join(package, 'steam_client_ubuntu12.manifest'), 'w') as f:
        f.write('"steam_client_ubuntu12"\n{\n\t"version"\t"1694438500"\n}\n')
    assert Steam()._detect_version(steam_base) == 'Steam build 1694438500'
    assert Steam()._detect_version(os.path.join(steam_base, 'config.vdf')) == \
        'Steam build 1694438500'
    other = os.path.join(random_path, 'not-steam')
    os.makedirs(other)
    assert Steam()._detect_version(other) is None


def test_steam_version_in_coffer(steam_base, random_path):
    package = os.path.join(steam_base, 'package')
    os.makedirs(package)
    with open(os.path.join(package, 'steam_client_ubuntu12.manifest'), 'w') as f:
        f.write('"version"\t"1694438500"\n')
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_steam_version.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            plg.import_file('config', steam_base)
            assert plg.get(('config', 'libraryfolders.vdf')).data['source_version'] == \
                'Steam build 1694438500'


def test_steam_manifest_readable(steam_base, random_path):
    """The vdf contents are in the manifest, the ssfn tokens are not"""
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_steam_manifest.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            plg.import_file('config', steam_base)
            plg.import_file('ssfn', steam_base)
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        import json
        manifest = json.loads(ff.read('.plugins/steam.json'))
    entries = {(e['category'], e['name']): e for e in manifest['entries']}
    assert entries[('config', 'config/config.vdf')]['data']['content'] == CONFIG_VDF
    assert 'content' not in entries[('ssfn', 'ssfn881234567')]['data']


def test_steam_restore(steam_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_steam_restore.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            plg.import_file('config', steam_base)
            plg.import_file('ssfn', steam_base)
            plg.import_file('userdata', steam_base)

    target = os.path.join(random_path, 'other-user', 'Steam')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            for category in ('config', 'ssfn', 'userdata'):
                written = plg.restore(category, target=target, into_profile=True)
                assert written
            assert open(os.path.join(target, 'config', 'config.vdf'),
                encoding='utf-8').read() == CONFIG_VDF
            assert open(os.path.join(target, 'ssfn881234567'), 'rb').read() == SSFN
            assert open(os.path.join(target, 'userdata', '12345678', 'config',
                'localconfig.vdf'), encoding='utf-8').read() == LOCALCONFIG_VDF

            for category in ('config', 'ssfn', 'userdata'):
                assert plg.restore(category, target=target, into_profile=True) == []


def test_steam_never_overwrites(steam_base, random_path):
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_steam_overwrite.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            plg.import_file('config', steam_base)

    with open(os.path.join(steam_base, 'config', 'config.vdf'), 'w') as f:
        f.write('modified\n')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('steam') as plg:
            plg.restore('config', target=steam_base, into_profile=True)
    assert open(os.path.join(steam_base, 'config', 'config.vdf')).read() == 'modified\n'


def test_steam_scan_cli(steam_base, coffer_conf, random_path):
    from click.testing import CliRunner
    runner = CliRunner()
    common = ['--conf', coffer_conf, '--coffer', 'test']
    result = runner.invoke(pycoffer.plugins.steam_cli.scan,
        common + ['--profile', steam_base, '--list-only'])
    assert result.exit_code == 0
    assert 'config: would import' in result.output
    assert 'ssfn: would import' in result.output
    result = runner.invoke(pycoffer.plugins.steam_cli.scan, common + ['--profile', steam_base])
    assert result.exit_code == 0
    assert 'config: imported 3 entries' in result.output
    result = runner.invoke(pycoffer.plugins.steam_cli.ls, common)
    assert result.exit_code == 0
    assert 'ssfn ssfn881234567' in result.output
