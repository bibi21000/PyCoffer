"""Tests for the dev plugin (ssh, gpg, tokens, git, vscode)

"""
import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest
from nacl import utils
from nacl.secret import SecretBox
from naclfile.tar import TarFile as TarZstdNaclFile

import pycoffer.plugins.dev_cli  # noqa: F401
from pycoffer import Coffer
from pycoffer.plugins.dev import Dev

SSH_KEY = b'-----BEGIN OPENSSH PRIVATE KEY-----\nfakekeydata\n-----END OPENSSH PRIVATE KEY-----\n'
SSH_PUB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake player@host\n'
SSH_CONFIG = 'Host *\n    AddKeysToAgent yes\n'
TOKEN_NPMRC = '//registry.npmjs.org/:_authToken=npm_token\n'
GITCONFIG = '[user]\n\tname = Player\n\temail = player@example.com\n'
SETTINGS_JSON = '{"editor.fontSize": 14}\n'


@pytest.fixture
def home_base(random_path):
    """Build a fake home with ssh, gpg, tokens, git and vscode data"""
    home = random_path
    ssh = os.path.join(home, '.ssh')
    os.makedirs(ssh)
    for name, content, mode in (
            ('id_ed25519', SSH_KEY, 0o600), ('id_ed25519.pub', SSH_PUB, 0o644),
            ('config', SSH_CONFIG, 0o644), ('known_hosts', 'host ssh-ed25519 AAfake\n', 0o644)):
        path = os.path.join(ssh, name)
        with open(path, 'w' if isinstance(content, str) else 'wb',
                newline='' if isinstance(content, str) else None) as f:
            f.write(content)
        os.chmod(path, mode)
    gpg = os.path.join(home, '.gnupg')
    os.makedirs(os.path.join(gpg, 'private-keys-v1.d'))
    with open(os.path.join(gpg, 'gpg.conf'), 'w', newline='') as f:
        f.write('use-agent\n')
    with open(os.path.join(gpg, 'private-keys-v1.d', 'XYZ.key'), 'wb') as f:
        f.write(b'fakekeydata\n')
    with open(os.path.join(gpg, 'S.gpg-agent'), 'wb') as f:
        f.write(b'socket\n')
    for rel, content in (('.npmrc', TOKEN_NPMRC), ('.pypirc', '[pypi]\nusername=t\n'),
                         ('.netrc', 'machine example.com login t password p\n'),
                         ('.aws/credentials', '[default]\n'),
                         ('.kube/config', 'apiVersion: v1\n'),
                         ('.config/gh/hosts.yml', 'github.com:\n'),
                         ('.gitconfig', GITCONFIG),
                         ('.config/git/ignore', '*.pyc\n'),
                         ('.git-credentials', 'https://user:token@example.com\n')):
        path = os.path.join(home, *rel.split('/'))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', newline='') as f:
            f.write(content)
    user_dir = os.path.join(home, '.config', 'Code', 'User')
    os.makedirs(os.path.join(user_dir, 'snippets'))
    with open(os.path.join(user_dir, 'settings.json'), 'w', newline='') as f:
        f.write(SETTINGS_JSON)
    with open(os.path.join(user_dir, 'snippets', 'python.json'), 'w', newline='') as f:
        f.write('{"print": {"body": ["print($1)"]}}\n')
    ext_dir = os.path.join(home, '.vscode', 'extensions')
    os.makedirs(ext_dir)
    with open(os.path.join(ext_dir, 'extensions.json'), 'w', newline='') as f:
        f.write('[{"identifier": {"id": "ms-python.python"}}]')
    return home


def import_all(ff, home_base):
    with ff.plugin('dev') as plg:
        found = plg.discover(home_base)
        counts = {category: plg.import_file(category, found[category])
            for category in Dev.categories}
    return counts


def _as_posix(monkeypatch):
    """The fixture builds a POSIX home layout, whatever the host is"""
    monkeypatch.setattr(Dev, 'vscode_dirs', staticmethod(
        lambda home: (os.path.join(home, '.config', 'Code', 'User'),
            os.path.join(home, '.vscode', 'extensions'))))


def test_dev_lib(home_base, random_path, monkeypatch):
    _as_posix(monkeypatch)
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_dev.stzf')

    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        counts = import_all(ff, home_base)
        assert counts == {'ssh': 4, 'gpg': 2, 'tokens': 7, 'git': 2, 'vscode': 3}
        with ff.plugin('dev') as plg:
            key_entry = plg.get(('ssh', '.ssh/id_ed25519'))
            assert key_entry.data['content'] == SSH_KEY.decode('utf-8')
            assert key_entry.data['mode'] == stat.S_IMODE(
                os.lstat(os.path.join(home_base, '.ssh', 'id_ed25519')).st_mode)
            assert plg.get(('ssh', '.ssh/id_ed25519.pub')).data['mode'] == stat.S_IMODE(
                os.lstat(os.path.join(home_base, '.ssh', 'id_ed25519.pub')).st_mode)
            assert plg.get(('gpg', '.gnupg/private-keys-v1.d/XYZ.key')).data['size'] > 0
            assert ('gpg', '.gnupg/S.gpg-agent') not in plg.store
            assert plg.get(('tokens', '.npmrc')).data['content'] == TOKEN_NPMRC
            assert plg.get(('tokens', '.config/gh/hosts.yml')).data['content'] == 'github.com:\n'
            assert plg.get(('git', '.gitconfig')).data['content'] == GITCONFIG
            assert plg.get(('git', '.config/git/ignore')).data['content'] == '*.pyc\n'
            vscode = plg.get(('vscode', '.config/Code/User/settings.json'))
            assert vscode.data['content'] == SETTINGS_JSON
            assert plg.get(('vscode', '.vscode/extensions/extensions.json')).data['size'] > 0

    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('dev') as plg:
            assert len(plg.getmembers()) == 18


def test_dev_discover(home_base, random_path, monkeypatch):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    assert Dev().base_dir() == home_base
    found = Dev().discover()
    assert found['ssh'] == os.path.join(home_base, '.ssh')
    assert found['gpg'] == os.path.join(home_base, '.gnupg')
    assert found['tokens'] == home_base
    assert found['git'] == home_base
    assert found['vscode'] == home_base
    assert Dev().profiles() == [home_base]


def test_dev_discover_empty(random_path, monkeypatch):
    monkeypatch.setenv('HOME', random_path)
    monkeypatch.setenv('USERPROFILE', random_path)
    assert set(Dev().discover().values()) == {None}


def test_dev_vscode_dirs(random_path, monkeypatch):
    monkeypatch.setattr(os, 'name', 'nt')
    assert Dev.vscode_dirs(random_path) == (
        os.path.join(random_path, 'AppData', 'Roaming', 'Code', 'User'),
        os.path.join(random_path, '.vscode', 'extensions'))
    monkeypatch.setattr(os, 'name', 'posix')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Darwin'), raising=False)
    assert Dev.vscode_dirs(random_path)[0] == os.path.join(
        random_path, 'Library', 'Application Support', 'Code', 'User')
    monkeypatch.setattr(os, 'uname', lambda: SimpleNamespace(sysname='Linux'), raising=False)
    assert Dev.vscode_dirs(random_path)[0] == os.path.join(
        random_path, '.config', 'Code', 'User')


def test_dev_manifest_no_secrets(home_base, random_path, monkeypatch):
    """The manifest never holds the contents of the dev files"""
    _as_posix(monkeypatch)
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_dev_manifest.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        import_all(ff, home_base)
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        manifest = json.loads(ff.read('.plugins/dev.json'))
    names = {(e['category'], e['name']) for e in manifest['entries']}
    assert ('ssh', '.ssh/id_ed25519') in names
    assert all('content' not in e['data'] for e in manifest['entries'])
    assert all('password' not in e['data'] for e in manifest['entries'])


def test_dev_restore(home_base, random_path, monkeypatch):
    _as_posix(monkeypatch)
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_dev_restore.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        import_all(ff, home_base)

    target = os.path.join(random_path, 'other-home')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('dev') as plg:
            for category in Dev.categories:
                written = plg.restore(category, target=target)
                assert written
            key_path = os.path.join(target, '.ssh', 'id_ed25519')
            with open(key_path, 'rb') as f:
                assert f.read() == SSH_KEY
            if not sys.platform.startswith('win'):
                assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
            with open(os.path.join(target, '.npmrc')) as f:
                assert f.read() == TOKEN_NPMRC
            with open(os.path.join(target, '.config', 'Code', 'User',
                    'settings.json')) as f:
                assert f.read() == SETTINGS_JSON
            with open(os.path.join(target, '.gnupg', 'gpg.conf')) as f:
                assert f.read() == 'use-agent\n'

            for category in Dev.categories:
                assert plg.restore(category, target=target) == []


def test_dev_never_overwrites(home_base, random_path, monkeypatch):
    _as_posix(monkeypatch)
    key = utils.random(SecretBox.KEY_SIZE)
    dataf = os.path.join(random_path, 'test_dev_overwrite.stzf')
    with Coffer(dataf, mode='wb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        import_all(ff, home_base)

    with open(os.path.join(home_base, '.npmrc'), 'w') as f:
        f.write('changed\n')
    with Coffer(dataf, mode='rb', container_class=TarZstdNaclFile,
            container_params={'secret_key': key}) as ff:
        with ff.plugin('dev') as plg:
            plg.restore('tokens', target=home_base)
    with open(os.path.join(home_base, '.npmrc')) as f:
        assert f.read() == 'changed\n'


def test_dev_scan_cli(home_base, coffer_conf):
    from click.testing import CliRunner
    runner = CliRunner()
    common = ['--conf', coffer_conf, '--coffer', 'test']
    result = runner.invoke(pycoffer.plugins.dev_cli.scan,
        common + ['--profile', home_base, '--list-only'])
    assert result.exit_code == 0
    for category in Dev.categories:
        assert f'{category}: would import' in result.output
    result = runner.invoke(pycoffer.plugins.dev_cli.scan,
        common + ['--profile', home_base, '--category', 'ssh'])
    assert result.exit_code == 0
    assert 'ssh: imported 4 entries' in result.output
