"""pycoffer keys, with fake keys, including interrupted removals"""
import hashlib
import os
from unittest import mock

import pytest
from click.testing import CliRunner

from pycoffer import hwkey, keyfile, rekey
from pycoffer.coffers.bank import open as bank_open
from pycoffer.main import cli


def secret(cred_id):
    return hashlib.sha256(cred_id).digest()


def run(args, plugged):
    """plugged : the credential of each key asked by the command, in order"""
    queue = list(plugged)

    def derive(cred_ids):
        cred_id = queue.pop(0)
        assert cred_id in cred_ids
        return cred_id, secret(cred_id)

    new = iter(plugged[-1:])
    with mock.patch.object(hwkey, 'derive', derive), \
            mock.patch.object(hwkey, 'register', lambda exclude=(): next(new)):
        return CliRunner().invoke(cli, ['keys', *args])


def read(coffer, cred_id):
    with bank_open(coffer, 'rb', **keyfile.unlock(coffer, secret(cred_id), cred_id)) as ff:
        return ff.read('dir/note.txt')


@pytest.fixture
def coffer(tmp_path):
    path = str(tmp_path / 'c.pcof')
    assert run(['init', path], [b'A']).exit_code == 0
    result = run(['add', path], [b'A', b'B'])
    assert result.exit_code == 0, result.output
    with bank_open(path, 'ab', **keyfile.unlock(path, secret(b'A'), b'A')) as ff:
        ff.write(b'secret', 'dir/note.txt')
    return path


def test_list_and_remove(coffer):
    assert 'key 2' in run(['list', coffer], []).output
    old_keys = keyfile.unlock(coffer, secret(b'A'), b'A')
    result = run(['remove', coffer, '2', '--yes'], [b'A'])
    assert result.exit_code == 0, result.output
    assert read(coffer, b'A') == b'secret'
    assert keyfile.load(coffer).cred_ids == [b'A']
    with pytest.raises(Exception):
        with bank_open(coffer, 'rb', **old_keys) as ff:
            ff.read('dir/note.txt')
    assert run(['remove', coffer, '1', '--yes'], [b'A']).exit_code != 0


def test_init_never_overwrites(coffer):
    assert run(['init', coffer], [b'C']).exit_code != 0
    assert read(coffer, b'A') == b'secret'


@pytest.mark.parametrize('step', [1, 2, 3])
def test_interrupted_removal(coffer, step):
    """Fail on the 1st rename, the 2nd, then when removing the marker"""
    real_replace, real_remove = os.replace, os.remove
    renames = []

    def replace(src, dst):
        if src.endswith('.new'):
            renames.append(src)
            if len(renames) == step:
                raise OSError('unplugged')
        real_replace(src, dst)

    def remove(path):
        if step == 3 and str(path).endswith('.commit'):
            raise OSError('unplugged')
        real_remove(path)

    with mock.patch('os.replace', replace), mock.patch('os.remove', remove):
        assert run(['remove', coffer, '2', '--yes'], [b'A']).exit_code != 0
    rekey.recover(coffer)
    assert read(coffer, b'A') == b'secret'
    assert keyfile.load(coffer).cred_ids == [b'A']


def test_interrupted_before_commit(coffer):
    with mock.patch.object(rekey, '_commit', side_effect=OSError('unplugged')):
        assert run(['remove', coffer, '2', '--yes'], [b'A']).exit_code != 0
    rekey.recover(coffer)
    assert read(coffer, b'B') == b'secret'
    assert not os.path.exists(coffer + '.new')
