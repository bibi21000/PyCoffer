"""Regression tests for the Windows bugs (the path rules also run on Linux)"""
import os
import subprocess

import pytest

import pycoffer
from pycoffer import winacl
from pycoffer.config import _check_private, write_private
from pycoffer.plugins import safe_join


@pytest.fixture
def windows_paths(monkeypatch):
    monkeypatch.setattr(pycoffer, '_WINDOWS', True)


def test_fsync_keeps_trailing_ctrl_z(tmp_path):
    # Windows text mode removes a trailing 0x1A when a file is opened O_RDWR
    path = tmp_path / 'ctrlz'
    path.write_bytes(b'data\x1a')
    pycoffer.Coffer._fsync_path(str(path))
    assert path.read_bytes() == b'data\x1a'


def test_write_private_append(tmp_path):
    path = str(tmp_path / 'conf')
    write_private(path, 'a: 1')
    write_private(path, 'b: 2\n', append=True)
    with open(path, encoding='utf-8') as f:
        assert f.read() == 'a: 1\nb: 2\n'


def test_backslash_is_a_separator(windows_paths):
    assert pycoffer._normalize_name('dir\\sub\\file') == 'dir/sub/file'


@pytest.mark.parametrize('name', ['..\\evil', 'a\\..\\..\\evil', '\\\\server\\share'])
def test_backslash_traversal_is_refused(windows_paths, name):
    with pytest.raises(ValueError):
        pycoffer._normalize_name(name)


@pytest.mark.parametrize('name', ['C:/evil', 'C:evil', 'file:stream', 'dir./file', 'file '])
def test_unsafe_windows_path_is_refused(windows_paths, tmp_path, name):
    with pytest.raises(ValueError):
        safe_join(str(tmp_path), name)


def test_safe_join_refuses_traversal(tmp_path):
    with pytest.raises(ValueError):
        safe_join(str(tmp_path), '../evil')
    assert safe_join(str(tmp_path), 'a/b') == os.path.join(str(tmp_path), 'a', 'b')


@pytest.mark.parametrize('name', ['NUL', 'con', 'dir/Aux.txt', 'COM1.tar.gz', 'LPT\u00b9', 'nul .txt'])
def test_reserved_name_is_refused(windows_paths, tmp_path, name):
    with pytest.raises(ValueError):
        safe_join(str(tmp_path), name)


@pytest.mark.parametrize('name', ['console', 'null.txt', 'com10', 'a.nul'])
def test_name_close_to_reserved_is_accepted(windows_paths, tmp_path, name):
    safe_join(str(tmp_path), name)


USER = 'S-1-5-21-1-2-3-1001'
ALIASES = {'SY': winacl.SYSTEM, 'BA': winacl.ADMINISTRATORS, 'WD': 'S-1-1-0'}


def canonical(sid):
    return ALIASES.get(sid, sid)


@pytest.mark.parametrize('dacl', [
    f'D:PAI(A;;FA;;;{USER})(A;ID;FA;;;SY)(A;;FA;;;BA)',
    f'D:(A;;FA;;;{USER})(D;;FA;;;WD)(A;OICIIO;GA;;;WD)',
])
def test_private_acl(dacl):
    assert winacl.unsafe_accounts(f'O:{USER}{dacl}', USER, canonical) == []


@pytest.mark.parametrize('sddl', [
    f'O:{USER}D:(A;;FR;;;WD)',
    f'O:{USER}D:NO_ACCESS_CONTROL',
    f'O:{USER}',
    f'O:WDD:(A;;FA;;;{USER})',
    f'O:{USER}D:(XA;;FR;;;WD;(@User.x == 1))',
])
def test_public_acl(sddl):
    assert winacl.unsafe_accounts(sddl, USER, canonical) != []


@pytest.mark.skipif(os.name != 'nt', reason='needs the Windows ACL')
def test_windows_config_rights(tmp_path):
    path = str(tmp_path / 'conf')
    write_private(path, 'a: 1\n')
    _check_private(path)
    # Everyone can read
    subprocess.run(['icacls', path, '/grant', '*S-1-1-0:R'], check=True, capture_output=True)
    with pytest.raises(PermissionError):
        _check_private(path)
    with pytest.raises(PermissionError):
        write_private(path, 'b: 2\n', append=True)
