"""Regression tests for the Windows bugs (the path rules also run on Linux)"""
import os

import pytest

import pycoffer
from pycoffer.config import write_private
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
