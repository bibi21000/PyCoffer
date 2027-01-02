"""Boundary tests of the media detection of the survival plugin.

No real device is needed : the system commands and files are faked."""
import builtins
import io
import json
import plistlib
import subprocess

import pytest

from pycoffer.plugins import survival
from pycoffer.plugins.survival import Survival, SurvivalError


def fake_run(monkeypatch, stdout='', returncode=0, error=None):
    def run(cmd, **kwargs):
        if error is not None:
            raise error
        return subprocess.CompletedProcess(cmd, returncode, stdout, '')
    monkeypatch.setattr(survival.subprocess, 'run', run)


def fake_proc_mounts(monkeypatch, content):
    real_open, real_isfile = builtins.open, survival.os.path.isfile
    monkeypatch.setattr(builtins, 'open', lambda f, *a, **k:
        io.StringIO(content) if f == '/proc/mounts' else real_open(f, *a, **k))
    monkeypatch.setattr(survival.os.path, 'isfile',
        lambda p: True if p == '/proc/mounts' else real_isfile(p))


def no_proc(monkeypatch):
    real = survival.os.path.isfile
    monkeypatch.setattr(survival.os.path, 'isfile',
        lambda p: False if p == '/proc/mounts' else real(p))


MOUNTS = ('short\n'
    '/dev/sda1 / ext4 rw 0 0\n'
    '/dev/sdb1 /media/MY\\040KEY vfat rw 0 0\n'
    '/dev/loop0 /snap squashfs ro 0 0\n'
    'tmpfs /tmp tmpfs rw 0 0\n')


@pytest.mark.parametrize('path,fstype', [
    ('/media/MY KEY', 'vfat'), ('/media/MY KEY/sub', 'vfat'),
    ('/media/MY KEYS', 'ext4'), ('/', 'ext4')])
def test_filesystem_of_longest_mount_point(monkeypatch, path, fstype):
    fake_proc_mounts(monkeypatch, MOUNTS)
    assert Survival._filesystem_of(path) == fstype


def test_mounts_linux_keeps_real_devices(monkeypatch):
    fake_proc_mounts(monkeypatch, MOUNTS)
    assert [m['source'] for m in Survival._mounts()] == ['/dev/sda1', '/dev/sdb1']


def test_mount_output_of_macos(monkeypatch):
    no_proc(monkeypatch)
    fake_run(monkeypatch, '/dev/disk2s1 on /Volumes/KEY (msdos, local)\n'
        'devfs on /dev (devfs)\njunk\n')
    assert Survival._filesystem_of('/Volumes/KEY/a') == 'msdos'
    assert Survival._mounts() == [{'source': '/dev/disk2s1',
        'mount': '/Volumes/KEY', 'fstype': 'msdos', 'label': None}]


@pytest.mark.parametrize('kwargs', [
    {'returncode': 1}, {'error': OSError()},
    {'error': subprocess.TimeoutExpired('mount', 60)}])
def test_mount_command_failure(monkeypatch, kwargs):
    no_proc(monkeypatch)
    fake_run(monkeypatch, **kwargs)
    assert Survival._filesystem_of('/x') is None
    assert Survival._mounts_darwin() == []


@pytest.mark.parametrize('fstype', ['vfat', 'VFAT', 'exfat', 'msdos', 'fat32'])
def test_check_fat_accepts(monkeypatch, fstype):
    monkeypatch.setattr(Survival, '_filesystem_of', classmethod(lambda c, p: fstype))
    assert 'cross-OS ok' in Survival()._check_fat('/x', False)


@pytest.mark.parametrize('fstype', [None, 'ext4', 'ntfs', 'fuseblk', ''])
def test_check_fat_fails_closed(monkeypatch, fstype):
    monkeypatch.setattr(Survival, '_filesystem_of', classmethod(lambda c, p: fstype))
    with pytest.raises(SurvivalError):
        Survival()._check_fat('/x', False)
    assert 'not checked' in Survival()._check_fat('/x', True)


def usb(mount='/m', fstype='vfat'):
    return {'device': '/dev/sdb1', 'mount': mount, 'fstype': fstype, 'label': 'L'}


def fake_media(monkeypatch, media):
    monkeypatch.setattr(Survival, '_usb_targets', classmethod(lambda c: media))


@pytest.mark.parametrize('media,message', [
    ([], 'no mounted USB media'),
    ([usb(mount=None)], '1 USB media found but not mounted'),
    ([usb(fstype='ext4'), usb(fstype=None)], 'no compatible USB media'),
])
def test_select_usb_target_errors(monkeypatch, media, message):
    fake_media(monkeypatch, media)
    with pytest.raises(SurvivalError, match=message):
        Survival.resolve_target(' USB ')


def test_select_usb_target_single(monkeypatch):
    fake_media(monkeypatch, [usb('/ext', 'ext4'), usb('/fat')])
    assert Survival.resolve_target('usb') == '/fat'


@pytest.mark.parametrize('answers,expected', [
    ('1\n', '/a'), ('2\n', '/b'), ('0\n3\n2\n', '/b')])
def test_choose_mount_range(monkeypatch, answers, expected):
    monkeypatch.setattr('sys.stdin', io.StringIO(answers))
    assert Survival._choose_mount([usb('/a'), usb('/b')]) == expected


@pytest.mark.parametrize('target', [None, '', '   ', 5])
def test_resolve_target_empty(target):
    with pytest.raises(SurvivalError, match='no target'):
        Survival.resolve_target(target)


def test_resolve_target_devices_and_labels(monkeypatch, tmp_path):
    fake_media(monkeypatch, [])
    mounts = [{'source': '/dev/sdb1', 'mount': '/m1', 'label': None},
        {'source': '/dev/sdc1', 'mount': '/c1', 'label': None},
        {'source': '/dev/sdc2', 'mount': '/c2', 'label': None}]
    monkeypatch.setattr(Survival, '_mounts', classmethod(lambda c: mounts))
    monkeypatch.setattr(Survival, '_choose_mount', staticmethod(lambda s: s[-1]['mount']))
    assert Survival.resolve_target(str(tmp_path)) == str(tmp_path)
    assert Survival.resolve_target('/dev/sdb1') == '/m1'
    assert Survival.resolve_target('sdb') == '/m1'  # one partition
    assert Survival.resolve_target('sdc') == '/c2'  # the user chooses
    assert Survival.resolve_target('./new/dir') == './new/dir'
    with pytest.raises(SurvivalError, match='is not mounted'):
        Survival.resolve_target('/dev/sdz9')
    with pytest.raises(SurvivalError, match='no mounted support named'):
        Survival.resolve_target('NOLABEL')


def test_lsblk_nodes():
    nodes = [
        {'name': 'sda', 'rm': False, 'children': [{'name': 'sda1', 'rm': False}]},
        {'name': 'sdb', 'tran': 'usb', 'children': [
            {'name': 'sdb1', 'mountpoint': [], 'fstype': '', 'label': ''}]},
        {'name': 'sdc', 'rm': '1', 'mountpoint': ['/c']},
    ]
    found = Survival._lsblk_nodes(nodes)
    assert [(f['device'], f['mount']) for f in found] == [
        ('/dev/sdb1', None), ('/dev/sdc', '/c')]
    assert Survival._lsblk_nodes([]) == []


def test_usb_targets_linux_reads_lsblk(monkeypatch):
    fake_run(monkeypatch, json.dumps({'blockdevices': [
        {'name': 'sdb', 'tran': 'usb', 'mountpoint': '/k'}]}))
    assert Survival._usb_targets_linux()[0]['mount'] == '/k'


@pytest.mark.parametrize('kwargs', [
    {'stdout': 'not json'}, {'returncode': 1}, {'error': OSError()}])
def test_usb_targets_linux_falls_back_to_sysfs(monkeypatch, kwargs):
    fake_run(monkeypatch, **kwargs)
    monkeypatch.setattr(Survival, '_usb_targets_sysfs', classmethod(lambda c: ['sysfs']))
    assert Survival._usb_targets_linux() == ['sysfs']


def test_usb_targets_sysfs(monkeypatch, tmp_path):
    for name, flag in (('sda', '0'), ('sdb', '1'), ('sdc', None)):
        (tmp_path / name).mkdir()
        if flag is not None:
            (tmp_path / name / 'removable').write_text(flag + '\n')
    monkeypatch.setattr(survival.glob, 'glob',
        lambda p: [str(tmp_path / n) for n in ('sdc', 'sdb', 'sda')])
    monkeypatch.setattr(Survival, '_mounts', classmethod(lambda c: [
        {'source': '/dev/sda1', 'mount': '/a', 'fstype': 'ext4'},
        {'source': '/dev/sdb1', 'mount': '/b', 'fstype': 'vfat'}]))
    assert [f['mount'] for f in Survival._usb_targets_sysfs()] == ['/b']


@pytest.mark.parametrize('output,expected', [
    (b'', None), (b'garbage', None), (plistlib.dumps([1]), None),
    (plistlib.dumps({'a': 1}), {'a': 1})])
def test_diskutil_plist_limits(output, expected):
    assert Survival._diskutil_plist(output) == expected


def test_usb_targets_darwin(monkeypatch):
    infos = {'/Volumes/fixed': plistlib.dumps({'Protocol': 'SATA'}),
        '/Volumes/key': plistlib.dumps({'Protocol': 'USB',
            'DeviceNode': '/dev/disk2', 'FilesystemName': 'MS-DOS'})}
    real = survival.os.path.isdir
    monkeypatch.setattr(survival.os.path, 'isdir',
        lambda p: True if p.startswith('/Volumes') else real(p))
    monkeypatch.setattr(survival.os, 'listdir', lambda p: ['key', 'fixed', 'broken'])

    def run(cmd, **kwargs):
        if cmd[-1] not in infos:
            return subprocess.CompletedProcess(cmd, 1, b'', b'')
        return subprocess.CompletedProcess(cmd, 0, infos[cmd[-1]], b'')

    monkeypatch.setattr(survival.subprocess, 'run', run)
    assert Survival._usb_targets_darwin() == [{'device': '/dev/disk2',
        'mount': '/Volumes/key', 'fstype': 'MS-DOS', 'label': 'key'}]


def test_build_binaries_without_compiler(monkeypatch, tmp_path):
    monkeypatch.setattr(survival.shutil, 'which', lambda name: None)
    lines = []
    Survival()._build_binaries(str(tmp_path), str(tmp_path), lines)
    assert 'no C compiler' in lines[0]


def test_build_binaries_compile_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(survival.shutil, 'which', lambda name: '/bin/cc')
    fake_run(monkeypatch, returncode=1)
    lines = []
    Survival()._build_binaries(str(tmp_path), str(tmp_path), lines)
    assert 'compile failed' in lines[0]


@pytest.mark.parametrize('error', [None, OSError('nope')])
def test_build_binaries_never_ships_a_failed_selftest(monkeypatch, tmp_path, error):
    monkeypatch.setattr(survival.shutil, 'which', lambda name: '/bin/cc')
    monkeypatch.setattr(Survival, '_build_one_binary',
        classmethod(lambda c, *a, **k: True))
    fake_run(monkeypatch, returncode=1, error=error)
    with pytest.raises(SurvivalError, match='self-test'):
        Survival()._build_binaries(str(tmp_path), str(tmp_path), [])
    assert not list((tmp_path / Survival.BINARIES_DIR).iterdir())
