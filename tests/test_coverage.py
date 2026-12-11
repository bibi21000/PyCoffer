"""Tests of the paths which are hard to reach from the public API.

The subprocess tests of test_security.py prove the behavior end to end, but
coverage doesn't see a subprocess : these tests run the same machinery (signal
handlers, atexit wipe, forked child, error paths) in the process.
"""
import errno
import io
import os
import shutil
import signal
import tarfile
import tempfile
import threading
from pathlib import Path

import pytest
from click.testing import CliRunner

import pycoffer
from pycoffer import _normalize_name, main_cli
from pycoffer.coffers.bank import CofferBank
from pycoffer.coffers.null import CofferNull
from pycoffer.coffers.store import CofferStore


def clear_dirs(path):
    return [n for n in os.listdir(path) if n.startswith('.coff_')]


# --------------------------------------------------------------------------
# names
# --------------------------------------------------------------------------

@pytest.mark.parametrize('name', ['', '/', '//x', 'a\x00b', '..', '../x', 'a/../../x', '.'])
def test_invalid_names_are_refused(name):
    with pytest.raises(ValueError):
        _normalize_name(name)


@pytest.mark.parametrize(('name', 'wanted'), [
    ('a', 'a'), ('/a', 'a'), ('a/./b', 'a/b'), ('a//b', 'a/b'), ('a/b/../c', 'a/c'), ('./a', 'a'),
])
def test_names_are_normalized(name, wanted):
    assert _normalize_name(name) == wanted


# --------------------------------------------------------------------------
# private files and directories (S12)
# --------------------------------------------------------------------------

def test_makedirs_private_tolerates_a_race_but_not_a_file(random_path, monkeypatch):
    target = os.path.join(random_path, 'a', 'b')
    real_mkdir = os.mkdir

    def racing_mkdir(path, mode=0o777):
        real_mkdir(path, mode)              # someone else created it just before us
        raise FileExistsError(errno.EEXIST, 'exists', path)

    monkeypatch.setattr(os, 'mkdir', racing_mkdir)
    pycoffer._makedirs_private(target)
    monkeypatch.undo()
    assert os.path.isdir(target)

    afile = os.path.join(random_path, 'file')
    Path(afile).write_text('x')
    with pytest.raises(FileExistsError):
        pycoffer._makedirs_private(os.path.join(afile, 'sub'))


def test_create_private_without_fchmod_and_when_fdopen_fails(random_path, monkeypatch):
    path = os.path.join(random_path, 'p')
    monkeypatch.delattr(os, 'fchmod')
    with pycoffer._create_private(path) as f:
        f.write(b'x')
    monkeypatch.undo()
    assert Path(path).read_bytes() == b'x'

    closed = []
    real_close = os.close
    monkeypatch.setattr(os, 'fdopen', lambda *a, **k: (_ for _ in ()).throw(OSError('boom')))
    monkeypatch.setattr(os, 'close', lambda fd: (closed.append(fd), real_close(fd)))
    with pytest.raises(OSError, match='boom'):
        pycoffer._create_private(os.path.join(random_path, 'q'))
    assert len(closed) == 1                  # no descriptor leaked


# --------------------------------------------------------------------------
# the clear directory (S1)
# --------------------------------------------------------------------------

def test_default_temp_dir_falls_back_to_the_system_one(monkeypatch):
    monkeypatch.delenv('PYCOFFER_TMPDIR', raising=False)
    monkeypatch.setattr(pycoffer, '_usable_dir', lambda path: False)
    assert pycoffer.default_temp_dir() == tempfile.gettempdir()


def test_lock_dir_refuses_a_directory_which_is_held(random_path):
    fd = pycoffer._lock_dir(random_path)
    assert fd is not None
    try:
        with pytest.raises(OSError):
            pycoffer._lock_dir(random_path)
    finally:
        os.close(fd)
    os.close(pycoffer._lock_dir(random_path))        # free again


def test_make_clear_dir_retries_when_a_cleaner_was_faster(random_path, monkeypatch):
    real = pycoffer._lock_dir
    calls = []

    def flaky(path):
        calls.append(path)
        if len(calls) == 1:
            raise OSError('taken by a cleaner')
        return real(path)

    monkeypatch.setattr(pycoffer, '_lock_dir', flaky)
    path, fd = pycoffer._make_clear_dir(random_path)
    os.close(fd)
    assert len(calls) == 2 and not os.path.exists(calls[0])      # the first one was removed
    assert os.listdir(random_path) == [os.path.basename(path)]


def test_make_clear_dir_gives_up(random_path, monkeypatch):
    monkeypatch.setattr(pycoffer, '_lock_dir', lambda path: (_ for _ in ()).throw(OSError('never')))
    with pytest.raises(OSError):
        pycoffer._make_clear_dir(random_path)
    assert os.listdir(random_path) == []                       # nothing is left behind


def test_clean_orphans_uses_the_default_base(random_path, monkeypatch):
    monkeypatch.setenv('PYCOFFER_TMPDIR', random_path)
    dead = os.path.join(random_path, '.coff_999999_dead')
    os.makedirs(dead)
    assert pycoffer.clean_orphans() == 1
    assert not os.path.exists(dead)


def test_clean_orphans_skips_what_it_cannot_open_and_a_missing_base(random_path, monkeypatch):
    boom = os.path.join(random_path, '.coff_1_boom')
    os.makedirs(boom)
    real_open = os.open

    def picky(path, *args, **kwargs):
        if str(path).endswith('.coff_1_boom'):
            raise PermissionError(errno.EACCES, 'denied')
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, 'open', picky)
    assert pycoffer.clean_orphans(random_path) == 0
    monkeypatch.undo()
    assert os.path.isdir(boom)
    assert pycoffer.clean_orphans(os.path.join(random_path, 'missing')) == 0


def test_wipe_only_removes_the_directories_of_this_process(random_path, monkeypatch):
    mine = os.path.join(random_path, 'mine')
    parents = os.path.join(random_path, 'parents')
    os.makedirs(mine)
    os.makedirs(parents)
    monkeypatch.setattr(pycoffer, '_open_dirs', {mine: os.getpid(), parents: os.getpid() + 1})
    pycoffer._wipe_open_dirs()
    assert not os.path.exists(mine) and os.path.isdir(parents)


def test_signal_handler_wipes_then_dies_of_the_signal(random_path, monkeypatch):
    mine = os.path.join(random_path, 'mine')
    os.makedirs(mine)
    monkeypatch.setattr(pycoffer, '_open_dirs', {mine: os.getpid()})
    calls = []
    monkeypatch.setattr(signal, 'signal', lambda sig, handler: calls.append(('signal', sig, handler)))
    monkeypatch.setattr(os, 'kill', lambda pid, sig: calls.append(('kill', pid, sig)))
    pycoffer._on_signal(signal.SIGTERM, None)
    assert not os.path.exists(mine)
    assert calls == [('signal', signal.SIGTERM, signal.SIG_DFL), ('kill', os.getpid(), signal.SIGTERM)]


@pytest.mark.skipif(not hasattr(signal, 'SIGHUP'), reason='posix signals')
def test_install_signal_handlers_respects_the_application_and_the_thread(monkeypatch):
    monkeypatch.setattr(pycoffer, '_handled_signals', set())
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGHUP)}
    try:
        # Not the main thread : signal.signal would fail, nothing is done
        thread = threading.Thread(target=pycoffer._install_signal_handlers)
        thread.start()
        thread.join()
        assert pycoffer._handled_signals == set()

        # The application has its own handler : it stays
        def mine(*args):
            pass
        signal.signal(signal.SIGHUP, mine)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        pycoffer._install_signal_handlers()
        assert signal.getsignal(signal.SIGHUP) is mine
        assert signal.getsignal(signal.SIGTERM) is pycoffer._on_signal
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)


# --------------------------------------------------------------------------
# the coffer
# --------------------------------------------------------------------------

def test_forked_child_close_touches_nothing(random_path):
    """What the child of a fork does when it leaves the with block it inherited"""
    ff = CofferNull(os.path.join(random_path, 'f.coffer'), mode='w', temp_dir=random_path).open()
    ff.write(b'parent', 'x')
    dirpath, fd = ff.dirpath, ff._dirfd
    real_pid = ff._owner_pid
    ff._owner_pid = real_pid + 1                    # we are "the child"
    try:
        ff.close()
        assert ff.dirpath is None                   # the child forgot it...
        assert os.path.isdir(dirpath)               # ...but the clear directory is the parent's
        assert not os.path.exists(os.path.join(random_path, 'f.coffer'))      # nothing written
    finally:
        shutil.rmtree(dirpath, ignore_errors=True)
        pycoffer._open_dirs.pop(dirpath, None)
        ff._flock_release_safe()
    with pytest.raises(OSError):
        os.fstat(fd)                                # the child closed its copy of the descriptor


def test_close_without_a_directory_descriptor(random_path):
    ff = CofferNull(os.path.join(random_path, 'd.coffer'), mode='w', temp_dir=random_path).open()
    os.close(ff._dirfd)
    ff._dirfd = None                                # as where flock is not available
    ff.close()
    assert clear_dirs(random_path) == [] and ff.dirpath is None


def test_exclusive_mode_refuses_an_existing_member(random_path):
    with CofferNull(os.path.join(random_path, 'x.coffer'), mode='w', temp_dir=random_path) as ff:
        ff.write(b'1', 'a')
        with pytest.raises(FileExistsError):
            with ff.file('a', 'xb'):
                pass
        with ff.file('b', 'xb') as f:
            f.write(b'2')
        assert ff.read('b') == b'2'


def test_unregister_unknown_name_is_harmless(random_path):
    with CofferNull(os.path.join(random_path, 'u.coffer'), mode='w', temp_dir=random_path) as ff:
        ff.write(b'1', 'a/b')
        ff._unregister('nope')
        assert [m.name for m in ff.getmembers()] == ['a/b']


def test_member_missing_on_disk_is_not_listed(random_path):
    with CofferNull(os.path.join(random_path, 'm.coffer'), mode='w', temp_dir=random_path) as ff:
        ff.write(b'1', 'gone')
        ff.write(b'2', 'kept')
        os.remove([m.path for m in ff.getmembers() if m.name == 'gone'][0])
        assert [m.name for m in ff.getmembers()] == ['kept']


@pytest.mark.parametrize('lock_type', ['w', 'rw'])
def test_lock_types_in_read_and_write_modes(lock_type, random_path):
    fname = os.path.join(random_path, 'l.coffer')
    with CofferNull(fname, mode='w', lock_type=lock_type) as ff:
        ff.write(b'1', 'a')
    with CofferNull(fname, mode='r', lock_type=lock_type) as ff:
        assert ff.read('a') == b'1'
    assert not os.path.exists(fname + '.lock')


def test_lock_file_removed_by_someone_else_is_not_an_error(random_path):
    fname = os.path.join(random_path, 'l.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'1', 'a')
        os.remove(fname + '.lock')
    assert os.path.isfile(fname)


def test_a_coffer_can_be_written_in_a_file_object(random_path):
    fname = os.path.join(random_path, 'fo.coffer')
    keys = CofferStore.gen_params()
    with open(fname, 'w+b') as fo:
        with CofferStore(fname, mode='w', fileobj=fo, **keys) as ff:
            ff.write(b'in a fileobj', 'a')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'in a fileobj'


def test_failed_write_removes_the_temporary_file_and_keeps_the_coffer(random_path, monkeypatch):
    fname = os.path.join(random_path, 'w.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'good', 'a')
    before = Path(fname).read_bytes()
    ff = CofferStore(fname, mode='a', temp_dir=random_path, **keys).open()
    ff.write(b'new', 'a')
    monkeypatch.setattr(CofferStore, '_write_container',
        lambda self, filename, fileobj: (_ for _ in ()).throw(RuntimeError('disk on fire')))
    with pytest.raises(RuntimeError):
        ff.flush()
    monkeypatch.undo()
    ff.close(commit=False)
    assert Path(fname).read_bytes() == before
    assert [n for n in os.listdir(random_path) if n.endswith('.tmp')] == []


# ---- containers made by someone else

def _tar_with(fname, members):
    from cofferfile.zstd import ZstdTarFile
    with ZstdTarFile(fname, 'w') as tf:
        for name, data, kind, mtime in members:
            ti = tarfile.TarInfo(name)
            ti.type = kind
            ti.mtime = mtime
            ti.size = len(data) if kind == tarfile.REGTYPE else 0
            tf.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def test_directory_members_of_a_container_are_ignored(random_path):
    fname = os.path.join(random_path, 'dirs.coffer')
    _tar_with(fname, [('d', b'', tarfile.DIRTYPE, 0), ('d/f', b'in dir', tarfile.REGTYPE, 0)])
    with CofferNull(fname, mode='r', temp_dir=random_path) as ff:
        assert [m.name for m in ff.getmembers()] == ['d/f']
        assert ff.read('d/f') == b'in dir'


@pytest.mark.parametrize('error', [OverflowError, OSError, ValueError])
def test_unusable_dates_in_a_container_do_not_prevent_reading(random_path, monkeypatch, error):
    fname = os.path.join(random_path, 'dates.coffer')
    _tar_with(fname, [('f', b'data', tarfile.REGTYPE, 2**40)])
    monkeypatch.setattr(os, 'utime', lambda *a, **k: (_ for _ in ()).throw(error('bad date')))
    with CofferNull(fname, mode='r', temp_dir=random_path) as ff:
        assert ff.read('f') == b'data'


# ---- plugins

def test_auth_plugins_are_given_the_coffer_lock(random_path, monkeypatch):
    from pycoffer.plugins import Plugin

    class Dummy(Plugin):
        category = 'auth'

    monkeypatch.setattr(Plugin, 'collect', classmethod(lambda cls, name=None, group=None: [Dummy]))
    with CofferNull(os.path.join(random_path, 'p.coffer'), mode='w', temp_dir=random_path) as ff:
        with ff.plugin('dummy') as plg:
            assert isinstance(plg, Dummy)


# --------------------------------------------------------------------------
# configuration, command line, helpers
# --------------------------------------------------------------------------

def test_generate_from_a_configuration_instance(random_path):
    from pycoffer.config import Config
    conf = os.path.join(random_path, 'rc.yml')
    Path(conf).write_text('{}\n')
    os.chmod(conf, 0o600)
    section = Config(conf).generate('fromconf', type='null')
    assert section['fromconf']['type'] == 'null'


def test_group_command_runs_through_the_group():
    result = CliRunner().invoke(main_cli.cli, ['generate', '--coffer', 'g', '--type', 'null', '--location', '/tmp/x'])
    assert result.exit_code == 0 and 'g:' in result.output


def test_generate_warns_when_the_keys_go_to_a_terminal(mocker):
    from click import testing
    wrapper = getattr(testing, '_NamedTextIOWrapper', None)
    if wrapper is None:
        pytest.skip('click internals changed')
    mocker.patch.object(wrapper, 'isatty', return_value=True)
    result = CliRunner().invoke(main_cli.generate, ['--coffer', 'g', '--type', 'null', '--location', '/tmp/x'])
    assert result.exit_code == 0
    assert 'prefer --output' in result.output


def test_malloc_display_top_prints_the_top_lines(capsys):
    import tracemalloc

    from pycoffer import malloc
    tracemalloc.start()
    try:
        first = bytes(50000)                          # noqa: F841
        second = bytes(40000)                         # noqa: F841
        malloc.display_top(tracemalloc.take_snapshot(), limit=1)
    finally:
        tracemalloc.stop()
    out = capsys.readouterr().out
    assert 'Top 1 lines' in out and 'Total allocated size' in out and 'other' in out


def test_bank_roundtrip_in_a_clean_temp_dir_is_not_left_behind(random_path):
    keys = CofferBank.gen_params()
    with CofferBank(os.path.join(random_path, 'b.coffer'), mode='w', temp_dir=random_path, **keys) as ff:
        ff.write(b'x', 'a')
    assert clear_dirs(random_path) == []
