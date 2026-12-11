# -*- encoding: utf-8 -*-
"""Robustness tests : the coffers hold critical data, so an error, a crash, a
full disk, a concurrent access or an unusual input must never destroy or
corrupt what is already stored.

"""
import io
import os
from pathlib import Path
import sys
import glob
import json
import random
import threading
import subprocess
import textwrap
from unittest import mock

import pytest
from filelock import FileLock

from cofferfile import CHUNK_SIZE
from naclfile.tar import TarFile as StoreTarFile
from pycoffer.coffers.bank import CofferBank
from pycoffer.coffers.null import CofferNull
from pycoffer.coffers.store import CofferStore


def clear_dirs(path):
    return glob.glob(os.path.join(path, '.coff_*'))


def read_all(cls, fname, keys, tmp=None):
    with cls(fname, mode='r', temp_dir=tmp, **keys) as ff:
        return {m.name: ff.read(m.name) for m in ff.getmembers()}


@pytest.fixture
def coffer(random_path):
    """A Store coffer with 3 files : (class, filename, keys, content)"""
    fname = os.path.join(random_path, 'c.coffer')
    keys = CofferStore.gen_params()
    content = {'a': b'alpha' * 100, 'sub/b': os.urandom(5000), 'sub/deep/c': b''}
    with CofferStore(fname, mode='w', **keys) as ff:
        for name, data in content.items():
            ff.write(data, name)
    return CofferStore, fname, keys, content


# --------------------------------------------------------------------------
# Writing is atomic : the previous coffer survives any failure
# --------------------------------------------------------------------------

@pytest.mark.parametrize('exc', [OSError('disk full'), RuntimeError('boom'), KeyboardInterrupt(), MemoryError()])
def test_failure_while_writing_keeps_previous_coffer(coffer, random_path, exc):
    cls, fname, keys, content = coffer
    before = Path(fname).read_bytes()
    ff = cls(fname, mode='a', temp_dir=random_path, **keys).open()
    ff.write(b'new', 'new')
    with mock.patch.object(cls, '_write_container', side_effect=exc):
        with pytest.raises(type(exc)):
            ff.close()
    assert Path(fname).read_bytes() == before
    assert sorted(os.listdir(random_path)) == ['c.coffer']
    assert clear_dirs(random_path) == []
    assert read_all(cls, fname, keys, random_path) == content


def test_failure_in_the_middle_of_the_container(coffer, random_path):
    """The container is half written when it fails"""
    cls, fname, keys, content = coffer
    before = Path(fname).read_bytes()
    ff = cls(fname, mode='a', temp_dir=random_path, **keys).open()
    for i in range(10):
        ff.write(os.urandom(2000), 'big%s' % i)
    calls = {'n': 0}
    real = StoreTarFile.add

    def failing_add(self, *args, **kwargs):
        calls['n'] += 1
        if calls['n'] == 5:
            raise OSError('disk full')
        return real(self, *args, **kwargs)
    with mock.patch.object(StoreTarFile, 'add', failing_add):
        with pytest.raises(OSError):
            ff.close()
    assert calls['n'] == 5
    assert Path(fname).read_bytes() == before
    assert sorted(os.listdir(random_path)) == ['c.coffer']


@pytest.mark.parametrize('where', ['_fsync_path', 'replace'])
def test_failure_when_committing_keeps_previous_coffer(coffer, random_path, where):
    cls, fname, keys, content = coffer
    before = Path(fname).read_bytes()
    ff = cls(fname, mode='a', temp_dir=random_path, **keys).open()
    ff.write(b'new', 'new')
    target = mock.patch.object(cls, '_fsync_path', side_effect=OSError('io error')) \
        if where == '_fsync_path' else mock.patch('os.replace', side_effect=OSError('io error'))
    with target:
        with pytest.raises(OSError):
            ff.close()
    assert Path(fname).read_bytes() == before
    assert sorted(os.listdir(random_path)) == ['c.coffer']


def test_hard_crash_while_writing_keeps_previous_coffer(coffer, random_path):
    """The process dies (power loss like) in the middle of the write"""
    cls, fname, keys, content = coffer
    before = Path(fname).read_bytes()
    code = textwrap.dedent('''
        import os, sys
        from pycoffer.coffers.store import CofferStore
        key = bytes.fromhex(sys.argv[2])
        from naclfile.tar import TarFile
        real = TarFile.add
        def add(self, *a, **k):
            real(self, *a, **k)
            os._exit(7)
        TarFile.add = add
        ff = CofferStore(sys.argv[1], mode='a', temp_dir=sys.argv[3], coffer_key=key).open()
        ff.write(b'x' * 10000, 'crash')
        ff.close()
    ''')
    proc = subprocess.run([sys.executable, '-c', code, fname, keys['coffer_key'].hex(), random_path])
    assert proc.returncode == 7
    assert Path(fname).read_bytes() == before
    assert read_all(cls, fname, keys, random_path) == content
    # What a crash leaves is a partial encrypted file, never the coffer
    leftovers = [f for f in os.listdir(random_path) if f not in ('c.coffer', 'c.coffer.lock') and not f.startswith('.coff_')]
    assert all(f.endswith('.tmp') for f in leftovers)
    # and the next write works
    with cls(fname, mode='a', **keys) as ff:
        ff.write(b'again', 'again')
    assert read_all(cls, fname, keys)['again'] == b'again'


def test_backup_keeps_the_previous_version(random_path):
    fname = os.path.join(random_path, 'bk.coffer')
    keys = CofferStore.gen_params()
    for version in (b'v1', b'v2', b'v3'):
        with CofferStore(fname, mode='a', backup='.bak', **keys) as ff:
            ff.write(version, 'v')
    assert read_all(CofferStore, fname, keys)['v'] == b'v3'
    assert read_all(CofferStore, fname + '.bak', keys)['v'] == b'v2'
    assert sorted(os.listdir(random_path)) == ['bk.coffer', 'bk.coffer.bak']


def test_backup_survives_a_failed_write(random_path):
    fname = os.path.join(random_path, 'bf.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', backup='.bak', **keys) as ff:
        ff.write(b'v1', 'v')
    ff = CofferStore(fname, mode='a', backup='.bak', **keys).open()
    ff.write(b'v2', 'v')
    with mock.patch.object(CofferStore, '_write_container', side_effect=OSError):
        with pytest.raises(OSError):
            ff.close()
    assert read_all(CofferStore, fname, keys)['v'] == b'v1'
    assert not os.path.exists(fname + '.bak')


def test_write_in_a_missing_directory(random_path):
    """Either an error, or a complete coffer : never a half done state"""
    fname = os.path.join(random_path, 'nodir', 'x.coffer')
    try:
        with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
            ff.write(b'x', 'x')
    except OSError:
        assert not os.path.exists(fname)
    else:
        assert read_all(CofferNull, fname, {}) == {'x': b'x'}
    assert clear_dirs(random_path) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory rights")
def test_write_in_a_read_only_directory(random_path):
    ro = os.path.join(random_path, 'ro')
    os.makedirs(ro)
    fname = os.path.join(ro, 'x.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'orig', 'a')
    os.chmod(ro, 0o500)
    try:
        with pytest.raises(OSError):
            with CofferNull(fname, mode='a', temp_dir=random_path) as ff:
                ff.write(b'new', 'a')
    finally:
        os.chmod(ro, 0o700)
    assert read_all(CofferNull, fname, {})['a'] == b'orig'
    assert clear_dirs(random_path) == []


# --------------------------------------------------------------------------
# Data : any content, any size
# --------------------------------------------------------------------------

@pytest.mark.parametrize('size', [0, 1, 15, 16, 17, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 7])
def test_roundtrip_sizes_around_chunks(random_path, size):
    fname = os.path.join(random_path, 's.coffer')
    keys = CofferBank.gen_params()
    data = os.urandom(size)
    with CofferBank(fname, mode='w', **keys) as ff:
        ff.write(data, 'data')
    assert read_all(CofferBank, fname, keys)['data'] == data


@pytest.mark.parametrize('name', [
    'simple', 'with space', 'é-à-ü', '日本語/ファイル', 'emoji-😀', 'a' * 120, 'x/' * 20 + 'f',
    '-leading-dash', '.hidden', 'dot.dot.dot', "quote'\"quote", 'semi;colon&amp|pipe', 'new\nline', 'tab\t',
])
def test_roundtrip_unusual_names(random_path, name):
    fname = os.path.join(random_path, 'n.coffer')
    keys = CofferBank.gen_params()
    with CofferBank(fname, mode='w', **keys) as ff:
        ff.write(b'data', name)
    assert read_all(CofferBank, fname, keys) == {name: b'data'}


def test_roundtrip_many_files(random_path):
    fname = os.path.join(random_path, 'many.coffer')
    keys = CofferBank.gen_params()
    rnd = random.Random(1)
    content = {'d%s/f%s' % (i % 7, i): rnd.randbytes(rnd.randrange(0, 3000)) for i in range(150)}
    with CofferBank(fname, mode='w', **keys) as ff:
        for name, data in content.items():
            ff.write(data, name)
    assert read_all(CofferBank, fname, keys) == content


def test_roundtrip_incompressible_and_compressible(random_path):
    fname = os.path.join(random_path, 'cmp.coffer')
    keys = CofferBank.gen_params()
    content = {'zeros': b'\x00' * 2_000_000, 'random': os.urandom(300_000), 'text': b'hello world ' * 50_000}
    with CofferBank(fname, mode='w', **keys) as ff:
        for name, data in content.items():
            ff.write(data, name)
    assert read_all(CofferBank, fname, keys) == content
    assert os.path.getsize(fname) < 2_000_000  # the zeros are compressed


def test_unicode_text_helpers(random_path):
    fname = os.path.join(random_path, 'u.coffer')
    keys = CofferStore.gen_params()
    lines = ['é', 'ü', '日本語', '😀']
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.writelines(lines, 'text')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.readlines('text') == lines


def test_overwrite_and_append_semantics(random_path):
    fname = os.path.join(random_path, 'oa.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'one', 'f')
        ff.write(b'two', 'f')
        ff.append(b'+three', 'f')
        ff.append(b'new', 'g')
    assert read_all(CofferStore, fname, keys) == {'f': b'two+three', 'g': b'new'}


def test_mode_w_replaces_the_whole_coffer(random_path):
    fname = os.path.join(random_path, 'w.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'old', 'old')
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'new', 'new')
    assert read_all(CofferStore, fname, keys) == {'new': b'new'}


def test_many_open_close_cycles_are_stable(random_path):
    fname = os.path.join(random_path, 'cy.coffer')
    keys = CofferBank.gen_params()
    expected = {}
    for i in range(30):
        with CofferBank(fname, mode='a', temp_dir=random_path, **keys) as ff:
            ff.write(('v%s' % i).encode(), 'f%s' % (i % 5))
            expected['f%s' % (i % 5)] = ('v%s' % i).encode()
    assert read_all(CofferBank, fname, keys, random_path) == expected
    assert sorted(os.listdir(random_path)) == ['cy.coffer']


def test_reading_twice_in_a_row(coffer, random_path):
    cls, fname, keys, content = coffer
    for _ in range(3):
        assert read_all(cls, fname, keys, random_path) == content
    assert sorted(os.listdir(random_path)) == ['c.coffer']


def test_extractall_then_add_back(coffer, random_path):
    cls, fname, keys, content = coffer
    out = os.path.join(random_path, 'out')
    with cls(fname, mode='r', **keys) as ff:
        ff.extractall(out)
    other = os.path.join(random_path, 'o.coffer')
    with cls(other, mode='w', **keys) as ff:
        ff.add(out, arcname='')
    assert {k.lstrip('/'): v for k, v in read_all(cls, other, keys).items()} == content


# --------------------------------------------------------------------------
# Errors must always release everything
# --------------------------------------------------------------------------

@pytest.mark.parametrize('exc', [ValueError, KeyboardInterrupt, SystemExit, GeneratorExit])
def test_exception_in_the_body_releases_everything(coffer, random_path, exc):
    cls, fname, keys, content = coffer
    with pytest.raises(exc):
        with cls(fname, mode='r', temp_dir=random_path, **keys):
            raise exc()
    assert clear_dirs(random_path) == []
    # lock released : can be opened right now
    with cls(fname, mode='a', lock_timeout=0.2, **keys):
        pass


def test_failed_open_can_be_retried(coffer, random_path):
    cls, fname, keys, content = coffer
    for _ in range(3):
        with pytest.raises(Exception):
            cls(fname, mode='r', temp_dir=random_path, **cls.gen_params()).open()
    assert clear_dirs(random_path) == []
    assert read_all(cls, fname, keys, random_path) == content


def test_failure_while_extracting_cleans(coffer, random_path):
    cls, fname, keys, content = coffer
    with mock.patch('tempfile.mkdtemp', side_effect=OSError('no space')):
        with pytest.raises(OSError):
            cls(fname, mode='r', temp_dir=random_path, **keys).open()
    assert not os.path.exists(fname + '.lock')
    assert read_all(cls, fname, keys, random_path) == content


def test_temp_dir_missing_or_full(coffer, random_path):
    cls, fname, keys, content = coffer
    with pytest.raises(OSError):
        cls(fname, mode='r', temp_dir=os.path.join(random_path, 'nothere'), **keys).open()
    assert not os.path.exists(fname + '.lock')
    assert read_all(cls, fname, keys) == content


def test_operations_after_close_are_refused(coffer, random_path):
    cls, fname, keys, content = coffer
    ff = cls(fname, mode='a', temp_dir=random_path, **keys).open()
    ff.close()
    with pytest.raises(Exception):
        ff.write(b'x', 'x')
    ff.close()
    assert read_all(cls, fname, keys) == content


def test_garbage_in_tmp_dir_is_ignored(coffer, random_path):
    """Other files in tmp (even named like ours) don't disturb the coffer"""
    cls, fname, keys, content = coffer
    os.makedirs(os.path.join(random_path, '.coff_old'))
    Path(os.path.join(random_path, '.coff_old', 'stale')).write_text('stale')
    assert read_all(cls, fname, keys, random_path) == content
    assert os.path.exists(os.path.join(random_path, '.coff_old', 'stale'))


# --------------------------------------------------------------------------
# Concurrency
# --------------------------------------------------------------------------

def test_threads_writing_in_the_same_coffer(random_path):
    fname = os.path.join(random_path, 'th.coffer')
    keys = CofferStore.gen_params()
    errors = []
    with CofferStore(fname, mode='w', temp_dir=random_path, **keys) as ff:
        def work(n):
            try:
                for i in range(25):
                    ff.write(('%s-%s' % (n, i)).encode(), 'd%s/f%s' % (n, i))
                    if i % 5 == 0:
                        ff.flush()
                    ff.getmembers()
            except Exception as e:  # noqa
                errors.append(e)
        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert errors == []
    content = read_all(CofferStore, fname, keys, random_path)
    assert len(content) == 8 * 25
    assert content['d3/f7'] == b'3-7'


def test_processes_appending_never_lose_an_update(random_path):
    """Each process opens, adds one file, closes : nobody must overwrite the others"""
    fname = os.path.join(random_path, 'mp.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'start', 'start')
    code = textwrap.dedent('''
        import sys
        from pycoffer.coffers.store import CofferStore
        name, key, fname = sys.argv[1], bytes.fromhex(sys.argv[2]), sys.argv[3]
        for i in range(3):
            with CofferStore(fname, mode='a', lock_timeout=60, coffer_key=key) as ff:
                ff.write(name.encode(), 'p%s/%s' % (name, i))
    ''')
    procs = [subprocess.Popen([sys.executable, '-c', code, str(n), keys['coffer_key'].hex(), fname])
        for n in range(4)]
    assert [p.wait(timeout=120) for p in procs] == [0, 0, 0, 0]
    content = read_all(CofferStore, fname, keys)
    assert len(content) == 1 + 4 * 3
    assert all(content['p%s/%s' % (n, i)] == str(n).encode() for n in range(4) for i in range(3))
    assert sorted(f for f in os.listdir(random_path) if not f.endswith('.lock')) == ['mp.coffer']


def test_readers_during_a_write_see_a_complete_coffer(random_path):
    """The coffer is replaced atomically : a reader never sees a partial file"""
    fname = os.path.join(random_path, 'rw.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'0' * 1000, 'f')
    stop = threading.Event()
    bad = []

    def reader():
        while not stop.is_set():
            try:
                with open(fname, 'rb') as f:
                    raw = f.read()
                # Parse without lock : the file must always be a whole coffer
                with StoreTarFile(fileobj=io.BytesIO(raw), mode='rb', secret_key=keys['coffer_key']) as tf:
                    tf.getmembers()
            except Exception as e:  # noqa
                bad.append(e)
    t = threading.Thread(target=reader)
    t.start()
    try:
        for i in range(15):
            with CofferStore(fname, mode='a', **keys) as ff:
                ff.write(str(i).encode() * 2000, 'f')
    finally:
        stop.set()
        t.join()
    assert bad == []


def test_stale_lock_file_of_a_dead_process(random_path):
    """A process killed while holding the coffer must not block it forever"""
    fname = os.path.join(random_path, 'dead.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'x', 'x')
    code = textwrap.dedent('''
        import os, sys
        from pycoffer.coffers.store import CofferStore
        CofferStore(sys.argv[1], mode='a', temp_dir=sys.argv[3], coffer_key=bytes.fromhex(sys.argv[2])).open()
        os._exit(3)
    ''')
    assert subprocess.run([sys.executable, '-c', code, fname, keys['coffer_key'].hex(), random_path]).returncode == 3
    with CofferStore(fname, mode='a', lock_timeout=2, **keys) as ff:
        assert ff.read('x') == b'x'


# --------------------------------------------------------------------------
# Fuzzing : random damage never gives wrong data, hangs or leaks
# --------------------------------------------------------------------------

@pytest.mark.parametrize('seed', range(6))
def test_fuzz_damaged_coffer(coffer, random_path, seed):
    cls, fname, keys, content = coffer
    raw = Path(fname).read_bytes()
    rnd = random.Random(seed)
    target = os.path.join(random_path, 'fuzz.coffer')
    for _ in range(25):
        data = bytearray(raw)
        for _ in range(rnd.randrange(1, 4)):
            op = rnd.choice(['flip', 'cut', 'insert', 'zero', 'dup'])
            pos = rnd.randrange(len(data))
            if op == 'flip':
                data[pos] ^= 1 << rnd.randrange(8)
            elif op == 'cut':
                del data[pos:]
            elif op == 'insert':
                data[pos:pos] = rnd.randbytes(rnd.randrange(1, 40))
            elif op == 'zero':
                data[pos:pos + 16] = b'\x00' * 16
            else:
                data[pos:pos] = data[max(0, pos - 50):pos]
        with open(target, 'wb') as f:
            f.write(data)
        try:
            res = read_all(cls, target, keys, random_path)
        except Exception:  # noqa : refused is fine (but only Exception : no hang / crash)
            res = None
        assert res is None or res == content
        assert clear_dirs(random_path) == []
        assert not os.path.exists(target + '.lock')


# --------------------------------------------------------------------------
# Plugins / config robustness
# --------------------------------------------------------------------------

def test_plugin_data_roundtrip_through_close_and_reopen(random_path):
    from pycoffer.plugins.password import PasswordInfo
    fname = os.path.join(random_path, 'pw.coffer')
    keys = CofferBank.gen_params()
    with CofferBank(fname, mode='w', **keys) as ff:
        with ff.plugin('password') as plg:
            for i in range(20):
                plg.add(PasswordInfo(name='n%s' % i, username='u', password='pw é 😀 %s' % i, owner='o'))
    with CofferBank(fname, mode='a', **keys) as ff:
        with ff.plugin('password') as plg:
            assert len(plg.getmembers()) == 20
            assert plg.get(('o', 'n7')).password == 'pw é 😀 7'
            plg.delete(plg.get(('o', 'n7')))
    with CofferBank(fname, mode='r', **keys) as ff:
        with ff.plugin('password') as plg:
            assert len(plg.getmembers()) == 19


def test_pickle_roundtrip_of_common_types(random_path):
    fname = os.path.join(random_path, 'pk.coffer')
    value = {'a': [1, 2.5, None, True], 'b': (b'bytes', 'é'), 'c': {1, 2}, 'd': {'nested': {'x': 1}}}
    with CofferNull(fname, mode='w') as ff:
        ff.pickle_dump(value, 'v')
    with CofferNull(fname, mode='r') as ff:
        assert ff.pickle_load('v') == value


def test_config_with_binary_keys_roundtrip(random_path):
    """The keys of the configuration file are bytes : they must survive YAML"""
    import yaml
    from pycoffer.config import Config
    keys = CofferBank.gen_params()
    conf = os.path.join(random_path, 'rc.yml')
    with open(conf, 'w') as f:
        yaml.safe_dump({'c': dict(type='bank', location=os.path.join(random_path, 'c.coffer'), **keys)}, f)
    os.chmod(conf, 0o600)
    spec = Config(conf).coffer('c')
    assert spec['coffer_key'] == keys['coffer_key']
    assert spec['secure_key'] == keys['secure_key']
    with spec['class'](spec['location'], mode='w', coffer_key=spec['coffer_key'], secure_key=spec['secure_key']) as ff:
        ff.write(b'x', 'x')
    assert json.dumps(sorted(os.listdir(random_path))) == '["c.coffer", "rc.yml"]'


# --------------------------------------------------------------------------
# Dependencies : the api of pyzstd / naclfile / aesfile / cofferfile
# --------------------------------------------------------------------------

@pytest.mark.parametrize('mode', ['w', 'a'])
@pytest.mark.parametrize('name', ['bank', 'store', 'market', 'null'])
def test_read_in_the_same_session_as_write(name, mode, random_path):
    """Compression options (pyzstd CParameter) are refused by pyzstd >= 0.18
    when reading : reading in a coffer opened to write must still work"""
    import importlib
    cls = {'bank': CofferBank, 'store': CofferStore, 'null': CofferNull,
        'market': importlib.import_module('pycoffer.coffers.market').CofferMarket}[name]
    fname = os.path.join(random_path, 'rw.coffer')
    keys = cls.gen_params()
    with cls(fname, mode='w', **keys) as ff:
        ff.write(b'first', 'first')
    out = os.path.join(random_path, 'out')
    with cls(fname, mode=mode, **keys) as ff:
        if mode == 'w':  # starts from an empty coffer
            ff.write(b'first', 'first')
        assert ff.read('first') == b'first'
        ff.write('héllo\nworld'.encode(), 'text')
        assert ff.readlines('text') == ['héllo', 'world'] or ff.readlines('text') == ['héllo\n', 'world']
        ff.pickle_dump({'k': [1, 2]}, 'obj')
        assert ff.pickle_load('obj') == {'k': [1, 2]}
        ff.append(b'+more', 'first')
        assert ff.read('first') == b'first+more'
        ff.extractall(out)
        ff.extract('first', path=os.path.join(random_path, 'one'))
    assert Path(os.path.join(out, 'first')).read_bytes() == b'first+more'
    assert Path(os.path.join(random_path, 'one', 'first')).read_bytes() == b'first+more'
    assert read_all(cls, fname, keys)['first'] == b'first+more'


# --------------------------------------------------------------------------
# The lock file is removed on close : this must never let two processes in
# --------------------------------------------------------------------------

def test_lock_removal_never_lets_two_holders_in(random_path, monkeypatch):
    """Replay of the interleaving which lost updates on a loaded machine.

    P1 closes while P2 waits for the lock and P3 arrives after the lock file
    was removed. If the file is removed after the lock is released, P2 gets the
    lock of a file which doesn't exist anymore while P3 creates another one :
    both are inside, and one overwrites the other."""
    import threading
    import time

    fname = os.path.join(random_path, 'race.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'x', 'a')

    real_remove = os.remove

    def slow_remove(path, *args, **kwargs):
        if str(path).endswith('.lock'):
            time.sleep(0.3)                     # widen the window around the removal
        return real_remove(path, *args, **kwargs)

    monkeypatch.setattr(os, 'remove', slow_remove)
    events = []
    t0 = time.monotonic()

    def worker(name, start, hold):
        time.sleep(start)
        with CofferNull(fname, mode='a', lock_timeout=30):
            events.append((time.monotonic() - t0, name, 'enter'))
            time.sleep(hold)
            events.append((time.monotonic() - t0, name, 'exit'))

    threads = [threading.Thread(target=worker, args=a)
        for a in (('P1', 0.0, 0.3), ('P2', 0.1, 1.2), ('P3', 0.9, 0.2))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    inside = set()
    for _, name, what in sorted(events):
        if what == 'enter':
            assert not inside, f'{name} entered while {inside} was inside'
            inside.add(name)
        else:
            inside.discard(name)
    assert len(events) == 6
    assert not os.path.exists(fname + '.lock')


def test_lock_descriptor_is_available_from_filelock(random_path):
    """The check of the lock needs the descriptor held by filelock (an internal).
    If a new version of filelock hides it, the check would silently be skipped : fail loudly instead."""
    from pycoffer import _locked_fd
    lock = FileLock(os.path.join(random_path, 'x.lock'))
    with lock:
        fd = _locked_fd(lock)
        assert isinstance(fd, int)
        assert os.fstat(fd).st_ino == os.stat(lock.lock_file).st_ino


def test_lock_of_a_removed_file_is_not_kept(random_path):
    """If the lock file is removed while we wait for it, we lock the new one"""
    from pycoffer import _lock_is_current
    path = os.path.join(random_path, 'l.lock')
    lock = FileLock(path)
    lock.acquire()
    try:
        assert _lock_is_current(lock) is True
        os.remove(path)
        assert _lock_is_current(lock) is False               # removed
        Path(path).write_text('')
        assert _lock_is_current(lock) is False               # replaced by another file
    finally:
        lock.release()
