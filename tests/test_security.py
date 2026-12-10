# -*- encoding: utf-8 -*-
"""Security tests

Threat model : the coffer file (and its backups) can be read, copied and
modified by an attacker who does NOT have the keys; a coffer received from
someone else can be hostile; the machine is shared (other users, logs, tmp).

Tests marked ``xfail(strict=True)`` describe a protection which is *not*
implemented yet (see SECURITY_AUDIT.md, items S1...). They fail on purpose
today and will turn the suite red when the protection is added : just remove
the marker then.
"""
import io
import os
from pathlib import Path
import stat
import struct
import glob
import logging
import tarfile
import subprocess
import sys

import pytest
from click.testing import CliRunner

from cofferfile import read_format_info, META_SIZE
from cofferfile.zstd import ZstdTarFile
from pycoffer import main_cli
from pycoffer.coffers.bank import CofferBank
from pycoffer.coffers.market import CofferMarket
from pycoffer.coffers.null import CofferNull
from pycoffer.coffers.store import CofferStore
from pycoffer.plugins.password import PasswordInfo

MARKER = b'TOPSECRET-MARKER-9f3a1c77d2e84b50'
MARKER_NAME = 'confidential-payroll-2026.txt'
# Bank and Store encrypt the whole container (names, sizes, structure, integrity)
ENCRYPTED = (CofferBank, CofferStore)
# Market encrypts only the content of the files : see S11
CONTENT_ONLY = (CofferMarket,)


def clear_dirs(path):
    return glob.glob(os.path.join(path, '.coff_*'))


def perms(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def make_coffer(cls, path, **kwargs):
    keys = cls.gen_params()
    with cls(path, mode='w', **keys, **kwargs) as ff:
        ff.write(MARKER * 8, MARKER_NAME)
    return keys


def chunks_of(raw):
    """Split a coffer file in its (header, payload) chunks"""
    ret, pos = [], 0
    while pos < len(raw):
        size = struct.unpack('<8I', raw[pos:pos + META_SIZE])[0]
        ret.append(raw[pos:pos + META_SIZE + size])
        pos += META_SIZE + size
    return ret


def opens_ok(cls, path, keys, tmp):
    """Return the content of the coffer or the exception"""
    try:
        with cls(path, mode='r', temp_dir=tmp, **keys) as ff:
            return {m.name: ff.read(m.name) for m in ff.getmembers()}
    except Exception as e:  # noqa
        return e


# --------------------------------------------------------------------------
# At rest : what an attacker sees in the coffer file
# --------------------------------------------------------------------------

@pytest.mark.parametrize('cls', ENCRYPTED)
def test_coffer_file_has_no_plaintext_nor_names(cls, random_path):
    fname = os.path.join(random_path, 'a.coffer')
    make_coffer(cls, fname)
    raw = Path(fname).read_bytes()
    assert MARKER not in raw
    assert MARKER_NAME.encode() not in raw
    assert b'payroll' not in raw
    # No tar / zstd magic neither : nothing identifies the content
    assert b'ustar' not in raw
    assert not raw.startswith(b'\x28\xb5\x2f\xfd')


@pytest.mark.parametrize('cls', ENCRYPTED + CONTENT_ONLY)
def test_content_is_never_in_the_coffer_file(cls, random_path):
    fname = os.path.join(random_path, 'c.coffer')
    make_coffer(cls, fname)
    assert MARKER not in Path(fname).read_bytes()


@pytest.mark.parametrize('cls', ENCRYPTED + CONTENT_ONLY)
def test_two_coffers_with_same_content_differ(cls, random_path):
    """Random nonce : the same data encrypted twice gives different files"""
    keys = cls.gen_params()
    raws = []
    for i in range(2):
        fname = os.path.join(random_path, 'r%s.coffer' % i)
        with cls(fname, mode='w', **keys) as ff:
            ff.write(MARKER * 8, MARKER_NAME)
        raws.append(Path(fname).read_bytes())
    assert raws[0] != raws[1]


@pytest.mark.parametrize('cls', ENCRYPTED)
def test_coffers_use_the_current_integrity_format(cls, random_path):
    """Chunks are chained : removed / duplicated / reordered chunks are detected"""
    fname = os.path.join(random_path, 'f.coffer')
    make_coffer(cls, fname)
    info = read_format_info(fname)
    assert info.is_current
    assert not info.has_legacy


def test_new_coffer_is_private(random_path):
    fname = os.path.join(random_path, 'p.coffer')
    make_coffer(CofferBank, fname)
    assert perms(fname) == 0o600


def test_existing_coffer_rights_are_kept(random_path):
    fname = os.path.join(random_path, 'k.coffer')
    keys = make_coffer(CofferBank, fname)
    os.chmod(fname, 0o640)
    with CofferBank(fname, mode='a', **keys) as ff:
        ff.write(b'more', 'more')
    assert perms(fname) == 0o640


def test_no_temporary_coffer_left_after_write(random_path):
    fname = os.path.join(random_path, 'n.coffer')
    keys = make_coffer(CofferStore, fname)
    with CofferStore(fname, mode='a', **keys) as ff:
        ff.write(b'x', 'x')
    assert sorted(os.listdir(random_path)) == ['n.coffer']


def test_backup_is_as_private_as_the_coffer(random_path):
    fname = os.path.join(random_path, 'b.coffer')
    keys = make_coffer(CofferBank, fname, backup='.bak')
    with CofferBank(fname, mode='a', backup='.bak', **keys) as ff:
        ff.write(b'x', 'x')
    assert perms(fname + '.bak') == 0o600
    assert MARKER not in Path(fname + '.bak').read_bytes()


# --------------------------------------------------------------------------
# Tampering : an attacker modifies the file without the key
# --------------------------------------------------------------------------

@pytest.fixture
def victim(random_path):
    """A coffer with 5 big files (several chunks) and its keys"""
    fname = os.path.join(random_path, 'victim.coffer')
    keys = CofferBank.gen_params()
    with CofferBank(fname, mode='w', **keys) as ff:
        for i in range(5):
            ff.write(os.urandom(150000), 'f%s' % i)
    raw = Path(fname).read_bytes()
    original = opens_ok(CofferBank, fname, keys, random_path)
    assert isinstance(original, dict)
    return fname, keys, raw, original


def attack(victim, random_path, data):
    fname, keys, raw, original = victim
    target = os.path.join(random_path, 'attacked.coffer')
    with open(target, 'wb') as f:
        f.write(data)
    res = opens_ok(CofferBank, target, keys, random_path)
    assert clear_dirs(random_path) == [], 'clear data left by a refused coffer'
    return res, original


def assert_refused_or_identical(res, original):
    """The only acceptable results : an error, or exactly the original data"""
    assert isinstance(res, Exception) or res == original


def test_tamper_truncation_is_detected(victim, random_path):
    raw = victim[2]
    for cut in (1, 7, META_SIZE, 65536, len(raw) // 2, len(raw) - 1):
        res, _ = attack(victim, random_path, raw[:-cut])
        assert isinstance(res, Exception), 'truncated by %s bytes accepted' % cut
    res, _ = attack(victim, random_path, b'')
    assert isinstance(res, Exception)


def test_tamper_appended_data_is_detected(victim, random_path):
    raw = victim[2]
    for extra in (b'\x00', os.urandom(100), raw[:META_SIZE + 10]):
        res, original = attack(victim, random_path, raw + extra)
        assert_refused_or_identical(res, original)


def test_tamper_removed_first_chunk(victim, random_path):
    chunks = chunks_of(victim[2])
    assert len(chunks) > 3
    res, _ = attack(victim, random_path, b''.join(chunks[1:]))
    assert isinstance(res, Exception)


@pytest.mark.parametrize('index', [0, 1, 2, -2, -1])
def test_tamper_removed_chunk(victim, random_path, index):
    chunks = chunks_of(victim[2])
    del chunks[index]
    res, _ = attack(victim, random_path, b''.join(chunks))
    assert isinstance(res, Exception)


def test_tamper_duplicated_chunk(victim, random_path):
    chunks = chunks_of(victim[2])
    chunks.insert(2, chunks[1])
    res, _ = attack(victim, random_path, b''.join(chunks))
    assert isinstance(res, Exception)


def test_tamper_swapped_chunks(victim, random_path):
    chunks = chunks_of(victim[2])
    chunks[1], chunks[2] = chunks[2], chunks[1]
    res, _ = attack(victim, random_path, b''.join(chunks))
    assert isinstance(res, Exception)


def test_tamper_chunk_from_another_coffer(victim, random_path):
    """Same keys, same layout : a chunk of another file can't be spliced"""
    fname, keys, raw, _ = victim
    other = os.path.join(random_path, 'other.coffer')
    with CofferBank(other, mode='w', **keys) as ff:
        for i in range(5):
            ff.write(os.urandom(150000), 'f%s' % i)
    mine, theirs = chunks_of(raw), chunks_of(Path(other).read_bytes())
    mine[2] = theirs[2]
    res, _ = attack(victim, random_path, b''.join(mine))
    assert isinstance(res, Exception)


def test_tamper_downgrade_to_legacy_format(victim, random_path):
    """Forcing the legacy version in the (clear) header must not be accepted"""
    chunks = chunks_of(victim[2])
    forged = []
    for c in chunks:
        words = list(struct.unpack('<8I', c[:META_SIZE]))
        words[1] = 0  # legacy format version
        forged.append(struct.pack('<8I', *words) + c[META_SIZE:])
    res, original = attack(victim, random_path, b''.join(forged))
    assert_refused_or_identical(res, original)


def test_tamper_huge_chunk_size_is_refused_quickly(victim, random_path):
    """A forged size must not make us allocate gigabytes"""
    raw = bytearray(victim[2])
    struct.pack_into('<I', raw, 0, 0xFFFFFFF0)
    res, _ = attack(victim, random_path, bytes(raw))
    assert isinstance(res, ValueError)


def test_tamper_every_header_byte_is_harmless(victim, random_path):
    """Any change in the first header : refused, or exactly the same data"""
    raw = victim[2]
    for pos in range(META_SIZE):
        data = bytearray(raw)
        data[pos] ^= 0x01
        res, original = attack(victim, random_path, bytes(data))
        assert_refused_or_identical(res, original)


def test_tamper_random_bit_flips_never_return_altered_data(victim, random_path):
    import random
    rnd = random.Random(1234)
    raw = victim[2]
    for _ in range(40):
        data = bytearray(raw)
        data[rnd.randrange(len(raw))] ^= 1 << rnd.randrange(8)
        res, original = attack(victim, random_path, bytes(data))
        assert_refused_or_identical(res, original)


def test_not_a_coffer_is_refused(victim, random_path):
    for data in (os.urandom(len(victim[2])), b'\x00' * 4096, b'PK\x03\x04' + os.urandom(100)):
        res, _ = attack(victim, random_path, data)
        assert isinstance(res, Exception)


@pytest.mark.parametrize('cls', ENCRYPTED + CONTENT_ONLY)
def test_wrong_key_is_refused(cls, random_path):
    fname = os.path.join(random_path, 'w.coffer')
    make_coffer(cls, fname)
    res = opens_ok(cls, fname, cls.gen_params(), random_path)
    assert isinstance(res, Exception)  # opening, or reading the content
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')


def test_swapped_keys_of_bank_are_refused(random_path):
    """Both keys are needed : AES alone, or Nacl alone, is not enough"""
    fname = os.path.join(random_path, 'sk.coffer')
    keys = make_coffer(CofferBank, fname)
    other = CofferBank.gen_params()
    assert isinstance(opens_ok(CofferBank, fname, dict(keys, coffer_key=other['coffer_key']), random_path), Exception)
    # With only the AES key the files stay unreadable
    with CofferBank(fname, mode='r', coffer_key=keys['coffer_key'], secure_key=other['secure_key']) as ff:
        with pytest.raises(Exception):
            ff.read(MARKER_NAME)


@pytest.mark.parametrize('bad', [
    {'coffer_key': None}, {'secure_key': None},
    {'coffer_key': b''}, {'secure_key': b''},
    {'coffer_key': b'short'}, {'secure_key': b'short'},
])
def test_invalid_key_is_refused_and_never_writes_in_clear(bad, random_path):
    """The secure key is checked when the content is used, never ignored"""
    fname = os.path.join(random_path, 'nk.coffer')
    keys = make_coffer(CofferBank, fname)
    with pytest.raises(Exception):
        with CofferBank(fname, mode='r', **dict(keys, **bad)) as ff:
            ff.read(MARKER_NAME)
    other = os.path.join(random_path, 'nk2.coffer')
    with pytest.raises(Exception):
        with CofferBank(other, mode='w', temp_dir=random_path, **dict(keys, **bad)) as ff:
            ff.write(MARKER, 'a')
    assert clear_dirs(random_path) == []
    if os.path.exists(other):
        assert MARKER not in Path(other).read_bytes()


# --------------------------------------------------------------------------
# Hostile coffer : valid key, malicious content
# --------------------------------------------------------------------------

def _hostile_coffer(path, make_member):
    with ZstdTarFile(path, 'w') as tf:
        make_member(tf)


def _file_member(name, data=b'evil'):
    def make(tf):
        ti = tarfile.TarInfo(name)
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    return make


def _link_member(kind, name, target):
    def make(tf):
        ti = tarfile.TarInfo(name)
        ti.type = kind
        ti.linkname = target
        tf.addfile(ti)
    return make


@pytest.mark.parametrize('name', ['../../evil', '../evil', 'a/../../evil', '/abs-evil'])
def test_hostile_coffer_cannot_write_outside(random_path, name):
    inner = os.path.join(random_path, 'inner')
    os.makedirs(inner)
    fname = os.path.join(inner, 'h.coffer')
    _hostile_coffer(fname, _file_member(name))
    tmp = os.path.join(inner, 'tmp')
    os.makedirs(tmp)
    try:
        with CofferNull(fname, mode='r', temp_dir=tmp) as ff:
            for m in ff.getmembers():
                assert os.path.realpath(m.path).startswith(os.path.realpath(ff.dirpath) + os.sep)
    except (tarfile.TarError, ValueError, OSError):
        pass
    outside = [p for p in glob.glob(os.path.join(random_path, '**', '*evil*'), recursive=True)
               if not os.path.realpath(p).startswith(os.path.realpath(tmp))]
    assert outside == []
    assert not os.path.exists('/abs-evil')
    assert clear_dirs(tmp) == []


@pytest.mark.parametrize('kind,target', [
    (tarfile.SYMTYPE, '/etc/passwd'),
    (tarfile.SYMTYPE, '../../../etc/passwd'),
    (tarfile.LNKTYPE, '/etc/passwd'),
    (tarfile.CHRTYPE, ''),
    (tarfile.BLKTYPE, ''),
    (tarfile.FIFOTYPE, ''),
])
def test_hostile_coffer_links_and_devices_are_refused(random_path, kind, target):
    fname = os.path.join(random_path, 'h.coffer')
    _hostile_coffer(fname, _link_member(kind, 'link', target))
    with pytest.raises((tarfile.TarError, ValueError, OSError)):
        with CofferNull(fname, mode='r', temp_dir=random_path):
            pass  # pragma: no cover
    assert clear_dirs(random_path) == []


def test_hostile_coffer_setuid_bits_are_dropped(random_path):
    def make(tf):
        ti = tarfile.TarInfo('suid')
        ti.size = 1
        ti.mode = 0o6777
        tf.addfile(ti, io.BytesIO(b'x'))
    fname = os.path.join(random_path, 'h.coffer')
    _hostile_coffer(fname, make)
    with CofferNull(fname, mode='r') as ff:
        mode = perms(os.path.join(ff.dirpath, 'suid'))
        assert not mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWOTH)


@pytest.mark.parametrize('name', ['../x', 'a/../../x', '', '/', '.', '..', '/..', 'a/../..'])
def test_api_refuses_names_outside_the_coffer(random_path, name):
    fname = os.path.join(random_path, 'api.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        for call in (lambda: ff.write(b'x', name), lambda: ff.read(name),
                lambda: ff.delete(name), lambda: ff.extract(name, path=random_path),
                lambda: ff.pickle_dump(1, name), lambda: ff.pickle_load(name)):
            with pytest.raises(ValueError):
                call()


def test_api_refuses_symlink_escape_inside_tmp(random_path):
    """A symlink put in the clear directory must not be followed outside"""
    secret = os.path.join(random_path, 'outside.txt')
    Path(secret).write_text('outside')
    fname = os.path.join(random_path, 'sl.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        os.symlink(random_path, os.path.join(ff.dirpath, 'lnk'))
        with pytest.raises(ValueError):
            ff.read('lnk/outside.txt')
        with pytest.raises(ValueError):
            ff.write(b'pwn', 'lnk/pwn.txt')
    assert not os.path.exists(os.path.join(random_path, 'pwn.txt'))


# --------------------------------------------------------------------------
# Clear data in the temporary directory
# --------------------------------------------------------------------------

@pytest.mark.parametrize('cls', (CofferBank, CofferStore, CofferMarket, CofferNull))
def test_tmp_dir_is_private_and_removed(cls, random_path):
    fname = os.path.join(random_path, 't.coffer')
    keys = cls.gen_params()
    with cls(fname, mode='w', temp_dir=random_path, **keys) as ff:
        ff.write(MARKER, MARKER_NAME)
        assert perms(ff.dirpath) == 0o700
        tmp = ff.dirpath
    assert not os.path.exists(tmp)
    assert clear_dirs(random_path) == []
    with cls(fname, mode='r', temp_dir=random_path, **keys) as ff:
        assert perms(ff.dirpath) == 0o700
        tmp = ff.dirpath
    assert not os.path.exists(tmp)


@pytest.mark.parametrize('exc', [RuntimeError, KeyboardInterrupt, SystemExit])
def test_tmp_dir_removed_when_the_program_fails(exc, random_path):
    fname = os.path.join(random_path, 'e.coffer')
    with pytest.raises(exc):
        with CofferStore(fname, mode='w', temp_dir=random_path, **CofferStore.gen_params()) as ff:
            ff.write(MARKER, MARKER_NAME)
            raise exc()
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')


@pytest.mark.parametrize('cls', (CofferBank, CofferMarket))
def test_tmp_files_are_encrypted_for_secure_coffers(cls, random_path):
    """Bank and Market never put the content of the files in clear in tmp"""
    fname = os.path.join(random_path, 'enc.coffer')
    keys = cls.gen_params()
    with cls(fname, mode='w', temp_dir=random_path, **keys) as ff:
        ff.write(MARKER * 4, 'data.bin')
        ff.add(__file__, arcname='copy.py')
        for path in glob.glob(os.path.join(ff.dirpath, '**', '*'), recursive=True):
            if os.path.isfile(path):
                assert MARKER not in Path(path).read_bytes()
        # but the coffer reads them back
        assert ff.read('data.bin') == MARKER * 4


def test_read_does_not_modify_the_coffer(random_path):
    fname = os.path.join(random_path, 'ro.coffer')
    keys = make_coffer(CofferBank, fname)
    before = Path(fname).read_bytes()
    mtime = os.path.getmtime(fname)
    with CofferBank(fname, mode='r', **keys) as ff:
        ff.read(MARKER_NAME)
        ff.getmembers()
        with pytest.raises(Exception):
            ff.write(b'x', 'y')
    assert Path(fname).read_bytes() == before
    assert os.path.getmtime(fname) == mtime


# --------------------------------------------------------------------------
# Secrets must not leak
# --------------------------------------------------------------------------

def test_keys_are_not_in_repr_nor_errors(random_path):
    fname = os.path.join(random_path, 'leak.coffer')
    keys = CofferBank.gen_params()
    ff = CofferBank(fname, mode='w', **keys)
    for value in (repr(ff), str(ff)):
        for k in keys.values():
            assert k.hex() not in value
            assert repr(k) not in value
    bad = dict(keys, coffer_key=b'x' * 5)
    with pytest.raises(ValueError) as exc:
        with CofferBank(fname, mode='w', **bad):
            pass  # pragma: no cover
    assert 'xxxxx' not in str(exc.value)
    other = CofferBank.gen_params()
    make_coffer(CofferBank, fname)
    res = opens_ok(CofferBank, fname, other, random_path)
    for k in list(other.values()) + list(keys.values()):
        assert k.hex() not in str(res)
        assert repr(k) not in str(res)


def test_secrets_are_not_logged(random_path, caplog):
    caplog.set_level(logging.DEBUG)
    fname = os.path.join(random_path, 'log.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(MARKER, 'a')
        with ff.plugin('password') as plg:
            plg.add(PasswordInfo(name='bank', username='me', password='S3CRET-PASSWORD', owner='o'))
            plg.getmembers()
            repr(plg.get(('o', 'bank')))
    text = caplog.text
    assert 'S3CRET-PASSWORD' not in text
    assert MARKER.decode() not in text
    for k in keys.values():
        assert k.hex() not in text
        assert repr(k) not in text


def test_password_info_public_has_no_password():
    pub = PasswordInfo(name='n', password='S3CRET', owner='o').to_public()
    assert 'S3CRET' not in repr(vars(pub))
    assert 'password' not in vars(pub)


def test_cli_ls_and_password_ls_do_not_show_secrets(coffer_conf):
    runner = CliRunner()
    base = ['--conf', coffer_conf, '--coffer', 'test']
    from pycoffer.plugins import password_cli
    cmds = password_cli.password.commands
    assert runner.invoke(cmds['add'], base + ['--name', 'n', '--owner', 'o', '--password', 'S3CRET-PW']).exit_code == 0
    result = runner.invoke(cmds['ls'], base)
    assert result.exit_code == 0
    assert 'S3CRET-PW' not in result.output


# --------------------------------------------------------------------------
# Locks
# --------------------------------------------------------------------------

def test_lock_prevents_a_second_writer(random_path):
    fname = os.path.join(random_path, 'lock.coffer')
    keys = make_coffer(CofferStore, fname)
    with CofferStore(fname, mode='a', **keys):
        with pytest.raises(Exception):
            CofferStore(fname, mode='a', lock_timeout=0.1, **keys).open()
        with pytest.raises(Exception):
            CofferStore(fname, mode='r', lock_timeout=0.1, **keys).open()
    with CofferStore(fname, mode='a', lock_timeout=0.1, **keys):
        pass


# --------------------------------------------------------------------------
# Known gaps : strict xfail, see the audit report
# --------------------------------------------------------------------------

def _crash_leaves_clear_data(random_path):
    fname = os.path.join(random_path, 'crash.coffer')
    code = (
        "import os\n"
        "from pycoffer.coffers.store import CofferStore\n"
        "ff = CofferStore(%r, mode='w', temp_dir=%r, coffer_key=b'k' * 32).open()\n"
        "ff.write(%r, 'secret.txt')\n"
        "os._exit(9)\n" % (fname, random_path, MARKER))
    subprocess.run([sys.executable, '-c', code], check=False)
    found = [p for p in glob.glob(os.path.join(random_path, '.coff_*', '**', '*'), recursive=True)
             if os.path.isfile(p)]
    return any(MARKER in Path(p).read_bytes() for p in found)


@pytest.mark.xfail(strict=True, reason="S1: after a crash (kill -9, power loss) the clear files stay in tmp")
def test_gap_crash_leaves_no_clear_data(random_path):
    assert _crash_leaves_clear_data(random_path) is False


@pytest.mark.xfail(strict=True, reason="S2: the files of Store and Null are in clear (compressed only) in tmp")
@pytest.mark.parametrize('cls', (CofferStore, CofferNull))
def test_gap_tmp_content_is_never_clear(cls, random_path):
    fname = os.path.join(random_path, 'clear.coffer')
    with cls(fname, mode='w', temp_dir=random_path, **cls.gen_params()) as ff:
        ff.write(MARKER * 4, 'data.bin')
        content = Path(os.path.join(ff.dirpath, 'data.bin')).read_bytes()
    assert MARKER not in content


@pytest.mark.xfail(strict=True, reason="S3: the names of the files are in clear in tmp (and sizes)")
@pytest.mark.parametrize('cls', (CofferBank, CofferStore, CofferMarket))
def test_gap_tmp_names_are_not_visible(cls, random_path):
    fname = os.path.join(random_path, 'names.coffer')
    with cls(fname, mode='w', temp_dir=random_path, **cls.gen_params()) as ff:
        ff.write(b'x', MARKER_NAME)
        names = [f for _, _, files in os.walk(ff.dirpath) for f in files]
    assert MARKER_NAME not in names


def _market_without_key_attack(random_path):
    """Remove a file of a Market coffer, without the key. True if undetected"""
    import pyzstd
    fname = os.path.join(random_path, 'market.coffer')
    keys = CofferMarket.gen_params()
    with CofferMarket(fname, mode='w', **keys) as ff:
        ff.write(b'salary', 'salaries.txt')
        ff.write(b'other', 'other.txt')
    tar = tarfile.open(fileobj=io.BytesIO(pyzstd.decompress(Path(fname).read_bytes())))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as new:
        for m in tar.getmembers():
            if m.name != 'salaries.txt':
                new.addfile(m, tar.extractfile(m))
    Path(fname).write_bytes(pyzstd.compress(out.getvalue()))
    res = opens_ok(CofferMarket, fname, keys, random_path)
    return not isinstance(res, Exception)


# S11 : the Market container is public and not authenticated. It will not be
# fixed : CofferMarket is documented (and warns when opened) as "for tests only".
# The two tests below pin the documented limits : if one day the container is
# encrypted, they turn red and the documentation must be updated.

def test_market_known_limit_removed_file_is_not_detected(random_path):
    assert _market_without_key_attack(random_path) is True


def test_market_known_limit_names_are_public(random_path):
    fname = os.path.join(random_path, 'mn.coffer')
    make_coffer(CofferMarket, fname)
    import pyzstd
    assert MARKER_NAME.encode() in pyzstd.decompress(Path(fname).read_bytes())


@pytest.mark.parametrize('cls', (CofferMarket, CofferNull))
def test_test_only_coffers_warn_when_opened(cls, random_path):
    from pycoffer import InsecureCofferWarning
    fname = os.path.join(random_path, 'warn.coffer')
    with pytest.warns(InsecureCofferWarning, match='for tests only'):
        with cls(fname, mode='w', **cls.gen_params()) as ff:
            ff.write(b'x', 'a')


@pytest.mark.parametrize('cls', (CofferMarket, CofferNull))
def test_test_only_coffers_warn_through_open_helper(cls, random_path):
    import importlib
    from pycoffer import InsecureCofferWarning
    mod = importlib.import_module(cls.__module__)
    with pytest.warns(InsecureCofferWarning):
        with mod.open(os.path.join(random_path, 'w.coffer'), 'wb', **cls.gen_params()) as ff:
            ff.write(b'x', 'a')


@pytest.mark.parametrize('cls', (CofferBank, CofferStore))
def test_real_coffers_do_not_warn(cls, random_path):
    import warnings
    from pycoffer import InsecureCofferWarning
    with warnings.catch_warnings():
        warnings.simplefilter('error', InsecureCofferWarning)
        with cls(os.path.join(random_path, 'ok.coffer'), mode='w', **cls.gen_params()) as ff:
            ff.write(b'x', 'a')


def test_warning_text_says_tests_only():
    for cls in (CofferMarket, CofferNull):
        assert 'for tests only' in cls.insecure_warning
        assert 'real world' in cls.insecure_warning
        assert 'for tests only' in cls.__doc__.lower() and 'real-world' in cls.__doc__


@pytest.mark.xfail(strict=True, reason="S12: extracted (decrypted) files follow the umask, ie. 644")
def test_gap_extract_permissions_are_private(random_path):
    fname = os.path.join(random_path, 'x.coffer')
    out = os.path.join(random_path, 'out')
    old = os.umask(0o022)
    try:
        with CofferBank(fname, mode='w', **CofferBank.gen_params()) as ff:
            ff.write(MARKER, 'a')
            ff.extractall(out)
    finally:
        os.umask(old)
    assert perms(os.path.join(out, 'a')) & 0o077 == 0


def test_pickle_cannot_execute_code(random_path):
    """S4 : a booby-trapped plugin store is refused, and nothing is executed"""
    from pycoffer.safepickle import UnsafePickleError
    proof = os.path.join(random_path, 'RCE_PROOF')

    class Evil:
        def __reduce__(self):
            return (open, (proof, 'w'))

    fname = os.path.join(random_path, 'pk.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.pickle_dump(Evil(), '.plugins/passwd')
    with CofferNull(fname, mode='a') as ff:
        with pytest.raises(UnsafePickleError):
            with ff.plugin('password'):
                pass
    assert not os.path.exists(proof)


@pytest.mark.xfail(strict=True, reason="S5: file names are logged at DEBUG level")
def test_gap_file_names_are_not_logged(random_path, caplog):
    caplog.set_level(logging.DEBUG)
    fname = os.path.join(random_path, 'logn.coffer')
    src = os.path.join(random_path, 'src.txt')
    Path(src).write_text('x')
    with CofferStore(fname, mode='w', **CofferStore.gen_params()) as ff:
        ff.add(src, arcname=MARKER_NAME)
        ff.getmembers()
    assert MARKER_NAME not in caplog.text


@pytest.mark.xfail(strict=True, reason="S6: the configuration file (with the keys) is not required to be 600")
def test_gap_config_with_loose_rights_is_refused(coffer_conf):
    os.chmod(coffer_conf, 0o644)
    from pycoffer import main_lib
    with pytest.raises(PermissionError):
        main_lib.open_coffer(coffer_conf, 'test', 'w')


@pytest.mark.xfail(strict=True, reason="S7: allow_legacy of the dependencies can't be disabled from pycoffer")
def test_gap_legacy_format_can_be_refused(random_path):
    fname = os.path.join(random_path, 'legacy.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys):
        pass
    with CofferStore(fname, mode='r', allow_legacy=False, **keys):
        pass
    CofferStore.gen_params()  # pragma: no cover
    raise AssertionError('allow_legacy is silently ignored')  # pragma: no cover


@pytest.mark.xfail(strict=True, reason="S8: --password is read from the command line (ps, shell history)")
def test_gap_cli_password_is_prompted_and_hidden():
    from pycoffer.plugins import password_cli
    opt = [p for p in password_cli.password.commands['add'].params if p.name == 'password'][0]
    assert opt.prompt is not None and opt.hide_input is True


@pytest.mark.xfail(strict=True, reason="S9: 'generate' prints the keys on stdout; no way to write a 600 file")
def test_gap_generate_can_write_a_private_file(random_path):
    names = [p.name for p in main_cli.generate.params]
    assert 'output' in names


@pytest.mark.xfail(strict=True, reason="S10: an exception inside the with block still writes the coffer")
def test_gap_exception_does_not_commit_partial_changes(random_path):
    fname = os.path.join(random_path, 'tx.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', **keys) as ff:
        ff.write(b'good', 'a')
    with pytest.raises(RuntimeError):
        with CofferStore(fname, mode='a', **keys) as ff:
            ff.write(b'half-done', 'a')
            raise RuntimeError('boom')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'good'
