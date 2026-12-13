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
import shutil
import stat
import struct
import glob
import logging
import tarfile
import subprocess
import sys
import time

from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from cofferfile import read_format_info, META_SIZE
from cofferfile.zstd import ZstdTarFile
from cofferfile import CURRENT_FORMAT_VERSION

from pycoffer import CofferInfo, LegacyFormatError, UpgradeReport, main_cli, read_format_info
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
        mode = perms([m for m in ff.getmembers() if m.name == 'suid'][0].path)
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
    """A symlink put in the clear directory is never followed outside.

    The files in the clear directory have opaque names (S3) : a name of the
    API is never a path in it, so the symlink is not even reachable."""
    secret = os.path.join(random_path, 'outside.txt')
    Path(secret).write_text('outside')
    fname = os.path.join(random_path, 'sl.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        os.symlink(random_path, os.path.join(ff.dirpath, 'lnk'))
        with pytest.raises(FileNotFoundError):
            ff.read('lnk/outside.txt')
        ff.write(b'pwn', 'lnk/pwn.txt')
        assert [m.name for m in ff.getmembers()] == ['lnk/pwn.txt']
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

@pytest.mark.xfail(strict=True, reason="S2: the files of Store and Null are in clear (compressed only) in tmp")
@pytest.mark.parametrize('cls', (CofferStore, CofferNull))
def test_gap_tmp_content_is_never_clear(cls, random_path):
    fname = os.path.join(random_path, 'clear.coffer')
    with cls(fname, mode='w', temp_dir=random_path, **cls.gen_params()) as ff:
        ff.write(MARKER * 4, 'data.bin')
        content = Path(os.path.join(ff.dirpath, 'data.bin')).read_bytes()
    assert MARKER not in content


@pytest.mark.parametrize('cls', (CofferBank, CofferStore, CofferMarket, CofferNull))
def test_tmp_names_are_not_visible(cls, random_path):
    """S3 : the names (files and directories) are not in the clear directory"""
    fname = os.path.join(random_path, 'names.coffer')
    with cls(fname, mode='w', temp_dir=random_path, **cls.gen_params()) as ff:
        ff.write(b'x', 'secret-dir/' + MARKER_NAME)
        seen = [n for _, dirs, files in os.walk(ff.dirpath) for n in dirs + files]
        assert seen and all('secret' not in n and 'payroll' not in n for n in seen)
        # flat : no directory tells the structure
        assert [d for _, dirs, _ in os.walk(ff.dirpath) for d in dirs] == []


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


def test_extract_permissions_are_private(random_path):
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


def test_file_names_are_not_logged(random_path, caplog):
    caplog.set_level(logging.DEBUG)
    fname = os.path.join(random_path, 'logn.coffer')
    src = os.path.join(random_path, 'src.txt')
    Path(src).write_text('x')
    with CofferStore(fname, mode='w', **CofferStore.gen_params()) as ff:
        ff.add(src, arcname=MARKER_NAME)
        ff.getmembers()
    assert MARKER_NAME not in caplog.text


@pytest.mark.parametrize('mode', [0o644, 0o640, 0o604, 0o660, 0o666, 0o755])
def test_config_with_loose_rights_is_refused(coffer_conf, mode):
    """S6 : the keys are never read from a file the group or the others can access"""
    os.chmod(coffer_conf, mode)
    from pycoffer import main_lib
    with pytest.raises(PermissionError) as exc:
        main_lib.open_coffer(coffer_conf, 'test', 'w')
    assert 'chmod 600' in str(exc.value)


@pytest.mark.parametrize('mode', [0o600, 0o400])
def test_config_private_is_accepted(coffer_conf, mode):
    os.chmod(coffer_conf, mode)
    from pycoffer import main_lib
    with main_lib.open_coffer(coffer_conf, 'test', 'w'):
        pass


def test_config_loose_rights_refused_before_keys_are_read(coffer_conf, monkeypatch):
    from pycoffer.config import Config
    os.chmod(coffer_conf, 0o644)
    loaded = []
    monkeypatch.setattr('pycoffer.config.entry_points', lambda **kw: loaded.append(kw) or [])
    with pytest.raises(PermissionError):
        Config(coffer_conf).coffer('test')
    assert loaded == []                    # nothing was resolved
    # the explicit opt-out of the tests / of the people who know
    Config(coffer_conf, chkmode=False)
    assert Config(coffer_conf, chkmode=False).chkmode is False


def test_cli_refuses_loose_config(coffer_conf):
    os.chmod(coffer_conf, 0o644)
    result = CliRunner().invoke(main_cli.ls, ['--conf', coffer_conf, '--coffer', 'test'])
    assert result.exit_code != 0
    assert isinstance(result.exception, PermissionError)


def test_exception_does_not_commit_partial_changes(random_path):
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


# --------------------------------------------------------------------------
# S1 : clear data after a crash
# --------------------------------------------------------------------------
# A process killed by SIGKILL (or a power loss) can't clean anything. What is
# guaranteed : the directory is in RAM by default, it is removed by the next
# coffer opened in the same place, and every way of stopping which can be
# intercepted (exit, exception, SIGTERM, SIGHUP) wipes it.

def _run(code, *args, **kwargs):
    return subprocess.run([sys.executable, '-c', code, *args], capture_output=True, text=True, check=False, **kwargs)


_OPEN_AND_WAIT = (
    # The child must not depend on what its parent passed down (a signal which is ignored or
    # blocked is inherited through exec) : start from the default state
    "import signal\n"
    "for _sig in (signal.SIGTERM, signal.SIGHUP):\n"
    "    signal.signal(_sig, signal.SIG_DFL)\n"
    "signal.pthread_sigmask(signal.SIG_SETMASK, [])\n"
    "import os, sys, time\n"
    "from pycoffer.coffers.store import CofferStore\n"
    "ff = CofferStore(sys.argv[1], mode='w', temp_dir=sys.argv[2], coffer_key=b'k' * 32).open()\n"
    "ff.write(sys.argv[3].encode(), 'secret.txt')\n"
    "print(ff.dirpath, flush=True)\n"
)


def _wait(proc, timeout=30):
    """Wait for the child. If it doesn't die, kill it (never leave a sleeper behind) and say why."""
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        status = ''
        try:
            status = ' '.join(l.replace('\t', ' ') for l in Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                if l.startswith(('Sig', 'State')))
        except OSError:
            pass
        proc.kill()
        proc.wait()
        pytest.fail(f'the child is still alive after {timeout}s ({status or "no /proc"})')


def _spawn(random_path, tail):
    fname = os.path.join(random_path, 'child.coffer')
    return subprocess.Popen([sys.executable, '-c', _OPEN_AND_WAIT + tail, fname, random_path, MARKER.decode()],
        stdout=subprocess.PIPE, text=True)


def test_crash_leaves_data_but_next_open_removes_it(random_path):
    proc = _spawn(random_path, "os.kill(os.getpid(), 9)\n")
    orphan = proc.stdout.readline().strip()
    _wait(proc)
    assert proc.returncode == -9
    assert os.path.isdir(orphan)                    # nothing can be done in the process itself
    assert os.path.basename(orphan).startswith('.coff_%s_' % proc.pid)
    keys = make_coffer(CofferStore, os.path.join(random_path, 'other.coffer'), temp_dir=random_path)
    assert not os.path.exists(orphan)
    assert clear_dirs(random_path) == []
    assert keys


def test_cleaner_never_removes_a_living_coffer(random_path):
    from pycoffer import clean_orphans
    keys = CofferStore.gen_params()
    with CofferStore(os.path.join(random_path, 'a.coffer'), mode='w', temp_dir=random_path, **keys) as a:
        a.write(b'alive', 'x')
        with CofferStore(os.path.join(random_path, 'b.coffer'), mode='w', temp_dir=random_path, **keys) as b:
            b.write(b'alive too', 'y')
            assert clean_orphans(random_path) == 0
            assert os.path.isdir(a.dirpath) and os.path.isdir(b.dirpath)
        assert a.read('x') == b'alive'


def test_open_rebuilds_a_cleared_dir(monkeypatch, random_path):
    """Something outside of this process (a cleaner of a shared tmpfs, ...)
    removed the clear directory while the coffer was opening : the members
    are extracted again in the rebuilt (and locked again) directory instead
    of failing with a FileNotFoundError"""
    fname = os.path.join(random_path, 'rebuilt.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', temp_dir=random_path, **keys) as ff:
        ff.write(MARKER * 8, MARKER_NAME)
    real_load = CofferStore._load_container
    wiped = []

    def load_and_vanish(self, dirpath, tff):
        wiped.append(dirpath)
        if len(wiped) == 1:
            shutil.rmtree(dirpath)
        return real_load(self, dirpath, tff)

    monkeypatch.setattr(CofferStore, '_load_container', load_and_vanish)
    with CofferStore(fname, mode='r', temp_dir=random_path, **keys) as ff:
        assert ff.read(MARKER_NAME) == MARKER * 8
    assert len(wiped) == 2 and wiped[0] == wiped[1]


def test_cleaner_ignores_what_is_not_ours(random_path):
    from pycoffer import clean_orphans
    legacy = os.path.join(random_path, '.coff_old')
    notpid = os.path.join(random_path, '.coff_abc_xyz')
    link = os.path.join(random_path, '.coff_1_link')
    outside = os.path.join(random_path, 'outside')
    for d in (legacy, notpid, outside):
        os.makedirs(d)
    Path(os.path.join(outside, 'keep')).write_text('keep')
    os.symlink(outside, link)
    mine = os.path.join(random_path, '.coff_999999_dead')
    os.makedirs(mine)
    assert clean_orphans(random_path) == 1
    assert not os.path.exists(mine)
    assert os.path.isdir(legacy) and os.path.isdir(notpid)
    assert os.path.islink(link) and os.path.exists(os.path.join(outside, 'keep'))


@pytest.mark.parametrize('sig', ['SIGTERM', 'SIGHUP'])
def test_signal_wipes_clear_data(random_path, sig):
    import signal
    proc = _spawn(random_path, "time.sleep(30)\n")
    clear = proc.stdout.readline().strip()
    assert os.path.isdir(clear)
    os.kill(proc.pid, getattr(signal, sig))
    _wait(proc)
    assert proc.returncode == -getattr(signal, sig)      # still dies of the signal
    assert not os.path.exists(clear)


def test_exit_without_close_wipes_clear_data(random_path):
    proc = _spawn(random_path, "")
    clear = proc.stdout.readline().strip()
    _wait(proc)
    assert proc.returncode == 0
    assert not os.path.exists(clear)


def test_application_signal_handler_is_kept(random_path):
    """We never replace the handler of the application"""
    code = (
        "import signal, sys\n"
        "mine = lambda *a: None\n"
        "signal.signal(signal.SIGTERM, mine)\n"
        "from pycoffer.coffers.store import CofferStore\n"
        "with CofferStore(sys.argv[1], mode='w', temp_dir=sys.argv[2], coffer_key=b'k' * 32):\n"
        "    print(signal.getsignal(signal.SIGTERM) is mine)\n")
    ret = _run(code, os.path.join(random_path, 'h.coffer'), random_path)
    assert ret.stdout.strip() == 'True', ret.stderr


@pytest.mark.parametrize('child_leaves', ['inside-with', 'at-top-level'])
def test_fork_child_exit_does_not_wipe_the_parent(child_leaves, random_path):
    """A forked child leaving (atexit, or the end of the with block it inherited) must not
    remove the clear directory, nor write the coffer, of its parent"""
    if child_leaves == 'inside-with':
        body = (
            "with CofferStore(sys.argv[1], mode='w', temp_dir=sys.argv[2], coffer_key=b'k' * 32) as ff:\n"
            "    ff.write(b'parent', 'x')\n"
            "    pid = os.fork()\n"
            "    if pid == 0:\n"
            "        sys.exit(0)\n"
            "    os.waitpid(pid, 0)\n"
            "    print(os.path.isdir(ff.dirpath), ff.read('x'))\n")
    else:
        body = (
            "ff = CofferStore(sys.argv[1], mode='w', temp_dir=sys.argv[2], coffer_key=b'k' * 32).open()\n"
            "ff.write(b'parent', 'x')\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    sys.exit(0)\n"
            "os.waitpid(pid, 0)\n"
            "print(os.path.isdir(ff.dirpath), ff.read('x'))\n"
            "ff.close()\n")
    code = "import os, sys\nfrom pycoffer.coffers.store import CofferStore\n" + body
    fname = os.path.join(random_path, 'f.coffer')
    ret = _run(code, fname, random_path)
    assert ret.stdout.strip() == "True b'parent'", ret.stderr
    assert clear_dirs(random_path) == []                  # the parent cleaned its own


def test_default_temp_dir_is_in_ram(monkeypatch, random_path):
    from pycoffer import default_temp_dir
    monkeypatch.delenv('PYCOFFER_TMPDIR', raising=False)
    monkeypatch.delenv('XDG_RUNTIME_DIR', raising=False)
    if os.path.isdir('/dev/shm') and os.access('/dev/shm', os.W_OK):
        assert default_temp_dir() == '/dev/shm'
    xdg = os.path.join(random_path, 'run')
    os.makedirs(xdg, mode=0o700)
    monkeypatch.setenv('XDG_RUNTIME_DIR', xdg)
    assert default_temp_dir() == xdg
    os.chmod(xdg, 0o755)            # shared : refused
    assert default_temp_dir() != xdg


def test_temp_dir_env_overrides(monkeypatch, random_path):
    monkeypatch.setenv('PYCOFFER_TMPDIR', random_path)
    fname = os.path.join(random_path, 'env.coffer')
    with CofferStore(fname, mode='w', **CofferStore.gen_params()) as ff:
        assert os.path.dirname(ff.dirpath) == random_path
    monkeypatch.setenv('PYCOFFER_TMPDIR', os.path.join(random_path, 'nothere'))
    with pytest.raises(OSError):
        CofferStore(fname, mode='w', **CofferStore.gen_params()).open()
    assert not os.path.exists(fname + '.lock')


# --------------------------------------------------------------------------
# S3 : opaque names in the clear directory
# --------------------------------------------------------------------------

@pytest.mark.parametrize('cls', (CofferBank, CofferStore, CofferMarket, CofferNull))
def test_names_roundtrip_through_the_opaque_directory(cls, random_path):
    fname = os.path.join(random_path, 'rt.coffer')
    keys = cls.gen_params()
    names = ['a.txt', 'dir/b.txt', 'dir/sub/c.txt', 'é ü/日本.txt']
    with cls(fname, mode='w', temp_dir=random_path, **keys) as ff:
        for n in names:
            ff.write(n.encode(), n)
    with cls(fname, mode='r', temp_dir=random_path, **keys) as ff:
        assert sorted(m.name for m in ff.getmembers()) == sorted(names)
        assert all(ff.read(n) == n.encode() for n in names)
        assert not any(n in os.listdir(ff.dirpath) for n in names)
        out = os.path.join(random_path, 'out')
        ff.extractall(out)
    assert all(Path(os.path.join(out, n)).read_bytes() == n.encode() for n in names)


def test_opaque_names_are_random(random_path):
    fname = os.path.join(random_path, 'r.coffer')
    keys = CofferStore.gen_params()
    seen = []
    for _ in range(2):
        with CofferStore(fname, mode='a', temp_dir=random_path, **keys) as ff:
            ff.write(b'x', 'same-name')
            seen.append(os.listdir(ff.dirpath))
    assert seen[0] != seen[1] and len(seen[0]) == 1


def test_file_and_directory_names_cannot_collide(random_path):
    fname = os.path.join(random_path, 'c.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        ff.write(b'x', 'a/b')
        with pytest.raises(IsADirectoryError):
            ff.write(b'y', 'a')
        ff.write(b'y', 'f')
        with pytest.raises(NotADirectoryError):
            ff.write(b'y', 'f/g')
        ff.delete('a/b')
        ff.write(b'z', 'a')          # free again
        assert sorted(m.name for m in ff.getmembers()) == ['a', 'f']


def test_missing_member_errors_do_not_leak_names(random_path):
    fname = os.path.join(random_path, 'm.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        for call in (lambda: ff.read(MARKER_NAME), lambda: ff.delete(MARKER_NAME),
                lambda: ff.extract(MARKER_NAME, path=random_path)):
            with pytest.raises(FileNotFoundError) as exc:
                call()
            assert MARKER_NAME not in str(exc.value)


def test_info_given_by_the_caller_is_never_trusted(random_path):
    """A CofferInfo with a path of the caller can't make the coffer touch another file"""
    victim = os.path.join(random_path, 'victim.txt')
    Path(victim).write_text('victim')
    fname = os.path.join(random_path, 'i.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        evil = CofferInfo('x', store_path=ff.dirpath)
        evil.path = victim
        ff.write(b'mine', evil)
        ff.delete(evil)
    assert Path(victim).read_text() == 'victim'


@pytest.mark.parametrize('names', [['dup', 'dup'], ['dup', './dup'], ['/dup', 'dup']])
def test_hostile_duplicate_members_last_one_wins(random_path, names):
    fname = os.path.join(random_path, 'd.coffer')
    with ZstdTarFile(fname, 'w') as tf:
        for i, n in enumerate(names):
            data = b'v%d' % i
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    with CofferNull(fname, mode='r', temp_dir=random_path) as ff:
        assert [m.name for m in ff.getmembers()] == ['dup']
        assert ff.read('dup') == b'v%d' % (len(names) - 1)
        assert len(os.listdir(ff.dirpath)) == 1


def test_hostile_file_and_directory_clash_is_refused(random_path):
    fname = os.path.join(random_path, 'h.coffer')
    with ZstdTarFile(fname, 'w') as tf:
        for n in ('a', 'a/b'):
            ti = tarfile.TarInfo(n)
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b'x'))
    with pytest.raises(OSError):
        CofferNull(fname, mode='r', temp_dir=random_path).open()
    assert clear_dirs(random_path) == []


def test_container_still_holds_the_real_names(random_path):
    """The format of the coffer file didn't change : only the clear directory did"""
    fname = os.path.join(random_path, 'fmt.coffer')
    with CofferNull(fname, mode='w', temp_dir=random_path) as ff:
        ff.write(b'x', 'dir/real-name.txt')
    with ZstdTarFile(fname, 'r') as tf:
        assert tf.getnames() == ['dir/real-name.txt']


# --------------------------------------------------------------------------
# S5 : no name in the logs
# --------------------------------------------------------------------------

def test_cofferinfo_repr_masks_the_name():
    from pycoffer import CofferInfo, mask_name
    info = CofferInfo(MARKER_NAME)
    assert repr(info).startswith('<CofferInfo #')
    assert MARKER_NAME not in repr(info) and MARKER_NAME not in str([info])
    assert info.name == MARKER_NAME                       # the name itself is still there
    assert mask_name(MARKER_NAME) == mask_name(MARKER_NAME) != mask_name('other')
    assert MARKER_NAME not in mask_name(MARKER_NAME)


@pytest.mark.parametrize('cls', (CofferBank, CofferStore, CofferNull))
def test_no_name_in_logs_whatever_we_do(cls, random_path, caplog):
    caplog.set_level(logging.DEBUG)
    fname = os.path.join(random_path, 'all.coffer')
    src = os.path.join(random_path, 'src')
    os.makedirs(src)
    Path(os.path.join(src, MARKER_NAME)).write_text('x')
    keys = cls.gen_params()
    with cls(fname, mode='w', temp_dir=random_path, **keys) as ff:
        ff.add(os.path.join(src, MARKER_NAME), arcname='dir/' + MARKER_NAME)
        ff.add(src, arcname='tree')
        with ff.plugin('rsync') as plg:
            plg.rsync(src, 'synced')
        ff.pickle_dump({'a': 1}, 'pk/' + MARKER_NAME)
        ff.getmembers()
        ff.delete('dir/' + MARKER_NAME)
    with cls(fname, mode='r', temp_dir=random_path, **keys) as ff:
        ff.read('tree/' + MARKER_NAME)
        ff.extractall(os.path.join(random_path, 'out'))
    assert MARKER_NAME not in caplog.text
    assert 'payroll' not in caplog.text


# --------------------------------------------------------------------------
# S10 : an exception in the with block
# --------------------------------------------------------------------------

def _tx_coffer(random_path, cls=CofferStore):
    fname = os.path.join(random_path, 'tx.coffer')
    keys = cls.gen_params()
    with cls(fname, mode='w', **keys) as ff:
        ff.write(b'good', 'a')
    return fname, keys


def test_exception_discards_pending_changes_and_cleans(random_path):
    fname, keys = _tx_coffer(random_path)
    before = Path(fname).read_bytes()
    with pytest.raises(RuntimeError):
        with CofferStore(fname, mode='a', temp_dir=random_path, **keys) as ff:
            ff.write(b'half-done', 'a')
            ff.write(b'new', 'b')
            raise RuntimeError('boom')
    assert Path(fname).read_bytes() == before            # not even rewritten
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')
    assert glob.glob(os.path.join(random_path, '.*.tmp')) == []


def test_exception_commits_with_the_explicit_option(random_path):
    fname, keys = _tx_coffer(random_path)
    with pytest.raises(RuntimeError):
        with CofferStore(fname, mode='a', commit_on_error=True, **keys) as ff:
            ff.write(b'kept', 'a')
            raise RuntimeError('boom')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'kept'


def test_no_exception_still_commits(random_path):
    fname, keys = _tx_coffer(random_path)
    with CofferStore(fname, mode='a', **keys) as ff:
        ff.write(b'new', 'a')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'new'


def test_exception_keeps_what_was_flushed_before(random_path):
    """Documented : only what is not yet written is discarded, there is no rollback"""
    fname, keys = _tx_coffer(random_path)
    with pytest.raises(RuntimeError):
        with CofferStore(fname, mode='a', **keys) as ff:
            ff.write(b'flushed', 'a')
            ff.flush()
            ff.write(b'lost', 'b')
            raise RuntimeError('boom')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'flushed'
        assert [m.name for m in ff.getmembers()] == ['a']


def test_exception_with_auto_flush_keeps_changes_already_written(random_path):
    """Bank writes each change (auto_flush) : they are already in the file"""
    fname, keys = _tx_coffer(random_path, CofferBank)
    with pytest.raises(RuntimeError):
        with CofferBank(fname, mode='a', **keys) as ff:
            ff.write(b'written', 'a')
            raise RuntimeError('boom')
    with CofferBank(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'written'


def test_exception_on_a_new_coffer_creates_nothing(random_path):
    fname = os.path.join(random_path, 'never.coffer')
    with pytest.raises(RuntimeError):
        with CofferStore(fname, mode='w', **CofferStore.gen_params()) as ff:
            ff.write(b'x', 'a')
            raise RuntimeError('boom')
    assert not os.path.exists(fname)


def test_exception_in_w_mode_keeps_the_old_coffer(random_path):
    fname, keys = _tx_coffer(random_path)
    with pytest.raises(RuntimeError):
        with CofferStore(fname, mode='w', **keys) as ff:
            ff.write(b'other', 'z')
            raise RuntimeError('boom')
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'good'


def test_explicit_close_always_writes(random_path):
    fname, keys = _tx_coffer(random_path)
    ff = CofferStore(fname, mode='a', **keys).open()
    ff.write(b'by close', 'a')
    ff.close()
    with CofferStore(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'by close'


# --------------------------------------------------------------------------
# S12 : the extracted files are private
# --------------------------------------------------------------------------

@pytest.mark.parametrize('umask', [0o000, 0o022])
@pytest.mark.parametrize('cls', (CofferBank, CofferStore, CofferNull))
def test_extractall_and_extract_are_private_whatever_the_umask(cls, umask, random_path):
    fname = os.path.join(random_path, 'x.coffer')
    keys = cls.gen_params()
    with cls(fname, mode='w', **keys) as ff:
        ff.write(MARKER, 'top')
        ff.write(MARKER, 'd1/d2/deep')
    out = os.path.join(random_path, 'new', 'out')            # missing parents too
    one = os.path.join(random_path, 'one')
    old = os.umask(umask)
    try:
        with cls(fname, mode='r', **keys) as ff:
            ff.extractall(out)
            ff.extract('d1/d2/deep', path=one)
    finally:
        os.umask(old)
    for f in ('top', 'd1/d2/deep'):
        assert perms(os.path.join(out, f)) == 0o600
    assert perms(os.path.join(one, 'd1/d2/deep')) == 0o600
    for d in (out, os.path.dirname(out), os.path.join(out, 'd1'), os.path.join(out, 'd1/d2'), one, os.path.join(one, 'd1')):
        assert perms(d) == 0o700, d


def test_extract_restricts_an_existing_file_and_keeps_an_existing_directory(random_path):
    fname = os.path.join(random_path, 'x.coffer')
    out = os.path.join(random_path, 'out')
    os.makedirs(out)
    os.chmod(out, 0o755)
    Path(os.path.join(out, 'a')).write_text('old and longer than the new one')
    os.chmod(os.path.join(out, 'a'), 0o666)
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'new', 'a')
        ff.extractall(out)
    assert Path(os.path.join(out, 'a')).read_bytes() == b'new'
    assert perms(os.path.join(out, 'a')) == 0o600
    assert perms(out) == 0o755                    # not ours : untouched


def test_decrypt_plugin_output_is_private(random_path):
    fname = os.path.join(random_path, 'c.coffer')
    plain, enc, dec = (os.path.join(random_path, n) for n in ('plain', 'enc', 'dec'))
    Path(plain).write_bytes(MARKER)
    old = os.umask(0o000)
    try:
        with CofferStore(fname, mode='w', **CofferStore.gen_params()) as ff:
            with ff.plugin('crypt') as plg:
                plg.encrypt(plain, enc)
                plg.decrypt(enc, dec)
    finally:
        os.umask(old)
    assert Path(dec).read_bytes() == MARKER
    assert perms(dec) == 0o600


# --------------------------------------------------------------------------
# S8 : the password is not on the command line
# --------------------------------------------------------------------------

def _pwd_cli():
    from types import SimpleNamespace

    from pycoffer.plugins import password_cli
    return SimpleNamespace(**password_cli.password.commands)


def _stored_password(coffer_conf, name='n', owner='o'):
    from pycoffer import main_lib
    with main_lib.open_coffer(coffer_conf, 'test', 'r') as ff, ff.plugin('password') as plg:
        return plg.get((owner, name)).password


def test_cli_password_is_prompted_and_hidden():
    opt = [p for p in _pwd_cli().add.params if p.name == 'password'][0]
    assert opt.prompt is not None and opt.hide_input is True and opt.confirmation_prompt is True


def test_cli_password_prompted_is_stored_and_never_echoed(coffer_conf):
    base = ['--conf', coffer_conf, '--coffer', 'test', '--name', 'n', '--owner', 'o']
    result = CliRunner().invoke(_pwd_cli().add, base, input='s3cret-prompted\ns3cret-prompted\n')
    assert result.exit_code == 0, result.output
    assert 's3cret-prompted' not in result.output          # hidden
    assert 'Warning' not in result.output                  # nothing on the command line to warn about
    assert _stored_password(coffer_conf) == 's3cret-prompted'


def test_cli_password_confirmation_mismatch_asks_again(coffer_conf):
    """A typo is not stored : the prompt starts again, and only a confirmed password is kept.

    The input always ends with a matching pair : with some versions of click an exhausted
    input makes the prompt loop forever instead of aborting."""
    base = ['--conf', coffer_conf, '--coffer', 'test', '--name', 'n', '--owner', 'o']
    result = CliRunner().invoke(_pwd_cli().add, base, input='one\ntwo\nthree\nthree\n')
    assert result.exit_code == 0, result.output
    assert 'do not match' in result.output
    assert _stored_password(coffer_conf) == 'three'


def test_cli_password_on_command_line_still_works_but_warns(coffer_conf):
    base = ['--conf', coffer_conf, '--coffer', 'test', '--name', 'n', '--owner', 'o']
    result = CliRunner().invoke(_pwd_cli().add, base + ['--password', 'cmdline-pw'])
    assert result.exit_code == 0, result.output
    assert 'visible in the process list' in result.output
    assert _stored_password(coffer_conf) == 'cmdline-pw'


class _FakeClipboard:
    def __init__(self, content=''):
        self.content = content
        self.history = []

    def copy(self, text):
        self.content = text
        self.history.append(text)

    def paste(self):
        return self.content


@pytest.fixture
def clip_env(coffer_conf, monkeypatch):
    """A coffer with a password, a fake clipboard and a fake sleep"""
    base = ['--conf', coffer_conf, '--coffer', 'test', '--name', 'n', '--owner', 'o']
    result = CliRunner().invoke(_pwd_cli().add, base + ['--password', 'clip-secret'])
    assert result.exit_code == 0, result.output
    board = _FakeClipboard()
    monkeypatch.setitem(sys.modules, 'pyperclip', board)
    sleeps = []
    monkeypatch.setattr('pycoffer.plugins.password_cli.time.sleep', sleeps.append)
    from pycoffer.config import Config
    return SimpleNamespace(base=base, board=board, sleeps=sleeps,
        lock=Config(coffer_conf).coffer('test')['location'] + '.lock')


def test_clip_clears_the_clipboard_after_the_delay(clip_env):
    result = CliRunner().invoke(_pwd_cli().clip, clip_env.base + ['--clear-after', '7'])
    assert result.exit_code == 0, result.output
    assert clip_env.sleeps == [7]
    assert clip_env.board.history == ['clip-secret', '']
    assert clip_env.board.content == ''


def test_clip_default_delay_is_30_seconds(clip_env):
    CliRunner().invoke(_pwd_cli().clip, clip_env.base)
    assert clip_env.sleeps == [30]


def test_clip_zero_keeps_the_clipboard(clip_env):
    result = CliRunner().invoke(_pwd_cli().clip, clip_env.base + ['--clear-after', '0'])
    assert result.exit_code == 0
    assert clip_env.sleeps == []
    assert clip_env.board.content == 'clip-secret'


def test_clip_does_not_erase_something_else_the_user_copied(clip_env, monkeypatch):
    monkeypatch.setattr('pycoffer.plugins.password_cli.time.sleep',
        lambda n: clip_env.board.copy('something else'))
    CliRunner().invoke(_pwd_cli().clip, clip_env.base + ['--clear-after', '5'])
    assert clip_env.board.content == 'something else'


def test_clip_ctrl_c_clears_at_once(clip_env, monkeypatch):
    def interrupted(n):
        raise KeyboardInterrupt
    monkeypatch.setattr('pycoffer.plugins.password_cli.time.sleep', interrupted)
    result = CliRunner().invoke(_pwd_cli().clip, clip_env.base)
    assert result.exit_code == 0
    assert clip_env.board.content == ''


def test_clip_clears_even_if_it_cannot_read_the_clipboard(clip_env, monkeypatch):
    def broken():
        raise RuntimeError('no clipboard tool')
    monkeypatch.setattr(clip_env.board, 'paste', broken)
    CliRunner().invoke(_pwd_cli().clip, clip_env.base + ['--clear-after', '3'])
    assert clip_env.board.content == ''


def test_clip_does_not_hold_the_coffer_while_waiting(clip_env, monkeypatch):
    seen = []
    monkeypatch.setattr('pycoffer.plugins.password_cli.time.sleep',
        lambda n: seen.append(os.path.exists(clip_env.lock)))
    CliRunner().invoke(_pwd_cli().clip, clip_env.base + ['--clear-after', '3'])
    assert seen == [False]


def test_clip_and_show_do_not_rewrite_the_coffer(clip_env, coffer_conf):
    from pycoffer.config import Config
    path = Config(coffer_conf).coffer('test')['location']
    before = Path(path).read_bytes()
    CliRunner().invoke(_pwd_cli().clip, clip_env.base + ['--clear-after', '0'])
    CliRunner().invoke(_pwd_cli().show, clip_env.base)
    assert Path(path).read_bytes() == before


# --------------------------------------------------------------------------
# S9 : generate writes a private file
# --------------------------------------------------------------------------

def _generate(*args):
    return CliRunner().invoke(main_cli.generate, ['--coffer', 'new', '--type', 'bank', '--location', '/tmp/x', *args])


def test_generate_can_write_a_private_file(random_path):
    assert 'output' in [p.name for p in main_cli.generate.params]
    out = os.path.join(random_path, 'rc')
    old = os.umask(0o000)
    try:
        result = _generate('--output', out)
    finally:
        os.umask(old)
    assert result.exit_code == 0, result.output
    assert perms(out) == 0o600
    assert 'coffer_key' in Path(out).read_text()
    # no key on the terminal
    assert 'coffer_key' not in result.output and 'secure_key' not in result.output


def test_generate_without_output_still_prints():
    result = _generate()
    assert result.exit_code == 0
    assert 'coffer_key' in result.output


def test_generate_never_overwrites(random_path):
    out = os.path.join(random_path, 'rc')
    Path(out).write_text('precious: 1\n')
    result = _generate('--output', out)
    assert result.exit_code != 0 and '--append' in result.output
    assert Path(out).read_text() == 'precious: 1\n'


def test_generate_output_follows_no_symlink_into_an_existing_file(random_path):
    target = os.path.join(random_path, 'target')
    Path(target).write_text('keep')
    link = os.path.join(random_path, 'rc')
    os.symlink(target, link)
    result = _generate('--output', link)
    assert result.exit_code != 0
    assert Path(target).read_text() == 'keep'


def test_generate_append_keeps_the_existing_text_and_adds_the_coffer(random_path):
    import yaml
    out = os.path.join(random_path, 'rc')
    Path(out).write_text('# my comment\nold:\n  type: null')           # no final newline
    os.chmod(out, 0o600)
    result = _generate('--output', out, '--append')
    assert result.exit_code == 0, result.output
    text = Path(out).read_text()
    assert text.startswith('# my comment\nold:\n  type: null\n')
    data = yaml.safe_load(text)
    assert set(data) == {'old', 'new'} and data['new']['type'] == 'bank'
    assert perms(out) == 0o600


def test_generate_append_creates_a_private_file_if_missing(random_path):
    out = os.path.join(random_path, 'rc')
    old = os.umask(0o000)
    try:
        assert _generate('--output', out, '--append').exit_code == 0
    finally:
        os.umask(old)
    assert perms(out) == 0o600


def test_generate_append_refuses_a_file_the_others_can_read(random_path):
    out = os.path.join(random_path, 'rc')
    Path(out).write_text('old: {}\n')
    os.chmod(out, 0o644)
    result = _generate('--output', out, '--append')
    assert result.exit_code != 0 and 'chmod 600' in result.output
    assert Path(out).read_text() == 'old: {}\n'


def test_generate_append_refuses_a_duplicate_coffer(random_path):
    out = os.path.join(random_path, 'rc')
    assert _generate('--output', out).exit_code == 0
    before = Path(out).read_text()
    result = _generate('--output', out, '--append')
    assert result.exit_code != 0 and 'already' in result.output
    assert Path(out).read_text() == before


def test_generate_append_needs_output():
    assert _generate('--append').exit_code != 0


def test_generated_file_is_directly_usable(random_path):
    """generate --output then open the coffer : the S6 check accepts what S9 writes"""
    from pycoffer import main_lib
    out = os.path.join(random_path, 'rc')
    loc = os.path.join(random_path, 'c.coffer')
    result = CliRunner().invoke(main_cli.generate, ['--coffer', 'c', '--type', 'bank', '--location', loc, '--output', out])
    assert result.exit_code == 0, result.output
    with main_lib.open_coffer(out, 'c', 'w') as ff:
        ff.write(b'x', 'x')
    with main_lib.open_coffer(out, 'c', 'r') as ff:
        assert ff.read('x') == b'x'


def test_write_private_helper_is_atomic_and_private(random_path):
    from pycoffer.config import write_private
    out = os.path.join(random_path, 'w')
    old = os.umask(0o000)
    try:
        write_private(out, 'a: 1\n')
    finally:
        os.umask(old)
    assert perms(out) == 0o600 and Path(out).read_text() == 'a: 1\n'
    with pytest.raises(FileExistsError):
        write_private(out, 'b: 2\n')
    write_private(out, 'b: 2\n', append=True)
    assert Path(out).read_text() == 'a: 1\nb: 2\n'


def test_config_accepts_400_and_check_perms_flags_group_and_world(random_path):
    from pycoffer.config import Config
    fname = os.path.join(random_path, 'c.yml')
    Path(fname).write_text('x: {}\n')
    conf = Config(fname, chkmode=False)
    for mode, ok in ((0o600, True), (0o400, True), (0o644, False), (0o640, False), (0o602, False), (0o700, True)):
        os.chmod(fname, mode)
        assert conf.check_perms(exc=False) is ok, oct(mode)


# --------------------------------------------------------------------------
# S7 : coffers in the legacy format are refused (and can be upgraded)
# --------------------------------------------------------------------------
# The legacy chunk format has no protection against a chunk which is removed or
# reordered : the file can be truncated without any error.

def _legacy_coffer(cls, fname, keys, members=None):
    """Write a coffer the way an old version did : chunks in the legacy format"""
    ff = cls(fname, mode='w', **keys)
    if cls is not CofferMarket:
        ff.container_params = {**ff.container_params, 'format_version': 0}
    if cls is not CofferStore:
        ff.secure_params = {**ff.secure_params, 'format_version': 0}
    with ff:
        for name, data in (members or {'a': b'old data', 'dir/b': b'more old data'}).items():
            ff.write(data, name)
    return fname


def _formats(path):
    return read_format_info(path).format_versions


LEGACY_CLASSES = (CofferStore, CofferBank, CofferMarket)


@pytest.mark.filterwarnings('ignore::pycoffer.InsecureCofferWarning')
@pytest.mark.parametrize('cls', LEGACY_CLASSES)
def test_legacy_coffer_is_refused_by_default(cls, random_path):
    keys = cls.gen_params()
    fname = _legacy_coffer(cls, os.path.join(random_path, 'old.coffer'), keys)
    with pytest.raises(LegacyFormatError):
        # Market only refuses when the encrypted file is read : its container has no crypto
        with cls(fname, mode='r', temp_dir=random_path, **keys) as ff:
            ff.read('a')
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')


@pytest.mark.filterwarnings('ignore::pycoffer.InsecureCofferWarning')
@pytest.mark.parametrize('cls', LEGACY_CLASSES)
def test_legacy_coffer_is_read_with_allow_legacy(cls, random_path):
    keys = cls.gen_params()
    fname = _legacy_coffer(cls, os.path.join(random_path, 'old.coffer'), keys)
    with cls(fname, mode='r', allow_legacy=True, **keys) as ff:
        assert ff.read('a') == b'old data'
        assert ff.read('dir/b') == b'more old data'


@pytest.mark.filterwarnings('ignore::pycoffer.InsecureCofferWarning')
@pytest.mark.parametrize('allow', [False, True])
@pytest.mark.parametrize('cls', LEGACY_CLASSES + (CofferNull,))
def test_current_format_is_never_affected(cls, allow, random_path):
    keys = cls.gen_params()
    fname = os.path.join(random_path, 'new.coffer')
    with cls(fname, mode='w', **keys) as ff:
        ff.write(b'new data', 'a')
    with cls(fname, mode='r', allow_legacy=allow, **keys) as ff:
        assert ff.read('a') == b'new data'
    with cls(fname, mode='r', **keys) as ff:          # the default
        assert ff.allow_legacy is False
        assert ff.read('a') == b'new data'
    if cls is not CofferNull and cls is not CofferMarket:
        assert _formats(fname) == (CURRENT_FORMAT_VERSION,)


def test_legacy_inner_file_in_a_current_bank_is_refused_too(random_path):
    """A coffer which was only half upgraded (container only) : the files must be encrypted again"""
    keys = CofferBank.gen_params()
    fname = os.path.join(random_path, 'half.coffer')
    ff = CofferBank(fname, mode='w', **keys)
    ff.secure_params = {**ff.secure_params, 'format_version': 0}          # container is current
    with ff:
        ff.write(b'x', 'a')
    assert _formats(fname) == (CURRENT_FORMAT_VERSION,)
    with pytest.raises(LegacyFormatError):
        with CofferBank(fname, mode='r', **keys) as ff:
            ff.read('a')
    with CofferBank(fname, mode='a', allow_legacy=True, **keys) as ff:
        assert ff.upgrade().members_rewritten == 1
    with CofferBank(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'x'


def test_default_applies_to_every_class(random_path):
    for cls in (CofferStore, CofferBank, CofferNull):
        assert cls(os.path.join(random_path, 'x'), mode='w', **cls.gen_params()).allow_legacy is False
        assert cls(os.path.join(random_path, 'x'), mode='w', allow_legacy=True, **cls.gen_params()).allow_legacy is True


def test_legacy_error_is_exported():
    import pycoffer
    assert pycoffer.LegacyFormatError is LegacyFormatError
    assert issubclass(LegacyFormatError, ValueError)


# ---- upgrade

@pytest.mark.filterwarnings('ignore::pycoffer.InsecureCofferWarning')
@pytest.mark.parametrize('cls', LEGACY_CLASSES)
def test_upgrade_rewrites_in_the_current_format_and_keeps_everything(cls, random_path):
    keys = cls.gen_params()
    fname = _legacy_coffer(cls, os.path.join(random_path, 'old.coffer'), keys, {'a': b'1' * 5000, 'd/b': b'2'})
    with cls(fname, mode='a', allow_legacy=True, **keys) as ff:
        past = time.time() - 86400 * 40
        for m in ff.getmembers():
            os.utime(m.path, (past, past))
        report = ff.upgrade()
    assert report.members == 2
    assert report.members_rewritten == (2 if cls is not CofferStore else 0)
    assert report.container_was_legacy is (True if cls is not CofferMarket else None)
    if cls is not CofferMarket:
        assert _formats(fname) == (CURRENT_FORMAT_VERSION,)
    with cls(fname, mode='r', **keys) as ff:                      # the default : nothing legacy is left
        assert ff.read('a') == b'1' * 5000 and ff.read('d/b') == b'2'
        assert all(abs(m.mtime - past) < 2 for m in ff.getmembers())      # dates kept
        if cls is not CofferStore:
            assert all(_formats(m.path) == (CURRENT_FORMAT_VERSION,) for m in ff.getmembers())


@pytest.mark.filterwarnings('ignore::pycoffer.InsecureCofferWarning')
def test_upgrade_twice_is_harmless_and_reports_current(random_path):
    keys = CofferBank.gen_params()
    fname = _legacy_coffer(CofferBank, os.path.join(random_path, 'old.coffer'), keys)
    with CofferBank(fname, mode='a', allow_legacy=True, **keys) as ff:
        ff.upgrade()
    with CofferBank(fname, mode='a', allow_legacy=True, **keys) as ff:
        report = ff.upgrade()
    assert report.container_was_legacy is False and report.members_rewritten == 0


def test_upgrade_makes_the_backup_of_the_old_file(random_path):
    keys = CofferStore.gen_params()
    fname = _legacy_coffer(CofferStore, os.path.join(random_path, 'old.coffer'), keys)
    old = Path(fname).read_bytes()
    with CofferStore(fname, mode='a', allow_legacy=True, backup='.bak', **keys) as ff:
        ff.upgrade()
    assert Path(fname + '.bak').read_bytes() == old
    assert Path(fname).read_bytes() != old


def test_upgrade_needs_allow_legacy_and_write_mode(random_path):
    keys = CofferStore.gen_params()
    fname = _legacy_coffer(CofferStore, os.path.join(random_path, 'old.coffer'), keys)
    with CofferStore(fname, mode='a', allow_legacy=True, **keys) as ff:
        pass
    with pytest.raises(OSError):
        with CofferStore(fname, mode='r', allow_legacy=True, **keys) as ff:
            ff.upgrade()
    other = os.path.join(random_path, 'cur.coffer')
    with CofferStore(other, mode='w', **keys) as ff:
        with pytest.raises(ValueError):
            ff.upgrade()


def test_upgrade_dry_run_changes_nothing(random_path):
    keys = CofferBank.gen_params()
    fname = _legacy_coffer(CofferBank, os.path.join(random_path, 'old.coffer'), keys)
    before = Path(fname).read_bytes()
    with CofferBank(fname, mode='r', allow_legacy=True, **keys) as ff:
        report = ff.upgrade(dry_run=True)
    assert report == UpgradeReport(True, 2, 2)
    assert Path(fname).read_bytes() == before


def test_upgrade_failure_keeps_the_old_coffer(random_path, mocker):
    keys = CofferBank.gen_params()
    fname = _legacy_coffer(CofferBank, os.path.join(random_path, 'old.coffer'), keys)
    before = Path(fname).read_bytes()
    mocker.patch('os.replace', side_effect=OSError(28, 'No space left'))
    with pytest.raises(OSError):
        with CofferBank(fname, mode='a', allow_legacy=True, temp_dir=random_path, **keys) as ff:
            ff.upgrade()
    mocker.stopall()
    assert Path(fname).read_bytes() == before
    with CofferBank(fname, mode='r', allow_legacy=True, **keys) as ff:
        assert ff.read('a') == b'old data'
    assert clear_dirs(random_path) == []


# ---- configuration and command line

def _conf_for(random_path, cls_type, keys, location, **extra):
    import yaml
    conf = os.path.join(random_path, 'rc.yml')
    with open(conf, 'w') as f:
        yaml.safe_dump({'c': dict(type=cls_type, location=location, **keys, **extra)}, f)
    os.chmod(conf, 0o600)
    return conf


def test_config_allow_legacy_defaults_to_false_and_reads_the_key(random_path):
    from pycoffer.config import Config
    keys = CofferStore.gen_params()
    loc = os.path.join(random_path, 'c.coffer')
    assert Config(_conf_for(random_path, 'store', keys, loc)).coffer('c')['allow_legacy'] is False
    for value, wanted in ((True, True), ('yes', True), ('true', True), (False, False), ('no', False), ('0', False)):
        conf = _conf_for(random_path, 'store', keys, loc, allow_legacy=value)
        assert Config(conf).coffer('c')['allow_legacy'] is wanted, value


def test_open_coffer_follows_the_configuration_and_the_argument(random_path):
    from pycoffer import main_lib
    keys = CofferStore.gen_params()
    loc = _legacy_coffer(CofferStore, os.path.join(random_path, 'c.coffer'), keys)
    refused = _conf_for(random_path, 'store', keys, loc)
    with pytest.raises(LegacyFormatError):
        main_lib.open_coffer(refused, 'c', 'r').open()
    with main_lib.open_coffer(refused, 'c', 'r', allow_legacy=True) as ff:
        assert ff.read('a') == b'old data'
    allowed = _conf_for(random_path, 'store', keys, loc, allow_legacy=True)
    with main_lib.open_coffer(allowed, 'c', 'r') as ff:
        assert ff.read('a') == b'old data'
    with pytest.raises(LegacyFormatError):                       # the argument wins
        main_lib.open_coffer(allowed, 'c', 'r', allow_legacy=False).open()


def test_cli_refuses_a_legacy_coffer_then_upgrade_fixes_it(random_path):
    keys = CofferBank.gen_params()
    loc = _legacy_coffer(CofferBank, os.path.join(random_path, 'c.coffer'), keys)
    conf = _conf_for(random_path, 'bank', keys, loc)
    runner = CliRunner()
    args = ['--conf', conf, '--coffer', 'c']
    result = runner.invoke(main_cli.ls, args)
    assert result.exit_code != 0 and isinstance(result.exception, LegacyFormatError)
    assert 'allow_legacy' in str(result.exception)                   # tells what to do

    result = runner.invoke(main_cli.upgrade, args + ['--check'])
    assert result.exit_code == 1 and 'legacy' in result.output
    assert read_format_info(loc).has_legacy                             # --check wrote nothing

    result = runner.invoke(main_cli.upgrade, args)
    assert result.exit_code == 0, result.output
    assert 'rewritten' in result.output and '2 file(s)' in result.output
    assert read_format_info(loc).is_current

    assert runner.invoke(main_cli.ls, args).exit_code == 0
    result = runner.invoke(main_cli.upgrade, args + ['--check'])
    assert result.exit_code == 0 and 'current format' in result.output


def test_cli_upgrade_on_a_current_coffer_says_so(random_path):
    keys = CofferStore.gen_params()
    loc = os.path.join(random_path, 'c.coffer')
    with CofferStore(loc, mode='w', **keys) as ff:
        ff.write(b'x', 'a')
    conf = _conf_for(random_path, 'store', keys, loc)
    result = CliRunner().invoke(main_cli.upgrade, ['--conf', conf, '--coffer', 'c'])
    assert result.exit_code == 0 and 'already' in result.output


def test_crypt_plugin_follows_allow_legacy(random_path):
    """A file encrypted by an old version with the crypt plugin is refused by default too"""
    keys = CofferStore.gen_params()
    plain, enc, dec = (os.path.join(random_path, n) for n in ('plain', 'enc', 'dec'))
    Path(plain).write_bytes(MARKER)
    ff = CofferStore(os.path.join(random_path, 'k.coffer'), mode='w', **keys)
    ff.container_params = {**ff.container_params, 'format_version': 0}
    with ff, ff.plugin('crypt') as plg:
        plg.encrypt(plain, enc)
    assert read_format_info(enc).has_legacy
    with CofferStore(os.path.join(random_path, 'k.coffer'), mode='w', **keys) as ff, ff.plugin('crypt') as plg:
        with pytest.raises(LegacyFormatError):
            plg.decrypt(enc, dec)
    with CofferStore(os.path.join(random_path, 'k.coffer'), mode='w', allow_legacy=True, **keys) as ff, ff.plugin('crypt') as plg:
        plg.decrypt(enc, dec)
    assert Path(dec).read_bytes() == MARKER
