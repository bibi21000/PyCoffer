"""Boundary tests : shamir, safepickle, recovery, takeout, winacl rules, config"""
import io
import os
import pickle
import tarfile
import zipfile

import pytest
import yaml

from pycoffer import safepickle, shamir, winacl
from pycoffer.config import Config, write_private
from pycoffer.main_lib import open_coffer
from pycoffer.plugins import takeout
from pycoffer.plugins.recovery import arcname_of

# --- shamir ---------------------------------------------------------------

@pytest.mark.parametrize('shares,threshold', [(2, 2), (255, 2), (255, 255)])
def test_shamir_extreme_parameters(shares, threshold):
    parts = shamir.split(b'k', shares, threshold)
    assert len(parts) == shares
    assert parts[-1][0] == shares
    assert shamir.join(parts[-threshold:]) == b'k'


@pytest.mark.parametrize('shares,threshold', [
    (3, 1), (3, 0), (3, -1), (2, 3), (256, 2), (1, 1)])
def test_shamir_refuses_just_outside_the_range(shares, threshold):
    with pytest.raises(shamir.ShamirError, match='invalid split'):
        shamir.split(b'key', shares, threshold)


@pytest.mark.parametrize('parts,message', [
    ([], 'not enough shares'),
    ([b'\x01a'], 'not enough shares'),
    ([b'', b'\x01a'], 'invalid'),
    ([b'\x01', b'\x02a'], 'invalid'),
    ([b'\x00a', b'\x02a'], 'index 0'),
    ([b'\x01ab', b'\x02a'], 'inconsistent length'),
    ([b'\x01a', b'\x01a'], 'duplicate'),
])
def test_shamir_join_malformed_shares(parts, message):
    with pytest.raises(shamir.ShamirError, match=message):
        shamir.join(parts)


@pytest.mark.parametrize('text', ['', '\n  \n', '# only a comment', 'abc', 'zz'])
def test_shamir_decode_refuses_bad_text(text):
    with pytest.raises(shamir.ShamirError):
        shamir.decode_share(text)


# --- safepickle -----------------------------------------------------------

def test_safepickle_refuses_non_class_in_allow_list():
    with pytest.raises(TypeError):
        safepickle.load(io.BytesIO(pickle.dumps(1)), allowed=(len,))


@pytest.mark.parametrize('data', [b'', pickle.dumps([1, 2, 3])[:-1]])
def test_safepickle_empty_or_truncated(data):
    with pytest.raises((EOFError, pickle.UnpicklingError)):
        safepickle.load(io.BytesIO(data))


# --- recovery -------------------------------------------------------------

@pytest.mark.parametrize('name', ['a', '_', 'é', 'a' * 100, 'a .@+-'])
def test_recovery_valid_service_names(name):
    assert arcname_of(name) == f'recovery/{name}.txt'


@pytest.mark.parametrize('name', [
    None, '', 'a' * 101, '.hidden', ' a', '-a', 'a/b', '..', 'a\\b', 'a\n', 'a\0'])
def test_recovery_invalid_service_names(name):
    with pytest.raises(ValueError, match='invalid service name'):
        arcname_of(name)


@pytest.fixture
def conf(tmp_path):
    path = tmp_path / 'pycoffer.yml'
    path.write_text(yaml.safe_dump(Config.generate('surv', type='survival',
        location=str(tmp_path / 'surv.coffer'))))
    path.chmod(0o600)
    with open_coffer(str(path), 'surv', 'wb') as ff:
        ff.write(b'init', 'init.data')
    return str(path)


def test_recovery_profile_step(conf, tmp_path):
    codes = tmp_path / 'codes.txt'
    codes.write_bytes(b'\xef\xbb\xbf1111\n')
    blank = tmp_path / 'blank.txt'
    blank.write_text(' \n\t')
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('recovery') as plg:
        dry = plg.profile_run(dry=True, service='bank', file=str(codes))
        assert dry == ['would store the recovery codes of bank']
        assert plg.services() == [] and not plg.modified
        plg.profile_run(service='bank', file=str(codes))
        assert plg.get('bank') == '1111\n'  # the BOM is removed
        with pytest.raises(ValueError, match='no recovery code'):
            plg.profile_run(service='bank', file=str(blank))
        assert plg.get('bank') == '1111\n'


def test_recovery_cli(conf):
    from click.testing import CliRunner

    from pycoffer.plugins.recovery_cli import cli

    runner = CliRunner()
    base = ['-c', conf, '-f', 'surv']
    added = runner.invoke(cli, ['recovery', 'add', *base, '--service', 'bank'],
        input='1234\n')
    assert added.exit_code == 0, added.output
    assert runner.invoke(cli, ['recovery', 'ls', *base]).output == 'bank\n'
    shown = runner.invoke(cli, ['recovery', 'show', *base, '--service', 'bank'])
    assert shown.output == '1234\n'
    bad = runner.invoke(cli, ['recovery', 'add', *base, '--service', 'a/b'],
        input='1\n')
    assert bad.exit_code == 1 and 'invalid service name' in bad.output


# --- takeout --------------------------------------------------------------

@pytest.mark.parametrize('name,category', [
    ('a.MBOX', 'mail'), ('a.eml', 'mail'), ('a.vcf', 'contacts'),
    ('a.ics', 'calendar'), ('ICloud Drive/a.bin', 'documents'),
    ('drive', 'other'), ('noext', 'other'), ('.ics', 'other')])
def test_takeout_category_boundaries(name, category):
    assert takeout.category_of(name) == category


def test_takeout_walks_tar_directory_and_nested_zips(tmp_path):
    archive = tmp_path / 'e.tar.gz'
    with tarfile.open(archive, 'w:gz') as tf:
        info = tarfile.TarInfo('dir/a.eml')
        info.size = 1
        tf.addfile(info, io.BytesIO(b'x'))
        link = tarfile.TarInfo('link')
        link.type = tarfile.SYMTYPE
        link.linkname = '/etc/passwd'
        tf.addfile(link)
    assert [(n, s) for n, s, _ in takeout.walk_source(str(archive))] == [('dir/a.eml', 1)]

    inner = io.BytesIO()
    with zipfile.ZipFile(inner, 'w') as zf:
        zf.writestr('deeper.zip', b'kept as a file')
        zf.writestr('folder/', b'')
    source = tmp_path / 'src'
    source.mkdir()
    (source / 'a.zip').write_bytes(inner.getvalue())
    (source / 'link').symlink_to(source / 'a.zip')
    with zipfile.ZipFile(source / 'b.zip', 'w') as zf:
        zf.writestr('level1.zip', inner.getvalue())
        zf.writestr('fake.zip', b'not a zip')
    names = [n for n, _, _ in takeout.walk_source(str(source))]
    # only one level of nested zips is opened, symlinks are ignored
    assert names == ['a/deeper.zip', 'b/level1/deeper.zip', 'b/fake.zip']


def test_takeout_refuses_unknown_source(tmp_path):
    path = tmp_path / 'plain.txt'
    path.write_text('hello')
    with pytest.raises(ValueError, match='not a directory'):
        list(takeout.walk_source(str(path)))


def make_zip(path, files):
    with zipfile.ZipFile(path, 'w') as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return str(path)


@pytest.mark.parametrize('kwargs,error', [
    ({'provider': 'other'}, ValueError),
    ({'provider': 'google', 'categories': ['nope']}, ValueError),
])
def test_takeout_refuses_bad_parameters(conf, tmp_path, kwargs, error):
    source = make_zip(tmp_path / 'e.zip', {'a.eml': 'x'})
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('takeout') as plg:
        with pytest.raises(error):
            plg.import_export(source, **kwargs)
        with pytest.raises(FileNotFoundError):
            plg.import_export(source + '.missing', 'google')


def test_takeout_size_limit_is_inclusive(conf, tmp_path):
    source = make_zip(tmp_path / 'e.zip', {'a.eml': 'x' * 100})
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('takeout') as plg:
        present = sum(os.path.getsize(m.path) for m in ff.getmembers())
        total = present + 100
        with pytest.raises(ValueError, match='survival extractor'):
            plg.import_export(source, 'google', max_size=total - 1)
        assert not plg.modified
        lines = plg.import_export(source, 'google', max_size=total, dry=True)
        assert 'would import 1 mail file(s)' in lines
        assert not plg.modified
        plg.profile_run(source=source, provider='google')
        assert plg.modified


@pytest.mark.parametrize('name', ['../evil.eml', 'a/../../evil.eml'])
def test_takeout_refuses_hostile_names(conf, tmp_path, name):
    source = make_zip(tmp_path / 'e.zip', {'ok.eml': 'x', name: 'x'})
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('takeout') as plg:
        with pytest.raises(ValueError, match='hostile'):
            plg.import_export(source, 'google')
        assert not plg.modified


def test_takeout_cli(conf, tmp_path):
    from click.testing import CliRunner

    from pycoffer.plugins.takeout_cli import cli

    source = make_zip(tmp_path / 'e.zip', {'a.eml': 'x'})
    plain = tmp_path / 'plain.txt'
    plain.write_text('x')
    base = ['takeout', 'import', '-c', conf, '-f', 'surv', '-p', 'apple']
    runner = CliRunner()
    ok = runner.invoke(cli, [*base, '-s', source, '--dry'])
    assert ok.exit_code == 0 and 'would import 1 mail' in ok.output
    bad = runner.invoke(cli, [*base, '-s', str(plain)])
    assert bad.exit_code == 1 and 'not a directory' in bad.output


# --- winacl : the SDDL rules ----------------------------------------------

ME = 'S-1-5-21-1'


@pytest.mark.parametrize('sddl,expected', [
    ('', ['S-1-1-0']),
    (f'O:{ME}', ['S-1-1-0']),
    (f'O:{ME}D:NO_ACCESS_CONTROL', ['S-1-1-0']),
    (f'O:{ME}D:P', []),
    (f'O:{ME}D:P(A;;FA;;;{ME})(A;;FA;;;{winacl.SYSTEM})', []),
    (f'O:{ME}D:(A;;FA;;;WD)', ['WD']),
    (f'O:{ME}D:(D;;FA;;;WD)', []),
    (f'O:{ME}D:(A;OICIIO;FA;;;WD)', []),
    (f'O:{ME}D:(OA;;FA;;;WD)', ['unknown']),
    (f'O:{ME}D:(A;;FA;;WD)', ['unknown']),
    (f'O:{ME}D:(XA;;FA;;;WD;(x))', ['unknown']),
    ('O:S-1-5-99D:P', ['S-1-5-99']),
])
def test_unsafe_accounts_limits(sddl, expected):
    assert winacl.unsafe_accounts(sddl, ME) == expected


# --- config ---------------------------------------------------------------

def test_write_private_append_boundaries(tmp_path):
    path = tmp_path / 'f'
    write_private(path, '', append=True)
    write_private(path, 'a', append=True)
    assert path.read_text() == 'a'
    write_private(path, 'b\n', append=True)
    write_private(path, 'c', append=True)
    assert path.read_text() == 'a\nb\nc'
    with pytest.raises(FileExistsError):
        write_private(path, 'x')
    path.chmod(0o604)
    with pytest.raises(PermissionError):
        write_private(path, 'x', append=True)
    assert path.read_text() == 'a\nb\nc'


@pytest.mark.parametrize('value,expected', [
    (True, True), ('1', True), (' YES ', True), ('on', True),
    (False, False), ('0', False), ('', False), ('2', False), (None, False)])
def test_config_allow_legacy_values(tmp_path, value, expected):
    path = tmp_path / 'c.yml'
    path.write_text(yaml.safe_dump({'c': {'type': 'bank', 'allow_legacy': value}}))
    assert Config(path, chkmode=False).coffer('c')['allow_legacy'] is expected


@pytest.mark.parametrize('section,error', [
    ({'type': None}, ValueError), ({'type': 'nope'}, IndexError)])
def test_config_bad_type(tmp_path, section, error):
    path = tmp_path / 'c.yml'
    path.write_text(yaml.safe_dump({'c': section}))
    with pytest.raises(error):
        Config(path, chkmode=False).coffer('c')


@pytest.mark.xfail(strict=True, reason='BUG : _get_defaults tests "DEFAULT" in ret '
    '(always empty) instead of parser : the DEFAULT section is ignored')
def test_config_default_section_is_used(tmp_path):
    path = tmp_path / 'c.yml'
    path.write_text(yaml.safe_dump({'DEFAULT': {'ext': '.other'}}))
    assert Config(path).get_defaults()['ext'] == '.other'
