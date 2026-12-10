# -*- encoding: utf-8 -*-
"""Tests : robustness (errors, cleanup, locks), dependencies api and coverage

"""
import os
from pathlib import Path
import io
import sys
import glob
import builtins
from types import SimpleNamespace
from random import randbytes

import pytest
import yaml
from click.testing import CliRunner
from filelock import FileLock

import aesfile
import naclfile
from pycoffer import CofferInfo, Coffer, open as coffer_open
from pycoffer import config, main_cli, main_lib
from pycoffer.config import Config
from pycoffer.coffers.bank import CofferBank
from pycoffer.coffers.market import CofferMarket
from pycoffer.coffers.null import CofferNull
from pycoffer.coffers.store import CofferStore
from pycoffer.plugins import (Plugin, PluginInfo, CofferPlugin, FilePlugin,
    AuthPlugin, OtherPlugin, CliInterface, ConfigInterface, classproperty)
from pycoffer.plugins.password import Password, PasswordInfo


def clear_dirs(path):
    return glob.glob(os.path.join(path, '.coff_*'))


# --------------------------------------------------------------------------
# Lifecycle : open / close
# --------------------------------------------------------------------------

def test_open_wrong_key_cleans(random_path):
    """A wrong key must not leave clear data in tmp, nor a lock"""
    fname = os.path.join(random_path, 'a.coffer')
    keys = CofferBank.gen_params()
    data = randbytes(300)
    with CofferBank(fname, mode='w', temp_dir=random_path, **keys) as ff:
        ff.write(data, 'f.data')

    with pytest.raises(Exception):
        CofferBank(fname, mode='r', temp_dir=random_path, **CofferBank.gen_params()).open()
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')

    # and the coffer is still usable with the good key
    with CofferBank(fname, mode='r', temp_dir=random_path, **keys) as ff:
        assert ff.read('f.data') == data
    assert clear_dirs(random_path) == []


def test_open_corrupted_file(random_path):
    fname = os.path.join(random_path, 'c.coffer')
    keys = CofferStore.gen_params()
    with CofferStore(fname, mode='w', temp_dir=random_path, **keys) as ff:
        ff.write(randbytes(2000), 'f.data')
    raw = bytearray(Path(fname).read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    with open(fname, 'wb') as f:
        f.write(raw)
    with pytest.raises(Exception):
        CofferStore(fname, mode='r', temp_dir=random_path, **keys).open()
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')


def test_open_lock_timeout_keeps_other_lock(random_path):
    """If we can't get the lock, we must not remove the lock of the owner"""
    fname = os.path.join(random_path, 'l.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'a', 'a')
    holder = FileLock(fname + '.lock')
    holder.acquire()
    try:
        ff = CofferNull(fname, mode='a', lock_timeout=0.1, temp_dir=random_path)
        with pytest.raises(Exception):
            ff.open()
        assert os.path.exists(fname + '.lock')
        assert clear_dirs(random_path) == []
    finally:
        holder.release()


def test_lock_type_w_read_does_not_touch_lock(random_path):
    fname = os.path.join(random_path, 'lw.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'a', 'a')
    holder = FileLock(fname + '.lock')
    holder.acquire()
    try:
        with CofferNull(fname, mode='r', lock_type='w') as ff:
            assert ff.read('a') == b'a'
        assert os.path.exists(fname + '.lock')
    finally:
        holder.release()


def test_close_idempotent(random_path):
    ff = CofferNull(os.path.join(random_path, 'i.coffer'), mode='w').open()
    assert ff.closed is False
    ff.close()
    assert ff.closed is True
    ff.close()
    assert ff.closed is True


def test_open_twice(random_path):
    with CofferNull(os.path.join(random_path, 'o.coffer'), mode='w') as ff:
        with pytest.raises(io.UnsupportedOperation):
            ff.open()


def test_close_write_failure_cleans(random_path, mocker):
    """A failure when writing must not leave the clear directory nor the lock"""
    fname = os.path.join(random_path, 'w.coffer')
    ff = CofferNull(fname, mode='w', temp_dir=random_path).open()
    ff.write(b'secret', 'f')
    assert len(clear_dirs(random_path)) == 1
    mocker.patch.object(CofferNull, '_write_store', side_effect=OSError('disk full'))
    with pytest.raises(OSError):
        ff.close()
    assert ff.closed is True
    assert clear_dirs(random_path) == []
    assert not os.path.exists(fname + '.lock')
    # The lock can be taken again
    mocker.stopall()
    with CofferNull(fname, mode='w', lock_timeout=0.2):
        pass


def test_open_modes(random_path):
    fname = os.path.join(random_path, 'm.coffer')
    with pytest.raises(FileNotFoundError):
        CofferNull(fname, mode='r').open()
    with CofferNull(fname, mode='x') as ff:
        ff.write(b'a', 'a')
    with pytest.raises(FileExistsError):
        CofferNull(fname, mode='x').open()
    with CofferNull(fname, mode='a') as ff:
        assert ff.read('a') == b'a'
        ff.append(b'b', 'a')
    with CofferNull(fname, mode='r') as ff:
        assert ff.read('a') == b'ab'
        with pytest.raises(io.UnsupportedOperation):
            ff.write(b'c', 'a')


def test_coffer_constructor_errors(random_path):
    fname = os.path.join(random_path, 'e.coffer')
    with pytest.raises(ValueError):
        Coffer(fname, mode='r', container_params={})
    with pytest.raises(ValueError):
        Coffer(fname, mode='r', container_class=object)
    with pytest.raises(ValueError):
        Coffer(fname, mode=None, container_class=object, container_params={})
    with pytest.raises(ValueError):
        Coffer(fname, mode='rt', container_class=object, container_params={})
    with pytest.raises(ValueError):
        Coffer(fname, mode='z', container_class=object, container_params={})
    with pytest.raises(ValueError):
        Coffer(None, mode='r', container_class=object, container_params={})
    with pytest.raises(ValueError):
        coffer_open(fname, mode='r')
    ff = Coffer(fname, mode='r', container_class=object, container_params={})
    assert repr(ff).startswith('<Coffer ')
    with pytest.raises(NotImplementedError):
        ff.crypt_open(fname)
    with pytest.raises(NotImplementedError):
        Coffer.derive({})
    assert Coffer.gen_params() == {}
    with pytest.raises(io.UnsupportedOperation):
        ff.modified


def test_open_functions_errors(random_path):
    fname = os.path.join(random_path, 'f.coffer')
    for mod in (CofferBank, CofferMarket, CofferNull, CofferStore):
        import importlib
        m = importlib.import_module(mod.__module__)
        with pytest.raises(ValueError):
            m.open(fname, mode='rt')
        with pytest.raises(TypeError):
            m.open(42, mode='rb')


def test_open_functions_fileobj(random_path):
    """open() with a file object : the filename is taken from the object"""
    from pycoffer.coffers import null
    fname = os.path.join(random_path, 'fo.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'abc', 'a')
    with builtins.open(fname, 'rb') as fobj:
        ff = null.open(fobj, mode='rb')
        assert isinstance(ff, CofferNull)
        assert repr(ff).startswith('<CofferNull')


# --------------------------------------------------------------------------
# Names : no escape from the coffer
# --------------------------------------------------------------------------

@pytest.mark.parametrize('name', ['../escaped.txt', 'a/../../escaped.txt', '', '/', '.', '/..'])
def test_name_outside_coffer(random_path, name):
    fname = os.path.join(random_path, 'n.coffer')
    with CofferNull(fname, mode='w') as ff:
        with pytest.raises(ValueError):
            ff.write(b'pwn', name)
    assert not os.path.exists(os.path.join(os.path.dirname(random_path), 'escaped.txt'))


def test_name_absolute_is_relative(random_path):
    fname = os.path.join(random_path, 'abs.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'a', '/abs/file.data')
        assert [m.name for m in ff.getmembers()] == ['abs/file.data']
        # A standalone info doesn't know the opaque files of the coffer (S3)
        info = CofferInfo('/abs/file.data', store_path=ff.dirpath)
        assert info.name == 'abs/file.data'
        assert info.subdir == 'abs'
        # The member of the coffer does
        info = ff.getmembers()[0]
        assert info.subdir == 'abs'
        assert info.filesize == 1
        assert info.mtime is not None
        assert info.atime is not None
        # The name is never in the repr (S5)
        assert repr(info).startswith('<CofferInfo')
        assert 'file.data' not in repr(info)


def test_info_missing_file(random_path):
    info = CofferInfo('nothere', store_path=random_path)
    assert info.mtime is None
    assert info.atime is None
    assert info.filesize is None
    assert info.subdir is None
    assert info.dirpath == random_path


# --------------------------------------------------------------------------
# add / extract / delete
# --------------------------------------------------------------------------

def _make_tree(path):
    os.makedirs(os.path.join(path, 'sub', 'deep'))
    for rel in ('a.txt', 'sub/b.txt', 'sub/deep/c.txt'):
        with open(os.path.join(path, rel), 'wb') as f:
            f.write(rel.encode())


@pytest.mark.parametrize('trailing', ['', '/'])
def test_add_directory(random_path, trailing):
    src = os.path.join(random_path, 'src')
    _make_tree(src)
    fname = os.path.join(random_path, 'd.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.add(src + trailing)
        names = sorted(m.name for m in ff.getmembers())
        assert names == ['src/a.txt', 'src/sub/b.txt', 'src/sub/deep/c.txt']
        ff.add(src + trailing, arcname='dst')
        names = sorted(m.name for m in ff.getmembers())
        assert 'dst/sub/deep/c.txt' in names

        with pytest.raises(FileExistsError):
            ff.add(os.path.join(src, 'a.txt'), arcname='dst/a.txt', replace=False)
        ff.add(os.path.join(src, 'a.txt'), arcname='dst/a.txt')
        ff.add(os.path.join(src, 'a.txt'))
        assert ff.read('a.txt') == b'a.txt'
        info = CofferInfo('dst/a.txt', store_path=ff.dirpath)
        ff.add(os.path.join(src, 'sub/b.txt'), arcname=info)
        assert ff.read('dst/a.txt') == b'sub/b.txt'


def test_extract_and_delete(random_path):
    fname = os.path.join(random_path, 'x.coffer')
    out = os.path.join(random_path, 'out')
    with CofferNull(fname, mode='w') as ff:
        ff.write(b'one', 'd/one.data')
        ff.write(b'two', 'two.data')
        ff.extract('d/one.data', path=out)
        ff.extract(CofferInfo('two.data', store_path=ff.dirpath), path=out)
        ff.extractall(path=os.path.join(out, 'all'))
        ff.delete('two.data')
        ff.delete(CofferInfo('d/one.data', store_path=ff.dirpath))
        assert ff.getmembers() == []
        with pytest.raises(FileNotFoundError):
            ff.delete('two.data')
    assert Path(os.path.join(out, 'd/one.data')).read_bytes() == b'one'
    assert Path(os.path.join(out, 'two.data')).read_bytes() == b'two'
    assert Path(os.path.join(out, 'all', 'd/one.data')).read_bytes() == b'one'


def test_text_and_lines(random_path):
    fname = os.path.join(random_path, 't.coffer')
    with CofferNull(fname, mode='w') as ff:
        ff.writelines(['é', 'b', 'c'], 'lines.txt')
        assert ff.readlines('lines.txt') == ['é', 'b', 'c']
        ff.write('x'.encode(), 'x')
        assert ff.modified is True  # CofferNull doesn't auto flush
        with ff.file('x', mode='rb') as f:
            assert f.read() == b'x'


def test_no_auto_flush_and_backup(random_path):
    fname = os.path.join(random_path, 'b.coffer')
    with CofferNull(fname, mode='w', backup='.bak') as ff:
        ff.write(b'1', 'a')
    with CofferNull(fname, mode='a', backup='.bak', auto_flush=False) as ff:
        ff.write(b'2', 'a')
        assert ff.modified is True
        ff.flush(force=False)
        assert ff.modified is False
        ff.flush(force=False)
        ff.write(b'3', 'a')
        ff.flush()
    assert os.path.exists(fname + '.bak')
    with CofferNull(fname, mode='a', backup='.bak') as ff:
        ff.write(b'4', 'a')  # replace an existing backup
    with CofferNull(fname, mode='r') as ff:
        assert ff.read('a') == b'4'


def test_pickle_and_plugin_errors(random_path):
    fname = os.path.join(random_path, 'p.coffer')
    with CofferNull(fname, mode='w') as ff:
        assert ff.pickle_load('nothere') is None
        ff.pickle_dump({'a': 1}, 'sub/data')
        assert ff.pickle_load(CofferInfo('sub/data', store_path=ff.dirpath)) == {'a': 1}
        ff.pickle_dump([1], CofferInfo('other', store_path=ff.dirpath))
        with pytest.raises(IndexError):
            with ff.plugin('nothere'):
                pass  # pragma: no cover


# --------------------------------------------------------------------------
# Coffers
# --------------------------------------------------------------------------

def test_null_crypt_open_is_a_plain_file(random_path):
    fname = os.path.join(random_path, 'nc.coffer')
    ext = os.path.join(random_path, 'ext.data')
    with CofferNull(fname, mode='w') as ff:
        with ff.crypt_open(ext, 'wb') as f:
            assert not isinstance(f, Coffer)
            f.write(b'clear')
    assert Path(ext).read_bytes() == b'clear'


def test_gen_params_and_roundtrip(random_path):
    keys = CofferBank.gen_params()
    # aesfile >= 1 refuses keys which are not 16, 24 or 32 bytes
    assert len(keys['coffer_key']) in (16, 24, 32)
    assert len(keys['secure_key']) == 32
    fname = os.path.join(random_path, 'g.coffer')
    with CofferBank(fname, mode='w', **keys) as ff:
        ff.write(b'data', 'a')
    with CofferBank(fname, mode='r', **keys) as ff:
        assert ff.read('a') == b'data'


def test_bad_aes_key_is_refused(random_path):
    fname = os.path.join(random_path, 'bk.coffer')
    keys = CofferBank.gen_params()
    keys['coffer_key'] = b'too short'
    with pytest.raises(ValueError):
        with CofferBank(fname, mode='w', **keys):
            pass  # pragma: no cover
    assert clear_dirs(random_path) == []


def test_other_coffers_gen_params():
    assert list(CofferMarket.gen_params()) == ['secure_key']
    assert list(CofferStore.gen_params()) == ['coffer_key']
    assert CofferNull.gen_params() == {}


def _hmac_config():
    return {
        'coffer_hmac': b'c' * 32, 'coffer_salt': b'1' * 16,
        'secure_hmac': b's' * 32, 'secure_salt': b'2' * 16,
    }


def test_derive_store_market():
    conf = CofferStore.derive(_hmac_config())
    assert len(conf['coffer_key']) == 32
    assert conf['secure_key'] is None
    conf = CofferMarket.derive(_hmac_config())
    assert len(conf['secure_key']) == 32
    assert conf['coffer_key'] is None


def test_derive_pinned_profiles():
    """The key depends on the KDF profile of the cryptor, which is not stored
    in the encrypted file : it can be pinned in the config"""
    conf1 = _hmac_config()
    conf1['coffer_kdf_profile'] = 1
    conf1['secure_kdf_profile'] = 2
    conf1 = CofferBank.derive(conf1)
    # profile 1 of aesfile : AES-128
    assert len(conf1['coffer_key']) == 16
    _, expected = aesfile.AesCryptor.derive(b'c' * 32, salt=b'1' * 16, profile=1)
    assert conf1['coffer_key'] == expected
    _, expected = naclfile.NaclCryptor.derive(b's' * 32, salt=b'2' * 16, profile=2)
    assert conf1['secure_key'] == expected

    conf2 = _hmac_config()
    conf2['coffer_kdf_profile'] = 2
    conf2['secure_kdf_profile'] = 2
    conf2 = CofferBank.derive(conf2)
    assert conf2['coffer_key'] != conf1['coffer_key']
    assert len(conf2['coffer_key']) == 32
    assert conf2['secure_key'] == conf1['secure_key']

    # The coffer is usable with derived keys
    with pytest.raises(Exception):
        CofferBank.derive(dict(_hmac_config(), coffer_kdf_profile=99))


def test_derived_keys_open_coffer(random_path):
    conf = _hmac_config()
    conf['coffer_kdf_profile'] = 1
    conf['secure_kdf_profile'] = 2
    conf = CofferBank.derive(conf)
    fname = os.path.join(random_path, 'dk.coffer')
    with CofferBank(fname, mode='w', coffer_key=conf['coffer_key'], secure_key=conf['secure_key']) as ff:
        ff.write(b'hello', 'a')
    with CofferBank(fname, mode='r', coffer_key=conf['coffer_key'], secure_key=conf['secure_key']) as ff:
        assert ff.read('a') == b'hello'


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def _write_conf(path, content, mode=0o600):
    fname = os.path.join(path, 'rc.yml')
    with open(fname, 'w') as f:
        yaml.safe_dump(content, f)
    os.chmod(fname, mode)
    return fname


def test_config_coffer_sections(random_path):
    loc = os.path.join(random_path, 'loc')
    os.makedirs(loc)
    fname = _write_conf(random_path, {
        'DEFAULT': {'type': 'null'},
        'dirloc': {'type': 'null', 'location': loc, 'backup': '.b'},
        'fileloc': {'type': 'null', 'location': os.path.join(random_path, 'x.coffer')},
        'noloc': {'type': 'null'},
        'keys': {'type': 'bank', 'coffer_key': b'k', 'secure_key': b's'},
        'fido': {'type': 'bank', 'auth': 'fido', 'fido_app': 'a', 'other': 'o'},
        'notype': {'location': 'x'},
        'badtype': {'type': 'nothere'},
    }, mode=0o644)
    conf = Config(fname)
    assert conf.check_perms(exc=False) is False
    with pytest.raises(PermissionError):
        conf.check_perms()
    os.chmod(fname, 0o600)
    assert conf.check_perms() is True
    assert conf.check_perms(exc=False) is True

    c = conf.coffer('dirloc')
    assert c['class'] is CofferNull
    assert c['location'] == os.path.join(loc, '.dirloc')
    assert c['backup'] == '.b'
    assert c['auth'] == 'file'
    assert conf.coffer('fileloc')['location'].endswith('x.coffer')
    assert conf.coffer('noloc')['location'] == '.noloc'
    assert conf.coffer()['location'] == os.path.expanduser('~/.pycoffer')
    assert conf.coffer('noloc')['backup'] is None
    keys = conf.coffer('keys')
    assert keys['coffer_key'] == b'k'
    assert keys['secure_key'] == b's'
    fido = conf.coffer('fido')
    assert fido['fido_app'] == 'a'
    assert 'other' not in fido
    with pytest.raises(KeyError):
        conf.coffer('unknown')
    with pytest.raises(KeyError):
        conf.coffer('notype')
    with pytest.raises(IndexError):
        conf.coffer('badtype')


def test_config_null_type(random_path):
    fname = _write_conf(random_path, {'x': {'type': None}})
    with pytest.raises(ValueError):
        Config(fname).coffer('x')


def test_config_generate_variants(random_path):
    with pytest.raises(ValueError):
        Config.generate()
    with pytest.raises(ValueError):
        Config.generate('x')
    conf = Config.generate('x', type='store', location='/l', backup='.b')
    assert conf['x']['type'] == 'store'
    assert conf['x']['backup'] == '.b'
    assert conf['x']['location'] == '/l'
    assert len(conf['x']['coffer_key']) == 32
    assert 'location' not in Config.generate('x', type='null')['x']
    fname = _write_conf(random_path, {'DEFAULT': {'type': 'null'}})
    assert Config.generate('x', type='null', filename=fname)['x']['type'] == 'null'
    assert Config.Defaults(os.path.join(random_path, 'missing')) == {'auth': 'file', 'ext': '.pcof'}


# --------------------------------------------------------------------------
# Cli
# --------------------------------------------------------------------------

def test_cli_generate(coffer_conf):
    runner = CliRunner()
    result = runner.invoke(main_cli.generate, ['--coffer', 'new', '--type', 'bank', '--location', '/tmp/x'])
    assert result.exit_code == 0
    assert 'coffer_key' in result.output
    result = runner.invoke(main_cli.generate, ['--coffer', 'new', '--type', 'null'])
    assert result.exit_code == 0
    assert "type: 'null'" in result.output


def test_cli_errors(coffer_conf):
    runner = CliRunner()
    base = ['--conf', coffer_conf, '--coffer', 'test']
    with CofferNull(Config(coffer_conf).coffer('test')['location'], mode='w') as ff:
        ff.write(b'a', 'a')
    result = runner.invoke(main_cli.delete, base + ['--file', 'a'])
    assert isinstance(result.exception, RuntimeError)
    result = runner.invoke(main_cli.extract, base)
    assert isinstance(result.exception, RuntimeError)


def test_cli_delete_options_have_no_duplicate():
    """-f is the coffer option : the file option must not use it too"""
    shorts = []
    for p in main_cli.delete.params:
        shorts.extend(o for o in p.opts if not o.startswith('--'))
    assert len(shorts) == len(set(shorts))
    for cmd in main_cli.cli.commands.values():
        if hasattr(cmd, 'params'):
            shorts = []
            for p in cmd.params:
                shorts.extend(o for o in p.opts if not o.startswith('--'))
            assert len(shorts) == len(set(shorts)), cmd.name


def test_cli_extract_one_file(coffer_conf, random_path):
    runner = CliRunner()
    base = ['--conf', coffer_conf, '--coffer', 'test']
    with CofferNull(Config(coffer_conf).coffer('test')['location'], mode='w') as ff:
        ff.write(b'abc', 'sub/a')
    result = runner.invoke(main_cli.extract, base + ['--file', 'sub/a', '--path', random_path])
    assert result.exit_code == 0
    assert Path(os.path.join(random_path, 'sub/a')).read_bytes() == b'abc'


def test_cli_check_system(coffer_conf):
    runner = CliRunner()
    result = runner.invoke(main_cli.check, ['system'])
    assert result.exit_code == 0
    # The 4 cryptors of the dependencies are known
    for name in ('AesCryptor', 'NaclCryptor'):
        assert name in result.output
    assert 'CofferBank' in result.output
    assert 'Python' in result.output


def test_main_lib_open_coffer(coffer_conf):
    ff = main_lib.open_coffer(coffer_conf, 'test', 'w')
    assert isinstance(ff, CofferNull)


# --------------------------------------------------------------------------
# Plugins
# --------------------------------------------------------------------------

def test_classproperty():
    class A:
        @classproperty
        def val(cls):
            """doc"""
            return cls.__name__

    class B(A):
        pass

    assert A.val == 'A'
    assert A().val == 'A'
    assert B.val == 'B'
    assert A.__dict__['val'].__doc__ == 'doc'
    assert A.__dict__['val'].__get__(A(), None) == 'A'


def test_plugin_info_property():
    """Info is available from the class and from the instance (python 3.13)"""
    assert Plugin.Info is PluginInfo
    assert Password.Info is PasswordInfo
    assert Password().Info is PasswordInfo


def test_lazy_loaders_from_class():
    """@reify on a class attribute : works on python >= 3.13 too"""
    assert Plugin._imp_metadata.entry_points is not None
    assert Password._imp_lib_csv.reader is not None
    assert Password.cli() is Password.cli()


def test_plugin_base_classes():
    info = PluginInfo()
    assert repr(info).startswith("<PluginInfo None ")
    assert info.to_dict()['name'] is None
    del info.name
    assert repr(info).startswith("<PluginInfo 'Unknown' ")
    PluginInfo(name='n', ctime=1, mtime=2).to_dict() == {'name': 'n', 'ctime': 1, 'mtime': 2}

    plg = CofferPlugin()
    assert plg.modified is False
    assert plg.run(None) is None
    plg = FilePlugin()
    assert plg.modified is False
    assert plg.store_dump(None) is None
    plg._modified = True
    plg.store_load(None)
    assert plg.modified is False
    assert OtherPlugin().crypt_open is None
    with pytest.raises(NotImplementedError):
        AuthPlugin.authorize({})
    with pytest.raises(NotImplementedError):
        CliInterface.cli()
    with pytest.raises(NotImplementedError):
        ConfigInterface.generate_config()


def test_plugin_collect():
    assert Plugin.collect(name='nothere') == []
    names = {p.__name__ for p in Plugin.collect()}
    assert {'Password', 'Crypt', 'Rsync'} <= names
    assert Plugin.collect(name='password') == [Password]
    cryptors = {p.__name__ for p in Plugin.collect(group='cofferfile.cryptor')}
    assert {'AesCryptor', 'NaclCryptor'} <= cryptors
    assert Password in Plugin.collect_cli()


@pytest.mark.parametrize('name', ['fernet', 'tink'])
def test_other_cryptors_are_registered(name):
    """fernetfile and tinkfile register their cryptor in cofferfile"""
    pytest.importorskip('%sfile' % name)
    assert len(Plugin.collect(name=name, group='cofferfile.cryptor')) == 1


def test_plugin_file_category_not_modified(random_path):
    fname = os.path.join(random_path, 'pf.coffer')
    with CofferNull(fname, mode='w') as ff:
        with ff.plugin('password') as plg:
            assert plg.getmembers() == []
        assert ff.pickle_load(Password.arcname) is None


def test_plugin_coffer_and_auth_categories(random_path, mocker):
    from pycoffer.plugins.rsync import Rsync
    fname = os.path.join(random_path, 'pc.coffer')
    with CofferNull(fname, mode='w') as ff:
        with ff.plugin('rsync') as plg:
            assert plg.coffer_file is ff
            assert plg.modified is False

        class MyAuth(AuthPlugin):
            pass
        mocker.patch.object(Plugin, 'collect', return_value=[MyAuth])
        with ff.plugin('x') as plg:
            assert isinstance(plg, MyAuth)
    assert Rsync.desc == 'Rsync'


def _csv(path, header, rows=()):
    fname = os.path.join(path, 'pw.csv')
    with open(fname, 'w') as f:
        f.write(header + '\n')
        for r in rows:
            f.write(r + '\n')
    return fname


@pytest.mark.parametrize('header', [
    'x,url,username,password,note',
    'name,x,username,password,note',
    'name,url,x,password,note',
    'name,url,username,x,note',
    'name,url,username,password,x',
])
def test_password_import_chrome_bad_header(random_path, header):
    plg = Password()
    with pytest.raises(ValueError):
        plg.import_chrome(_csv(random_path, header))


def test_password_import_chrome_and_store(random_path):
    fname = _csv(random_path, 'name,url,username,password,note',
        ['site,http://x,me,pw,hello', 'site2,http://y,me2,pw2,'])
    plg = Password()
    plg.import_chrome(fname)
    assert len(plg.getmembers()) == 2
    assert plg.modified is True
    with pytest.raises(IndexError):
        plg.import_chrome(fname, replace=False)
    pwd = plg.get(('chrome', 'site'))
    assert pwd.password == 'pw'
    assert plg.get(pwd) is pwd
    assert not hasattr(pwd.to_public(), 'password')
    dumped = plg.store_dump()
    assert plg.modified is False
    other = Password()
    other.store_load(dumped)
    other.store_load(None)
    assert len(other.getmembers()) == 2
    other.delete(pwd.to_public())
    assert other.modified is True
    assert len(other.getmembers()) == 1
    with pytest.raises(ValueError):
        other.delete('nope')
    with pytest.raises(ValueError):
        other.add('nope')
    with pytest.raises(KeyError):
        other.get(('chrome', 'missing'))


def test_password_cli_commands(coffer_conf, random_path, mocker):
    runner = CliRunner()
    base = ['--conf', coffer_conf, '--coffer', 'test']
    cli = SimpleNamespace(**pycoffer_password_cli().commands)
    result = runner.invoke(cli.add, base + ['--name', 'n', '--username', 'u',
        '--url', 'http://u', '--password', 'secret', '--note', 'x', '--owner', 'o'])
    assert result.exit_code == 0, result.output
    result = runner.invoke(cli.show, base + ['--name', 'n', '--owner', 'o'])
    assert 'secret' in result.output
    result = runner.invoke(cli.ls, base)
    assert 'secret' not in result.output
    assert 'http://u' in result.output
    copy = mocker.patch('pyperclip.copy')
    result = runner.invoke(cli.clip, base + ['--name', 'n', '--owner', 'o', '--clear-after', '0'])
    assert result.exit_code == 0, result.output
    copy.assert_called_once_with('secret')
    fname = _csv(random_path, 'name,url,username,password,note', ['s,http://s,me,pw,n'])
    result = runner.invoke(pycoffer_password_cli().commands['import-chrome'], base + ['--file', fname])
    assert result.exit_code == 0, result.output
    result = runner.invoke(cli.delete, base + ['--name', 'n', '--owner', 'o'])
    assert result.exit_code == 0, result.output
    result = runner.invoke(cli.ls, base)
    assert 'http://u' not in result.output
    assert 'http://s' in result.output


def pycoffer_password_cli():
    from pycoffer.plugins import password_cli
    return password_cli.password


def test_rsync_directory_and_trailing_slash(random_path):
    src = os.path.join(random_path, 'src')
    _make_tree(src)
    fname = os.path.join(random_path, 'rs.coffer')
    with CofferNull(fname, mode='w') as ff:
        with ff.plugin('rsync') as plg:
            assert sorted(plg.rsync(src + '/', None, dry=True)) == [
                'update src/a.txt', 'update src/sub/b.txt', 'update src/sub/deep/c.txt']
            assert plg.modified is False
            ret = plg.rsync(src + '/', None)
            assert len(ret) == 3
            assert plg.modified is True
        assert sorted(m.name for m in ff.getmembers()) == [
            'src/a.txt', 'src/sub/b.txt', 'src/sub/deep/c.txt']

        with ff.plugin('rsync') as plg:
            # unchanged files are skipped
            assert sorted(plg.rsync(src, None, dry=True)) == [
                'pass src/a.txt', 'pass src/sub/b.txt', 'pass src/sub/deep/c.txt']
            ret = plg.rsync(src, 'dst')
            assert len(ret) == 3

        # newer source files are found
        dst_a = [m for m in ff.getmembers() if m.name == 'dst/a.txt'][0].path
        past = os.path.getmtime(dst_a) - 100
        os.utime(dst_a, (past, past))
        with ff.plugin('rsync') as plg:
            ret = plg.rsync(src, 'dst', dry=True)
            assert any(r.startswith('found dst/a.txt') for r in ret)
            ret = plg.rsync(src, 'dst')
            assert 'update dst/a.txt' in ret

        # a single file, with a target and with an info
        with ff.plugin('rsync') as plg:
            plg.rsync(os.path.join(src, 'a.txt'), None)
            plg.rsync(os.path.join(src, 'a.txt'), 'single/a.txt')
            plg.rsync(os.path.join(src, 'a.txt'),
                CofferInfo('info/a.txt', store_path=ff.dirpath))
        assert ff.read('info/a.txt') == b'a.txt'
        with ff.plugin('rsync') as plg:
            with pytest.raises(ValueError):
                plg.rsync(os.path.join(src, 'a.txt'), '../out')


def test_crypt_plugin_roundtrip(coffer_conf, random_path):
    from pycoffer.plugins import crypt_cli
    runner = CliRunner()
    base = ['--conf', coffer_conf, '--coffer', 'test']
    with CofferNull(Config(coffer_conf).coffer('test')['location'], mode='w') as ff:
        ff.write(b'a', 'a')
    src = os.path.join(random_path, 's.txt')
    with open(src, 'wb') as f:
        f.write(b'content')
    enc = os.path.join(random_path, 'e.bin')
    dec = os.path.join(random_path, 'd.txt')
    assert runner.invoke(crypt_cli.crypt, base + ['-s', src, '-t', enc]).exit_code == 0
    assert runner.invoke(crypt_cli.decrypt, base + ['-s', enc, '-t', dec]).exit_code == 0
    assert Path(dec).read_bytes() == b'content'


# --------------------------------------------------------------------------
# Importing modules must not run anything
# --------------------------------------------------------------------------

def test_malloc_import_has_no_side_effect(capsys):
    import importlib
    import tracemalloc
    # A debug helper which is not always shipped
    pytest.importorskip('pycoffer.malloc')
    sys.modules.pop('pycoffer.malloc', None)
    was_tracing = tracemalloc.is_tracing()
    mod = importlib.import_module('pycoffer.malloc')
    assert capsys.readouterr().out == ''
    assert tracemalloc.is_tracing() == was_tracing
    assert callable(mod.main)
    assert callable(mod.display_top)


def test_malloc_display_top(capsys):
    import tracemalloc
    malloc = pytest.importorskip('pycoffer.malloc')
    tracemalloc.start()
    try:
        data = [bytes(1000) for _ in range(50)]  # noqa F841
        malloc.display_top(tracemalloc.take_snapshot(), limit=1)
    finally:
        tracemalloc.stop()
    out = capsys.readouterr().out
    assert 'Top 1 lines' in out
    assert 'Total allocated size' in out


def test_closed_coffer_refuses_io(random_path):
    ff = CofferNull(os.path.join(random_path, 'cl.coffer'), mode='w').open()
    ff.write(b'a', 'a')
    ff.close()
    for call in (lambda: ff.read('a'), lambda: ff.write(b'a', 'a'),
            lambda: ff.add(__file__), lambda: ff.readable, lambda: ff.modified):
        with pytest.raises(io.UnsupportedOperation):
            call()


def test_check_system_survives_errors(mocker):
    """Informations are best effort : a failing probe must not stop the command"""
    mocker.patch('platform.libc_ver', side_effect=OSError)
    mocker.patch('subprocess.run', side_effect=OSError)
    real_open = builtins.open

    def fake_open(name, *args, **kwargs):
        if name == '/etc/issue':
            raise FileNotFoundError(name)
        return real_open(name, *args, **kwargs)
    mocker.patch('builtins.open', side_effect=fake_open)
    result = CliRunner().invoke(main_cli.check, ['system'])
    assert result.exit_code == 0
    assert 'Os :' not in result.output
    assert 'Specific' not in result.output
    assert 'Ldd' not in result.output


def test_no_classmethod_stacked_on_a_descriptor():
    """``@classmethod`` can't be chained with ``@property`` / ``@reify`` since
    Python 3.13 : the attribute is then the descriptor itself (and not its value).
    This is detected here whatever the version of Python running the tests.
    """
    import ast
    import pycoffer

    root = os.path.dirname(pycoffer.__file__)
    bad = []
    for dirpath, _, files in os.walk(root):
        for fname in files:
            if not fname.endswith('.py'):
                continue
            path = os.path.join(dirpath, fname)
            with open(path, encoding='utf-8') as f:
                tree = ast.parse(f.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names = {d.id for d in node.decorator_list if isinstance(d, ast.Name)}
                    if 'classmethod' in names and names & {'property', 'reify', 'cached_property'}:
                        bad.append('%s:%s %s' % (os.path.relpath(path, root), node.lineno, node.name))
    assert bad == []


def test_all_plugins_cli_are_available():
    """main.py builds its commands from every plugin : none must fail to load"""
    for plg in Plugin.collect_cli():
        assert callable(plg.cli().main)
