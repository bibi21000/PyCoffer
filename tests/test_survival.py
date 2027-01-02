"""Tests for the survival coffer type (see SURVIVAL_KEY.md)

"""
import errno
import os

import pytest
import yaml
from filelock import FileLock
from nacl import utils
from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

from pycoffer.coffers.survival import CofferSurvival
from pycoffer.coffers.survival import open as survival_open
from pycoffer.config import Config
from pycoffer.main_lib import open_coffer


def make_key():
    return utils.random(SecretBox.KEY_SIZE)


# --------------------------------------------------------------------------
# Creation policy
# --------------------------------------------------------------------------

def test_gen_params_pins_the_kdf_profile():
    params = CofferSurvival.gen_params()
    assert params['coffer_kdf_profile'] == CofferSurvival.kdf_profile
    assert len(params['coffer_key']) == SecretBox.KEY_SIZE


def test_generate_config_pins_the_kdf_profile(random_path):
    conf = Config.generate('surv', type='survival',
        location=os.path.join(random_path, 'surv.coffer'))
    assert conf['surv']['type'] == 'survival'
    assert conf['surv']['coffer_kdf_profile'] == CofferSurvival.kdf_profile
    assert len(conf['surv']['coffer_key']) == SecretBox.KEY_SIZE


def test_legacy_format_is_refused(random_path):
    with pytest.raises(ValueError, match='legacy'):
        CofferSurvival(os.path.join(random_path, 'surv.coffer'), mode='wb',
            coffer_key=make_key(), allow_legacy=True)


def test_derive_requires_the_kdf_profile():
    config = {'coffer_hmac': 'passphrase', 'coffer_salt': b'0123456789abcdef'}
    with pytest.raises(ValueError, match='coffer_kdf_profile'):
        CofferSurvival.derive(config)
    config['coffer_kdf_profile'] = 2
    with pytest.raises(ValueError, match='pin the KDF profile'):
        CofferSurvival.derive(config)


# --------------------------------------------------------------------------
# Round trips (same bytes as CofferStore)
# --------------------------------------------------------------------------

def test_round_trip(random_path):
    coffer_file = os.path.join(random_path, 'surv.coffer')
    key = make_key()
    with survival_open(coffer_file, mode='wb', coffer_key=key) as ff:
        ff.write(b'hello', 'hello.txt')
    assert 'CofferSurvival' in repr(ff)
    with survival_open(coffer_file, mode='rb', coffer_key=key) as ff:
        assert [m.name for m in ff.getmembers()] == ['hello.txt']
        assert ff.read('hello.txt') == b'hello'


def test_wrong_key_fails(random_path):
    coffer_file = os.path.join(random_path, 'surv.coffer')
    key = make_key()
    with survival_open(coffer_file, mode='wb', coffer_key=key) as ff:
        ff.write(b'hello', 'hello.txt')
    with pytest.raises(CryptoError), survival_open(coffer_file, mode='rb', coffer_key=make_key()) as ff:
        ff.read('hello.txt')


def test_crypt_open_round_trip(random_path):
    coffer_file = os.path.join(random_path, 'surv.coffer')
    key = make_key()
    secret = os.path.join(random_path, 'secret.txt')
    crypted = os.path.join(random_path, 'secret.enc')
    cleared = os.path.join(random_path, 'secret.clear')
    with open(secret, 'wt') as f:
        f.write('s3cret')
    with survival_open(coffer_file, mode='wb', coffer_key=key) as ff, \
            ff.crypt_open(crypted, mode='wb') as cf, open(secret, 'rb') as sf:
        cf.write(sf.read())
    with survival_open(coffer_file, mode='rb', coffer_key=key) as ff, \
            ff.crypt_open(crypted, mode='rb') as cf, open(cleared, 'wb') as of:
        of.write(cf.read())
    with open(cleared) as f:
        assert f.read() == 's3cret'
    with open(crypted, 'rb') as f:
        assert f.read() != b's3cret'


def test_open_through_the_configuration(random_path):
    conf = Config.generate('surv', type='survival',
        location=os.path.join(random_path, 'surv.coffer'))
    conffile = os.path.join(random_path, 'test.conf')
    with open(conffile, 'wt') as f:
        yaml.safe_dump(conf, f)
    os.chmod(conffile, 0o600)
    with open_coffer(conffile, 'surv', 'wb') as ff:
        ff.write(b'init', 'init.data')
    with open_coffer(conffile, 'surv', 'r') as ff:
        assert [m.name for m in ff.getmembers()] == ['init.data']
        assert ff.read('init.data') == b'init'


def _survival_with_failing_lock(tmp_path, monkeypatch, code):
    """A survival coffer whose lock file can't be created."""
    conf = Config.generate('ro', type='survival',
        location=str(tmp_path / 'ro.coffer'))
    path = tmp_path / 'pycoffer.yml'
    path.write_text(yaml.safe_dump(conf))
    path.chmod(0o600)
    with open_coffer(str(path), 'ro', 'wb') as ff:
        ff.write(b'data', 'file.txt')

    def acquire(self, *args, **kwargs):
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr(FileLock, 'acquire', acquire)
    return str(path)


def test_read_only_medium_is_readable(tmp_path, monkeypatch):
    conf = _survival_with_failing_lock(tmp_path, monkeypatch, errno.EROFS)
    with open_coffer(conf, 'ro', 'r') as ff:
        ff.extract('file.txt', path=str(tmp_path / 'out'))
    assert (tmp_path / 'out' / 'file.txt').read_bytes() == b'data'


@pytest.mark.parametrize('mode, code', [('a', errno.EROFS), ('r', errno.EACCES)])
def test_lock_errors_still_raised(tmp_path, monkeypatch, mode, code):
    conf = _survival_with_failing_lock(tmp_path, monkeypatch, code)
    with pytest.raises(OSError) as excinfo, open_coffer(conf, 'ro', mode):
        pass
    assert excinfo.value.errno == code
