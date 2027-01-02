"""Tests for the format contract (see SURVIVAL_KEY.md, D4)

"""
import os
from importlib.metadata import version

import pytest
import yaml
from click.testing import CliRunner

from pycoffer import main_cli
from pycoffer.config import Config
from pycoffer.contract import (
    contract_line,
    contract_text,
    file_contract,
    reader_contract,
)


def _conf(tmp_path):
    confdict = Config.generate('v', type='survival',
        location=os.path.join(tmp_path, 'v.coffer'))
    path = os.path.join(tmp_path, 'contract.conf')
    with open(path, 'wt') as f:
        yaml.safe_dump(confdict, f)
    os.chmod(path, 0o600)
    return path


def _coffer(tmp_path):
    from pycoffer.main_lib import open_coffer

    conf = _conf(tmp_path)
    coffer = os.path.join(tmp_path, 'v.coffer')
    with open_coffer(conf, 'v', 'wb') as ff:
        ff.write(b'contract test', 'member.bin')
    return coffer


def test_contract_reflects_the_installed_code():
    contract = reader_contract()
    assert contract['reader'].startswith(f'pycoffer {version("pycoffer")}')
    assert contract['container_format'] == 1
    assert contract['cipher_suite'] == 0
    assert contract['writes'] == 1
    assert contract['reads'] == [1]
    assert '<B16sQB' in contract['chunk_header']
    assert '26 bytes' in contract['chunk_header']
    assert '<8I' in contract['meta_header']
    assert 'cofferfile' in contract['libraries']
    assert 'SecretBox' in contract['cryptor']
    assert contract['survival_kdf_profile'] == 3
    assert 'zstd' in contract['framing'] and 'tar PAX' in contract['framing']


def test_kdf_profiles_come_from_the_installed_naclfile():
    from naclfile import NaclCryptor

    profiles = NaclCryptor.KDF_PROFILES
    contract = reader_contract()
    for number in profiles.numbers:
        params = profiles.params(number)
        desc = contract['kdf_profiles'][number]
        assert params['algo'] in desc
        assert f"{params['ops']} passes" in desc
        assert f"{params['mem'] // (1024 * 1024)} MiB" in desc
    assert contract['kdf_profiles'][3].startswith('argon2id')


def test_contract_line_is_short():
    line = contract_line()
    assert '\n' not in line
    assert f'pycoffer reader {version("pycoffer")}' in line
    assert 'container format 1' in line
    assert 'reads 1' in line
    assert 'writes 1' in line


def test_contract_text_is_the_full_block():
    text = contract_text()
    assert f'pycoffer reader : pycoffer {version("pycoffer")}' in text
    for heading in ('container format : 1', 'chunk header :',
            'meta header :', 'framing :', 'cryptor :', 'kdf profiles :',
            'survival coffers : KDF profile 3 pinned, legacy refused',
            'reads : 1', 'writes : 1'):
        assert heading in text, heading


def test_file_contract_on_a_real_coffer(tmp_path):
    lines, readable = file_contract(_coffer(tmp_path))
    assert readable
    assert any('chunks : ' in line for line in lines)
    assert any('verdict : readable by this reader' in line for line in lines)


def test_file_contract_refuses_a_non_survival_coffer(tmp_path):
    from pycoffer.coffers.store import CofferStore

    path = tmp_path / 'store.coffer'
    with CofferStore(str(path), mode='wb', **CofferStore.gen_params()) as ff:
        ff.write(b'data', 'member.bin')
    lines, readable = file_contract(path)
    assert not readable
    assert any('NOT readable by this reader' in line for line in lines)


def test_file_contract_refuses_the_unencrypted_null_coffer(tmp_path):
    from pycoffer.main_lib import open_coffer

    confdict = Config.generate('n', type='null',
        location=os.path.join(tmp_path, 'n.coffer'))
    conf = os.path.join(tmp_path, 'null.conf')
    with open(conf, 'wt') as f:
        yaml.safe_dump(confdict, f)
    os.chmod(conf, 0o600)
    with open_coffer(conf, 'n', 'wb') as ff:
        ff.write(b'plain', 'm.bin')
    with pytest.raises((ValueError, OSError)):
        file_contract(os.path.join(tmp_path, 'n.coffer'))


def test_file_contract_on_garbage(tmp_path):
    garbage = tmp_path / 'garbage.bin'
    garbage.write_bytes(os.urandom(64))
    with pytest.raises((ValueError, OSError)):
        file_contract(str(garbage))


def test_cli_version(tmp_path):
    runner = CliRunner()
    result = runner.invoke(main_cli.version, [])
    assert result.exit_code == 0, result.output
    assert 'container format 1' in result.output
    result = runner.invoke(main_cli.version, ['--contract'])
    assert result.exit_code == 0, result.output
    assert 'kdf profiles :' in result.output
    assert result.output.count('\n') > 5


def test_cli_version_fingerprints_a_coffer(tmp_path):
    coffer = _coffer(tmp_path)
    result = CliRunner().invoke(main_cli.version, ['--contract', coffer])
    assert result.exit_code == 0, result.output
    assert 'coffer :' in result.output
    assert 'verdict : readable by this reader' in result.output


def test_cli_version_fingerprint_error(tmp_path):
    garbage = tmp_path / 'garbage.bin'
    garbage.write_bytes(os.urandom(64))
    result = CliRunner().invoke(main_cli.version, ['--contract', str(garbage)])
    assert result.exit_code != 0
    assert 'cannot fingerprint' in result.output
