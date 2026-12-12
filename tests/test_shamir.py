"""Tests for the Shamir secret sharing (see SURVIVAL_KEY.md, D9)

"""
import hashlib
import itertools
import os

import pytest
from click.testing import CliRunner

from pycoffer.plugins.survival_cli import cli
from pycoffer.shamir import DIGEST_SIZE, ShamirError, decode_share, encode_share
from pycoffer.shamir import join as shamir_join
from pycoffer.shamir import split as shamir_split


def _rng(blocks):
    """A deterministic rng : pops a block per coefficient"""
    it = iter(blocks)
    return lambda size: next(it)


def test_split_join_roundtrip():
    secret = os.urandom(32)
    parts = shamir_split(secret, 3, 2)
    assert len(parts) == 3
    assert all(len(part) == 1 + 32 + DIGEST_SIZE for part in parts)
    assert [part[0] for part in parts] == [1, 2, 3]
    assert shamir_join(parts[:2]) == secret
    assert shamir_join(parts[1:]) == secret
    assert shamir_join(parts) == secret


def test_any_subset_of_shares_rebuilds():
    secret = os.urandom(64)
    parts = shamir_split(secret, 5, 3)
    for combo in itertools.combinations(parts, 3):
        assert shamir_join(combo) == secret
    assert shamir_join(parts) == secret


def test_split_join_various_thresholds():
    secret = os.urandom(32)
    for shares, threshold in ((2, 2), (4, 2), (5, 3), (7, 7), (255, 2)):
        parts = shamir_split(secret, shares, threshold)
        assert shamir_join(parts[:threshold]) == secret
        assert shamir_join(parts[shares - threshold:]) == secret


def test_below_threshold_fails_closed():
    parts = shamir_split(os.urandom(32), 3, 2)
    with pytest.raises(ShamirError, match='not enough shares'):
        shamir_join(parts[:1])
    secret = os.urandom(32)
    parts = shamir_split(secret, 5, 3)
    with pytest.raises(ShamirError, match='checksum mismatch'):
        shamir_join(parts[:2])
    bad = bytearray(parts[2])
    bad[7] ^= 0x20
    with pytest.raises(ShamirError, match='checksum mismatch'):
        shamir_join([parts[0], parts[1], bytes(bad)])


def test_corrupted_share_fails_closed():
    secret = os.urandom(32)
    parts = shamir_split(secret, 3, 2)
    bad = bytearray(parts[1])
    bad[5] ^= 0x40
    with pytest.raises(ShamirError, match='checksum mismatch'):
        shamir_join([parts[0], bytes(bad)])


def test_duplicate_index_fails():
    secret = os.urandom(32)
    parts = shamir_split(secret, 3, 2)
    with pytest.raises(ShamirError, match='duplicate share index'):
        shamir_join([parts[0], parts[0]])


def test_inconsistent_lengths_fail():
    secret = os.urandom(32)
    parts = shamir_split(secret, 3, 2)
    with pytest.raises(ShamirError, match='inconsistent length'):
        shamir_join([parts[0], parts[1][:-1]])


def test_invalid_shares_fail():
    with pytest.raises(ShamirError, match='index 0'):
        shamir_join([b'\x00' + os.urandom(40)])
    with pytest.raises(ShamirError, match='not enough shares'):
        shamir_join([])


def test_invalid_split_parameters():
    secret = os.urandom(32)
    with pytest.raises(ShamirError, match='empty secret'):
        shamir_split(b'', 3, 2)
    for shares, threshold in ((3, 1), (3, 4), (0, 0), (256, 255)):
        with pytest.raises(ShamirError, match='invalid split'):
            shamir_split(secret, shares, threshold)


def test_split_is_the_expected_polynomial():
    """share[0] evaluates c0 + c1*x : check it against a manual GF(2^8) eval"""
    from pycoffer.shamir import _mul
    secret = bytes(range(32))
    coeffs = [bytes.fromhex('ab' * (32 + DIGEST_SIZE))]
    parts = shamir_split(secret, 3, 2, rng=lambda size: coeffs[0])
    payload = secret + hashlib.sha256(secret).digest()[:DIGEST_SIZE]
    for index, part in ((1, parts[0]), (2, parts[1])):
        for k, byte in enumerate(payload):
            assert part[1 + k] == byte ^ _mul(coeffs[0][k], index)
    assert shamir_join(parts) == secret


def test_share_paper_format_roundtrip():
    parts = shamir_split(os.urandom(32), 3, 2)
    text = encode_share(parts[1], 3, 2)
    assert '# pycoffer shamir share 2/3 (threshold 2)' in text
    assert 'rebuild : pycoffer survival join' in text
    assert decode_share(text) == parts[1]
    assert decode_share(text + '# trailing comment\n') == parts[1]
    with pytest.raises(ShamirError, match='not a hex share'):
        decode_share('# only comments\n')
    with pytest.raises(ShamirError, match='not a hex share'):
        decode_share('not a share\n')


def test_cli_split_join_roundtrip(tmp_path):
    key = os.urandom(32).hex()
    dest = tmp_path / 'shares'
    runner = CliRunner()
    res = runner.invoke(cli, ['split', key, '-n', '3', '-t', '2', '-d', str(dest)])
    assert res.exit_code == 0, res.output
    assert sorted(os.listdir(dest)) == [
        'share-1-of-3.txt', 'share-2-of-3.txt', 'share-3-of-3.txt']
    out = tmp_path / 'key.hex'
    res = runner.invoke(cli, ['join', str(dest / 'share-1-of-3.txt'),
        str(dest / 'share-3-of-3.txt'), '-o', str(out)])
    assert res.exit_code == 0, res.output
    assert out.read_text().strip() == key
    assert os.stat(out).st_mode & 0o777 == 0o600


def test_cli_split_invalid_threshold():
    runner = CliRunner()
    res = runner.invoke(cli, ['split', os.urandom(32).hex(),
        '-n', '2', '-t', '3', '-d', 'shares'])
    assert res.exit_code != 0
    assert 'invalid split' in res.output


def test_cli_split_bad_key():
    runner = CliRunner()
    res = runner.invoke(cli, ['split', 'zzz', '-d', 'shares'])
    assert res.exit_code != 0
    assert 'not a hex key' in res.output


def test_cli_join_needs_enough_shares(tmp_path):
    dest = tmp_path / 'shares'
    runner = CliRunner()
    res = runner.invoke(cli, ['split', os.urandom(32).hex(),
        '-n', '3', '-t', '2', '-d', str(dest)])
    assert res.exit_code == 0, res.output
    res = runner.invoke(cli, ['join', str(dest / 'share-1-of-3.txt'),
        '-o', str(tmp_path / 'key.hex')])
    assert res.exit_code != 0
    assert 'not enough shares' in res.output
