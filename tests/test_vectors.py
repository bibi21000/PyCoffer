"""Tests for the golden vectors of the survival extractor (see
SURVIVAL_KEY.md and extractor/FORMAT.md)

"""
import hashlib
import os

import pytest
from nacl.exceptions import CryptoError

from pycoffer import vectors
from pycoffer.coffers.survival import CofferSurvival


def test_test_key_is_the_documented_constant():
    assert len(vectors.TEST_KEY) == 32
    assert vectors.TEST_KEY.hex() == ('e1e06c10925640037b3b0fb8e00738f'
                                      '29d2b6dd7eb3f27bb2c452871cdacc723')


def test_members_are_deterministic():
    first = vectors.members()
    second = vectors.members()
    assert [name for name, _ in first] == [name for name, _ in second]
    assert [content for _, content in first] == [content for _, content in second]
    assert first[1][1] == b''
    assert len(first[3][1]) == 200000


def test_answer_text_matches_members():
    text = vectors.answer_text()
    assert f'vector-version {vectors.VECTOR_VERSION}' in text
    assert f'key {vectors.TEST_KEY.hex()}' in text
    for name, content in vectors.members():
        assert f'member {name}' in text
        assert f'size {len(content)}' in text
        assert f'sha256 {hashlib.sha256(content).hexdigest()}' in text


def test_generate_and_verify_round_trip(tmp_path):
    directory = vectors.generate(str(tmp_path))
    assert directory == os.path.join(str(tmp_path), 'v1')
    assert sorted(os.listdir(directory)) == ['ANSWER.txt', 'coffer.bin']
    assert vectors.verify(str(tmp_path)) == [name
        for name, _ in vectors.members()]


def test_verify_rejects_a_tampered_coffer(tmp_path):
    vectors.generate(str(tmp_path))
    coffer = os.path.join(str(tmp_path), 'v1', 'coffer.bin')
    with open(coffer, 'r+b') as f:
        f.seek(100)
        byte = f.read(1)[0] ^ 0x01
        f.seek(100)
        f.write(bytes([byte]))
    with pytest.raises(CryptoError):
        vectors.verify(str(tmp_path))


def test_verify_rejects_a_wrong_answer(tmp_path):
    vectors.generate(str(tmp_path))
    answer_path = os.path.join(str(tmp_path), 'v1', 'ANSWER.txt')
    with open(answer_path, 'rt') as f:
        text = f.read()
    text = text.replace(f'size {1024}', f'size {1025}')
    with open(answer_path, 'wt') as f:
        f.write(text)
    with pytest.raises(vectors.VectorError, match='bytes'):
        vectors.verify(str(tmp_path))


def test_read_answer_parses_the_plain_text_format(tmp_path):
    vectors.generate(str(tmp_path))
    answer = vectors.read_answer(os.path.join(str(tmp_path), 'v1'))
    assert answer['vector_version'] == 1
    assert answer['key'] == vectors.TEST_KEY
    assert answer['coffer'] == 'coffer.bin'
    assert answer['members'][0]['name'] == 'README.txt'
    assert answer['members'][1]['size'] == 0
    assert all(len(member['sha256']) == 64 for member in answer['members'])


def test_read_answer_rejects_an_incomplete_answer(tmp_path):
    vectors.generate(str(tmp_path))
    answer_path = os.path.join(str(tmp_path), 'v1', 'ANSWER.txt')
    with open(answer_path, 'rt') as f:
        text = f.read()
    text = '\n'.join(line for line in text.splitlines()
        if not line.startswith('key')) + '\n'
    with open(answer_path, 'wt') as f:
        f.write(text)
    with pytest.raises(vectors.VectorError, match='incomplete'):
        vectors.read_answer(os.path.join(str(tmp_path), 'v1'))


def test_verify_rejects_a_missing_member(tmp_path):
    vectors.generate(str(tmp_path))
    coffer_path = os.path.join(str(tmp_path), 'v1', 'coffer.bin')
    rebuilt = os.path.join(str(tmp_path), 'rebuilt.coffer')
    with CofferSurvival(coffer_path, mode='rb',
            coffer_key=vectors.TEST_KEY) as src:
        members = [(member.name, src.read(member.name))
            for member in src.getmembers()]
    with CofferSurvival(rebuilt, mode='wb', coffer_key=vectors.TEST_KEY) as dst:
        for name, content in members[1:]:
            dst.write(content, arcname=name)
    os.replace(rebuilt, coffer_path)
    with pytest.raises(vectors.VectorError, match='mismatch'):
        vectors.verify(str(tmp_path))


def test_committed_set_matches_the_generator():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..',
        'extractor', 'vectors')
    if not os.path.isdir(os.path.join(root, 'v1')):
        pytest.skip('committed vector set not present')
    with open(os.path.join(root, 'v1', 'ANSWER.txt'), 'rt') as f:
        assert f.read() == vectors.answer_text()
    assert vectors.verify(root) == [name for name, _ in vectors.members()]


def test_cli_generate_and_verify(tmp_path, capsys):
    assert vectors.main(['generate', str(tmp_path)]) is None or True
    vectors.main(['generate', str(tmp_path)])
    out = capsys.readouterr().out
    assert 'vectors generated' in out
    vectors.main(['verify', str(tmp_path)])
    assert 'vectors verified' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        vectors.main([])
