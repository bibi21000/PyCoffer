"""Boundary tests of the runtime builder, without any network access"""
import contextlib
import datetime
import io
import json
import os
import subprocess
import tarfile
import urllib.error

import pytest

from pycoffer import runtime


def asset(version, triple='x86_64-unknown-linux-gnu'):
    return f'cpython-{version}+20261211-{triple}-install_only_stripped.tar.gz'


def fake_release(monkeypatch, *names):
    @contextlib.contextmanager
    def request(url, timeout):
        yield io.StringIO(json.dumps({'assets': [{'name': n} for n in names]}))
    monkeypatch.setattr(runtime, '_github_request', request)


def test_resolve_asset_empty_release(monkeypatch):
    fake_release(monkeypatch)
    with pytest.raises(runtime.RuntimeError_, match='no cpython'):
        runtime.resolve_asset('linux')


def test_resolve_asset_unknown_machine():
    with pytest.raises(runtime.RuntimeError_, match='no runtime machine'):
        runtime.resolve_asset('linux', machine='riscv64')


@pytest.mark.xfail(strict=True, reason='BUG : max() compares names as text, '
    '3.12.9 is preferred to 3.12.10')
def test_resolve_asset_compares_versions_as_numbers(monkeypatch):
    fake_release(monkeypatch, asset('3.12.9'), asset('3.12.10'))
    assert runtime.resolve_asset('linux') == asset('3.12.10')


@pytest.mark.parametrize('epoch,expected', [
    (None, runtime.ZIP_EPOCH),
    ('abc', runtime.ZIP_EPOCH),
    ('', runtime.ZIP_EPOCH),
    ('9' * 30, runtime.ZIP_EPOCH),
    ('315532800', runtime.ZIP_EPOCH),
    ('315532801', (1980, 1, 1, 0, 0, 1)),
])
def test_zip_date_limits(monkeypatch, epoch, expected):
    monkeypatch.delenv('SOURCE_DATE_EPOCH', raising=False)
    if epoch is not None:
        monkeypatch.setenv('SOURCE_DATE_EPOCH', epoch)
    assert runtime._zip_date() == expected


@pytest.mark.xfail(strict=True, reason='BUG : no upper clamp, the zip format '
    'stops in 2107 and make_pyz fails after that')
def test_zip_date_upper_limit(monkeypatch):
    moment = datetime.datetime(2108, 1, 1, tzinfo=datetime.UTC)
    monkeypatch.setenv('SOURCE_DATE_EPOCH', str(int(moment.timestamp())))
    assert runtime._zip_date()[0] <= 2107


@pytest.mark.parametrize('code,calls', [(401, 2), (403, 1)])
def test_github_request_token_fallback(monkeypatch, code, calls):
    seen = []

    def urlopen(target, timeout):
        seen.append(target)
        if not isinstance(target, str):
            raise urllib.error.HTTPError('u', code, 'no', {}, None)
        return 'anonymous'

    monkeypatch.setenv('GITHUB_TOKEN', 'x')
    monkeypatch.setattr(runtime.urllib.request, 'urlopen', urlopen)
    if code == 401:
        assert runtime._github_request('https://x', 1) == 'anonymous'
    else:
        with pytest.raises(urllib.error.HTTPError):
            runtime._github_request('https://x', 1)
    assert len(seen) == calls


def test_make_runtime_refuses_other_hosts(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, 'host_platform', lambda: 'linux')
    monkeypatch.setattr(runtime, 'host_machine', lambda: 'x86_64')
    with pytest.raises(runtime.RuntimeError_, match='prepared on windows'):
        runtime.make_runtime('windows', tmp_path)
    with pytest.raises(runtime.RuntimeError_, match='aarch64 host'):
        runtime.make_runtime('linux', tmp_path, machine='aarch64')


@pytest.fixture
def offline(monkeypatch):
    """A linux x86_64 host with a fake download and a fake pip"""
    state = {'top': 'python', 'pip': lambda cmd: subprocess.CompletedProcess(cmd, 0, '', ''),
        'commands': []}
    monkeypatch.setattr(runtime, 'host_platform', lambda: 'linux')
    monkeypatch.setattr(runtime, 'host_machine', lambda: 'x86_64')
    monkeypatch.setattr(runtime, 'resolve_asset', lambda *a, **k: asset('3.12.1'))

    def urlopen(url, timeout):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:gz') as tf:
            info = tarfile.TarInfo(f"{state['top']}/bin/python3")
            tf.addfile(info, io.BytesIO())
        data.seek(0)
        return data

    def run(cmd, **kwargs):
        state['commands'].append(cmd)
        return state['pip'](cmd)

    monkeypatch.setattr(runtime.urllib.request, 'urlopen', urlopen)
    monkeypatch.setattr(runtime.subprocess, 'run', run)
    return state


def test_make_runtime_success_then_refuses_to_overwrite(offline, tmp_path):
    path = runtime.make_runtime('linux', str(tmp_path), wheels=['click'])
    assert os.path.basename(path) == 'runtime-linux'
    with open(os.path.join(path, 'RUNTIME.txt'), encoding='utf-8') as f:
        text = f.read()
    assert 'machine : x86_64' in text and '- click\n' in text
    assert len(offline['commands']) == 3
    with pytest.raises(runtime.RuntimeError_, match='already exists'):
        runtime.make_runtime('linux', str(tmp_path))


def test_make_runtime_bad_layout(offline, tmp_path):
    offline['top'] = 'other'
    with pytest.raises(runtime.RuntimeError_, match='unexpected runtime layout'):
        runtime.make_runtime('linux', str(tmp_path))


def _timeout(cmd):
    raise subprocess.TimeoutExpired(cmd, 900)


@pytest.mark.parametrize('pip,message', [
    (lambda cmd: subprocess.CompletedProcess(cmd, 1, '', 'x' * 2000 + 'END'), 'END'),
    (lambda cmd: subprocess.CompletedProcess(cmd, 1, 'on stdout', '  '), 'on stdout'),
    (_timeout, 'TimeoutExpired'),
])
def test_make_runtime_pip_failure(offline, tmp_path, pip, message):
    offline['pip'] = pip
    with pytest.raises(runtime.RuntimeError_, match=message) as error:
        runtime.make_runtime('linux', str(tmp_path))
    assert len(str(error.value)) < 1100
