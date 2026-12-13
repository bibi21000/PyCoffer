"""Tests for the layer 2 builder : pycoffer.pyz and the runtimes (D1)

"""
import contextlib
import io
import json
import os
import subprocess
import sys
import zipfile

import pytest

from pycoffer.runtime import (
    RUNTIMES,
    host_machine,
    host_platform,
    make_pyz,
    resolve_asset,
    runtime_dir,
)


def test_make_pyz_runs(tmp_path):
    pyz = make_pyz(str(tmp_path))
    assert os.path.isfile(pyz)
    names = zipfile.ZipFile(pyz).namelist()
    assert 'pycoffer/config.py' in names
    assert '__main__.py' in names
    assert not any('__pycache__' in name for name in names)
    proc = subprocess.run([sys.executable, pyz, '--help'],
        capture_output=True, text=True, timeout=300, check=False)
    assert proc.returncode == 0, proc.stderr
    assert 'Usage' in proc.stdout or 'Usage' in proc.stderr


def test_make_pyz_overwrites(tmp_path):
    first = make_pyz(str(tmp_path))
    second = make_pyz(str(tmp_path))
    assert first == second
    assert os.path.isfile(second)


def test_make_pyz_carries_its_entry_points(tmp_path):
    """The plugin commands (entry points) must exist inside the zipapp,
    even without any installed pycoffer around (the dist-info is zipped).
    The wheels themselves live in the runtimes (see make_runtime)."""
    pyz = make_pyz(str(tmp_path))
    proc = subprocess.run([sys.executable, '-B', pyz, '--help'],
        capture_output=True, text=True, timeout=300, check=False)
    assert proc.returncode == 0, proc.stderr
    assert 'drill' in proc.stdout + proc.stderr


def test_runtimes_spec_covers_the_three_os():
    assert sorted(RUNTIMES) == ['linux', 'macos', 'windows']
    assert RUNTIMES['windows']['python'] == ('python.exe',)
    assert RUNTIMES['macos']['python'] == ('bin', 'python3')
    for spec in RUNTIMES.values():
        assert sorted(spec['assets']) == ['aarch64', 'x86_64']
        assert spec['default_machine'] in spec['assets']
        assert spec['python'][-1].startswith('python')


def test_host_platform_matches_the_runtime_keys():
    assert host_platform() in RUNTIMES


def test_host_machine_is_normalized():
    """AMD64 (Windows) and arm64 (macOS) map to the machine names of
    RUNTIMES."""
    import platform
    assert host_machine() in ('x86_64', 'aarch64', 'unknown')
    assert platform.machine().lower() in ('amd64', 'x86_64', 'arm64',
        'aarch64', 'unknown') or host_machine() == platform.machine().lower()


def test_host_machine_aliases(monkeypatch):
    from pycoffer import runtime
    for raw, wanted in (('AMD64', 'x86_64'), ('x86_64', 'x86_64'),
            ('arm64', 'aarch64'), ('aarch64', 'aarch64')):
        monkeypatch.setattr(runtime.platform, 'machine', lambda r=raw: r)
        assert host_machine() == wanted


def test_runtime_dir_names():
    """The default machine keeps the legacy name, the others get the
    machine suffix (survival build copies every runtime-* directory)."""
    assert runtime_dir('linux') == 'runtime-linux'
    assert runtime_dir('macos') == 'runtime-macos'
    assert runtime_dir('windows') == 'runtime-windows'
    assert runtime_dir('linux', 'aarch64') == 'runtime-linux-aarch64'
    assert runtime_dir('windows', 'aarch64') == 'runtime-windows-aarch64'
    assert runtime_dir('macos', 'x86_64') == 'runtime-macos-x86_64'


def test_resolve_asset_refuses_prereleases_even_on_aarch64():
    """'rc' is a substring of 'aarch64' : the filter must be a real
    version check, not a substring one (regression D1)."""
    from pycoffer import runtime
    from pycoffer.runtime import RuntimeError_ as R_err
    assets = {'assets': [
        {'name': 'cpython-3.12.0rc1+20261211-aarch64-apple-darwin-'
            'install_only_stripped.tar.gz'},
        {'name': 'cpython-3.12.0b4+20261211-aarch64-apple-darwin-'
            'install_only_stripped.tar.gz'},
        {'name': 'cpython-3.12.15+20261211-aarch64-apple-darwin-'
            'install_only.tar.gz'},
        {'name': 'cpython-3.12.16+20261211-aarch64-apple-darwin-'
            'install_only_stripped.tar.gz'},
    ]}

    @contextlib.contextmanager
    def fake_urlopen(url, timeout=60):
        yield io.StringIO(json.dumps(assets))

    original = runtime.urllib.request.urlopen
    runtime.urllib.request.urlopen = fake_urlopen
    try:
        assert resolve_asset('macos') == (
            'cpython-3.12.16+20261211-aarch64-apple-darwin-'
            'install_only_stripped.tar.gz')
        assets['assets'] = [
            {'name': 'cpython-3.12.1a1+20261211-aarch64-apple-darwin-'
                'install_only_stripped.tar.gz'}]
        with pytest.raises(R_err, match='no cpython 3.12 runtime for macos'):
            resolve_asset('macos')
    finally:
        runtime.urllib.request.urlopen = original


def test_resolve_asset_windows_and_macos():
    assert 'x86_64-pc-windows-msvc' in resolve_asset('windows')
    assert 'aarch64-apple-darwin' in resolve_asset('macos')
    for platform in ('windows', 'macos'):
        assert 'install_only_stripped' in resolve_asset(platform)


def test_resolve_asset_every_platform_machine():
    """Every platform/machine combo of RUNTIMES resolves in the pinned
    release (kept in sync by the runtime.yml assets job)."""
    for platform_, spec in sorted(RUNTIMES.items()):
        for machine, asset in sorted(spec['assets'].items()):
            name = resolve_asset(platform_, machine=machine)
            assert asset in name, name
            assert 'install_only_stripped' in name


def test_resolve_asset_unknown_machine():
    from pycoffer.runtime import RuntimeError_
    with pytest.raises(RuntimeError_,
            match='no runtime machine riscv64 for linux'):
        resolve_asset('linux', machine='riscv64')


def test_resolve_asset_picks_the_asked_machine():
    """The asset of the asked machine only : the other machines of the
    same release must not be picked (mocked, no network)."""
    from pycoffer import runtime
    assets = {'assets': [
        {'name': 'cpython-3.12.16+20261211-aarch64-pc-windows-msvc-'
            'install_only_stripped.tar.gz'},
        {'name': 'cpython-3.12.16+20261211-x86_64-pc-windows-msvc-'
            'install_only_stripped.tar.gz'},
        {'name': 'cpython-3.13.2+20261211-aarch64-pc-windows-msvc-'
            'install_only_stripped.tar.gz'},
    ]}

    @contextlib.contextmanager
    def fake_github_request(url, timeout):
        yield io.StringIO(json.dumps(assets))

    original = runtime._github_request
    runtime._github_request = fake_github_request
    try:
        assert resolve_asset('windows', machine='aarch64') == (
            'cpython-3.12.16+20261211-aarch64-pc-windows-msvc-'
            'install_only_stripped.tar.gz')
        assert resolve_asset('windows', machine='x86_64') == (
            'cpython-3.12.16+20261211-x86_64-pc-windows-msvc-'
            'install_only_stripped.tar.gz')
    finally:
        runtime._github_request = original


def test_resolve_asset_no_asset_for_the_machine():
    """A machine with no stable cpython of the wanted version in the
    release fails with a clear message (mocked, no network)."""
    from pycoffer import runtime
    from pycoffer.runtime import RuntimeError_ as R_err
    assets = {'assets': [
        {'name': 'cpython-3.13.2+20261211-x86_64-pc-windows-msvc-'
            'install_only_stripped.tar.gz'},
    ]}

    @contextlib.contextmanager
    def fake_github_request(url, timeout):
        yield io.StringIO(json.dumps(assets))

    original = runtime._github_request
    runtime._github_request = fake_github_request
    try:
        with pytest.raises(R_err,
                match='no cpython 3.12 runtime for windows \\(aarch64\\)'):
            resolve_asset('windows', machine='aarch64')
    finally:
        runtime._github_request = original


def test_make_runtime_refuses_cross_platform(tmp_path):
    """The interpreter of the target platform cannot run on the host :
    refuse before any download."""
    from pycoffer.runtime import RuntimeError_ as R_err
    from pycoffer.runtime import make_runtime
    for platform in sorted(RUNTIMES):
        if platform == host_platform():
            continue
        with pytest.raises(R_err, match=f'must be prepared on {platform}'):
            make_runtime(platform, str(tmp_path))


def test_make_runtime_refuses_cross_machine(tmp_path):
    """Same platform, another machine : the interpreter of a foreign
    machine cannot run on this host either (refuse before any download)."""
    from pycoffer.runtime import RuntimeError_ as R_err
    from pycoffer.runtime import make_runtime
    platform = host_platform()
    foreign = next(name for name in RUNTIMES[platform]['assets']
        if name != host_machine())
    with pytest.raises(R_err, match=f'must be prepared on a {foreign}'):
        make_runtime(platform, str(tmp_path), machine=foreign)


def test_resolve_asset_prefers_stable_3_12():
    name = resolve_asset('linux', python_version='3.12')
    assert 'cpython-3.12.' in name
    assert 'x86_64-unknown-linux-gnu' in name
    assert 'install_only_stripped' in name
    for tag in ('a1', 'a2', 'b1', 'rc1'):
        assert tag not in name


def test_resolve_asset_unknown_platform_version():
    from pycoffer.runtime import RuntimeError_
    with pytest.raises(RuntimeError_, match='no cpython 3.2 runtime'):
        resolve_asset('linux', python_version='3.2')


@pytest.mark.skipif(os.environ.get('PYCOFFER_TEST_RUNTIME') != '1',
    reason='downloads a full CPython runtime (set PYCOFFER_TEST_RUNTIME=1)')
def test_make_runtime_linux(tmp_path):
    from pycoffer.runtime import make_runtime
    runtime = make_runtime('linux', str(tmp_path))
    python = os.path.join(runtime, *RUNTIMES['linux']['python'])
    proc = subprocess.run([python, '--version'],
        capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 0
    assert 'Python 3.12' in (proc.stdout + proc.stderr)
    with open(os.path.join(runtime, 'RUNTIME.txt')) as f:
        assert 'python-build-standalone' in f.read()


def test_make_pyz_is_reproducible(tmp_path):
    """Same sources -> byte for byte the same archive (D8), whatever the
    mtimes of the files on disk."""
    import hashlib
    first = make_pyz(str(tmp_path))
    with open(first, 'rb') as f:
        digest1 = hashlib.sha256(f.read()).hexdigest()
    os.utime(first, (0, 0))
    second = make_pyz(str(tmp_path))
    with open(second, 'rb') as f:
        digest2 = hashlib.sha256(f.read()).hexdigest()
    assert digest1 == digest2
    with zipfile.ZipFile(second) as zf:
        for info in zf.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.create_system == 0
            assert '\\' not in info.filename


def test_make_pyz_source_date_epoch(tmp_path, monkeypatch):
    from pycoffer.runtime import make_pyz as mk
    monkeypatch.setenv('SOURCE_DATE_EPOCH', '1735689600')
    pyz = mk(str(tmp_path))
    with zipfile.ZipFile(pyz) as zf:
        assert all(i.date_time == (2025, 1, 1, 0, 0, 0) for i in zf.infolist())
    monkeypatch.setenv('SOURCE_DATE_EPOCH', '0')
    pyz = mk(str(tmp_path))
    with zipfile.ZipFile(pyz) as zf:
        assert all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in zf.infolist())
