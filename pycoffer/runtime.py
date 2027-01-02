"""The layer 2 of the survival key : portable CPython runtimes and the thin
``pycoffer.pyz`` (see SURVIVAL_KEY.md D1 and D2).

The key carries, next to the layer 3 extractor :

- one ``runtime-<os>/`` directory per supported OS (and
  ``runtime-<os>-<machine>/`` for the non default machines) : a portable
  CPython (from the python-build-standalone project, astral-sh) with the
  native wheels installed inside (PyNaCl, zstandard, ...). The runtimes
  are downloaded and prepared **at key build time**, on a connected
  machine.
- one ``pycoffer.pyz`` : a thin zipapp (PEP 441) holding the pure Python
  code of pycoffer only. One single file for every OS, checksummable on
  paper, run by any of the embedded runtimes :

      runtime-linux/bin/python3 pycoffer.pyz --help

The native dependencies never live in the zipapp : they live with the
runtime which knows how to load them.

The runtimes are large, OS specific and hard to audit line by line : the
``pyz`` is the opposite (small, auditable, portable). The layer 3
extractor remains the only guarantee which survives a world without
Python at all.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile

PBS_RELEASE = '20261211'
"""The python-build-standalone release used by default (pinned for
reproducibility : change it explicitly to move the runtimes)."""

PBS_URL = 'https://api.github.com/repos/astral-sh/python-build-standalone'
PBS_DOWNLOAD_URL = 'https://github.com/astral-sh/python-build-standalone/releases/download'

PYZ_NAME = 'pycoffer.pyz'
PYZ_MAIN = 'from pycoffer.main import cli\ncli()\n'

RUNTIMES = {
    'linux': {
        'assets': {
            'x86_64': 'x86_64-unknown-linux-gnu',
            'aarch64': 'aarch64-unknown-linux-gnu',
        },
        'default_machine': 'x86_64',
        'python': ('bin', 'python3'),
    },
    'windows': {
        'assets': {
            'x86_64': 'x86_64-pc-windows-msvc',
            'aarch64': 'aarch64-pc-windows-msvc',
        },
        'default_machine': 'x86_64',
        'python': ('python.exe',),
    },
    'macos': {
        'assets': {
            'aarch64': 'aarch64-apple-darwin',
            'x86_64': 'x86_64-apple-darwin',
        },
        'default_machine': 'aarch64',
        'python': ('bin', 'python3'),
    },
}
"""Per platform : the PBS asset of every supported machine, the machine
used by default (the one which keeps the legacy ``runtime-<os>`` name)
and the layout of the interpreter inside the runtime."""

MACHINE_ALIASES = {
    'amd64': 'x86_64',
    'x86_64': 'x86_64',
    'arm64': 'aarch64',
    'aarch64': 'aarch64',
}
"""platform.machine() (host) -> the machine names of RUNTIMES."""


def host_machine():
    """The machine of the host, normalized (x86_64 or aarch64)."""
    raw = platform.machine().lower() or 'unknown'
    return MACHINE_ALIASES.get(raw, raw)


def runtime_dir(platform, machine=None):
    """The directory name of a runtime : ``runtime-<platform>`` for the
    default machine of the platform (the legacy name),
    ``runtime-<platform>-<machine>`` for the others."""
    spec = RUNTIMES[platform]
    machine = machine or spec['default_machine']
    if machine == spec['default_machine']:
        return f'runtime-{platform}'
    return f'runtime-{platform}-{machine}'

HOSTS = {
    'linux': 'linux',
    'win32': 'windows',
    'darwin': 'macos',
}
"""sys.platform of a host -> the runtime it can prepare."""


def host_platform():
    """The runtime platform of the host (linux, windows or macos)."""
    return HOSTS.get(sys.platform, sys.platform)

WHEELS = [
    'cofferfile >= 1.0.1',
    'pyzstd',
    'filelock',
    'click',
    'pyperclip',
    'pyyaml',
    'naclfile >= 1.0.1',
    'aesfile >= 1.0.0',
]
"""Installed in every runtime : the core dependencies and the cli extras
of pyproject.toml. The native wheels (PyNaCl, zstandard, ...) come with
them."""


LINUX_MANYLINUX = (2, 17)
"""The newest glibc a wheel of a linux runtime may require (the floor of
python-build-standalone). Without this cap pip picks the wheels matching
the glibc of the build host, and the key fails on older systems."""

_MANYLINUX_CAP = '''def manylinux_compatible(tag_major, tag_minor, tag_arch):
    return (tag_major, tag_minor) <= {}
'''


class RuntimeError_(Exception):
    """The runtimes or the pyz can't be built."""


ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
"""The fixed timestamp written in the zip entries : the pyz must be
reproducible byte for byte (same sources -> same sha256, SURVIVAL_KEY.md
D8). Set SOURCE_DATE_EPOCH to derive it from a build date instead."""


def _zip_date():
    """The zip date_time tuple (honours SOURCE_DATE_EPOCH, clamped to
    the smallest date the zip format can hold)."""
    epoch = os.environ.get('SOURCE_DATE_EPOCH')
    if epoch is None:
        return ZIP_EPOCH
    try:
        moment = datetime.datetime.fromtimestamp(
            int(epoch), datetime.UTC)
    except (ValueError, OverflowError, OSError):
        return ZIP_EPOCH
    return (max(moment.year, 1980), max(moment.month, 1),
        max(moment.day, 1), moment.hour, moment.minute, moment.second)


def make_pyz(dest=None):
    """Build the thin ``pycoffer.pyz`` zipapp from the installed pycoffer.

    Works from the sources, an editable install or a wheel : the pure
    Python files of the pycoffer package are zipped with a ``__main__``
    which runs the pycoffer CLI. The ``pycoffer-<version>.dist-info`` of
    the installation is zipped too : without it, the plugin commands and
    the coffer types (they are entry points) would not exist inside the
    zipapp. Returns the path of the archive.

    :param dest: the directory which receives the archive (default : the
        current directory).

    The entries are written with a fixed timestamp (``ZIP_EPOCH``, or
    ``SOURCE_DATE_EPOCH`` when set) and fixed permissions : the archive
    is reproducible byte for byte from the same sources (D8).
    """
    from importlib.metadata import distribution

    import pycoffer
    if dest is None:
        dest = os.getcwd()
    target = os.path.join(dest, PYZ_NAME)
    src = os.path.dirname(os.path.abspath(pycoffer.__file__))
    with tempfile.TemporaryDirectory(prefix='pycoffer-pyz-') as tmp:
        root = os.path.join(tmp, 'app')
        os.makedirs(root)
        shutil.copytree(src, os.path.join(root, 'pycoffer'),
            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        with open(os.path.join(root, '__main__.py'), 'wt',
                encoding='utf-8') as f:
            f.write(PYZ_MAIN)
        dist = distribution('pycoffer')._path
        if not os.path.isdir(dist):
            raise RuntimeError_(
                'cannot find the pycoffer dist-info : the zipapp needs it '
                'for its entry points (plugins and coffer types)')
        shutil.copytree(dist, os.path.join(root, os.path.basename(dist)))
        if os.path.exists(target):
            os.remove(target)
        date = _zip_date()
        with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED) as zf:
            for base, dirs, files in os.walk(root):
                dirs.sort()
                for fname in sorted(files):
                    path = os.path.join(base, fname)
                    arcname = os.path.relpath(path, root).replace(os.sep, '/')
                    info = zipfile.ZipInfo(arcname, date_time=date)
                    info.create_system = 0
                    info.external_attr = 0
                    info.compress_type = zipfile.ZIP_DEFLATED
                    with open(path, 'rb') as f:
                        zf.writestr(info, f.read())
    return target


def _github_request(url, timeout):
    """Open an api.github.com request, authenticated when possible.

    A valid ``GITHUB_TOKEN``/``GH_TOKEN`` environment (CI) raises the api
    rate limit from 60/hour (per shared IP) to 1000/hour. A rejected
    token (401) falls back to the anonymous request instead of failing."""
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    if not token:
        return urllib.request.urlopen(url, timeout=timeout)
    request = urllib.request.Request(url,
        headers={'Authorization': f'Bearer {token}',
            'X-GitHub-Api-Version': '2022-11-28'})
    try:
        return urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise
        return urllib.request.urlopen(url, timeout=timeout)


def resolve_asset(platform, release=None, python_version='3.12',
        machine=None):
    """The name of the install_only_stripped asset of a PBS release.

    Picks the most recent **stable** CPython of ``python_version`` for the
    platform and its machine (default : the default machine of the
    platform ; pre-releases a/b/rc are ignored)."""
    spec = RUNTIMES[platform]
    machine = machine or spec['default_machine']
    asset = spec['assets'].get(machine)
    if asset is None:
        raise RuntimeError_(
            f'no runtime machine {machine} for {platform} : available : '
            f'{", ".join(sorted(spec["assets"]))}')
    release = release or PBS_RELEASE
    url = f'{PBS_URL}/releases/tags/{release}'
    with _github_request(url, 60) as f:
        assets = json.load(f).get('assets', [])
    stable = re.compile(
        rf'^cpython-{re.escape(python_version)}\.\d+\+'
        rf'.*-{re.escape(asset)}-install_only_stripped\.tar\.gz$')
    # A stable version is only digits and dots : the letters of a
    # pre-release (3.12.0rc1) are refused. Substring matching is not an
    # option : 'rc' is inside 'aarch64' and would refuse every macos
    # asset.
    wanted = [a['name'] for a in assets if stable.match(a['name'])]
    if not wanted:
        raise RuntimeError_(
            f'no cpython {python_version} runtime for {platform} '
            f'({machine}) in the release {release}')
    return max(wanted)


def make_runtime(platform, dest, release=None, python_version='3.12',
        wheels=None, machine=None):
    """Download a portable CPython and prepare the runtime directory.

    Downloads the ``install_only_stripped`` archive of the pinned
    python-build-standalone release, installs the native wheels inside
    with its own pip, and writes a provenance file (``RUNTIME.txt``).
    Needs a network connection : the key itself stays offline.

    The runtime of a platform must be prepared **on this platform** : the
    downloaded interpreter and its pip cannot run on another host. It
    must also be prepared for the machine of the host : an interpreter of
    another machine cannot run either (default : the machine of this
    host). The runtime of the default machine of the platform goes to
    ``runtime-<platform>``, the others to ``runtime-<platform>-<machine>``.

    :returns: the path of the runtime directory."""
    host = host_platform()
    if host != platform:
        raise RuntimeError_(
            f'the runtime-{platform} must be prepared on {platform} '
            f'(this host is {host}) : its interpreter and its pip '
            'cannot run here')
    machine = machine or host_machine()
    if machine != host_machine():
        raise RuntimeError_(
            f'the runtime-{platform} for {machine} must be prepared on a '
            f'{machine} host (this host is {host_machine()}) : its '
            'interpreter and its pip cannot run here')
    spec = RUNTIMES[platform]
    release = release or PBS_RELEASE
    asset = resolve_asset(platform, release=release,
        python_version=python_version, machine=machine)
    url = f'{PBS_DOWNLOAD_URL}/{release}/{asset}'
    wheels = WHEELS if wheels is None else list(wheels)
    runtime = os.path.join(dest, runtime_dir(platform, machine))
    with tempfile.TemporaryDirectory(prefix='pycoffer-runtime-') as tmp:
        archive = os.path.join(tmp, asset)
        with urllib.request.urlopen(url, timeout=600) as resp, \
                open(archive, 'wb') as f:
            shutil.copyfileobj(resp, f)
        with tarfile.open(archive) as tf:
            try:
                tf.extractall(tmp, filter='data')
            except TypeError:
                tf.extractall(tmp)
        extracted = os.path.join(tmp, 'python')
        if not os.path.isdir(extracted):
            raise RuntimeError_(f'unexpected runtime layout in {asset}')
        if os.path.exists(runtime):
            raise RuntimeError_(f'{runtime} already exists : remove it first')
        shutil.move(extracted, runtime)
    python = os.path.join(runtime, *spec['python'])
    with tempfile.TemporaryDirectory(prefix='pycoffer-manylinux-') as cap:
        env = dict(os.environ, PYTHONNOUSERSITE='1')
        if platform == 'linux':
            # pip asks the _manylinux module which wheel tags it accepts (PEP 600)
            with open(os.path.join(cap, '_manylinux.py'), 'wt',
                    encoding='utf-8') as f:
                f.write(_MANYLINUX_CAP.format(LINUX_MANYLINUX))
            env['PYTHONPATH'] = cap
        for cmd in ([python, '-m', 'pip', 'install', '--upgrade', 'pip'],
                [python, '-m', 'pip', 'install'] + wheels,
                [python, '-s', '-c',
                 ('import cofferfile, pyzstd, filelock, click, yaml, '
                  'naclfile, aesfile, nacl')]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, errors='replace',
                    timeout=900, check=False, env=env)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError_(
                    f'runtime {platform} preparation failed '
                    f'({type(exc).__name__}: {exc})') from None
            if proc.returncode != 0:
                raise RuntimeError_(
                    f'runtime {platform} preparation failed :\n'
                    + (proc.stderr.strip() or proc.stdout.strip())[-1000:])
    with open(os.path.join(runtime, 'RUNTIME.txt'), 'wt',
            encoding='utf-8') as f:
        now = datetime.datetime.now(datetime.UTC)
        f.write('pycoffer portable runtime (layer 2, SURVIVAL_KEY.md D1)\n')
        f.write(f'platform : {platform}\n')
        f.write(f'machine : {machine}\n')
        f.write(f'release : python-build-standalone {release}\n')
        f.write(f'asset : {asset}\n')
        f.write(f'built : {now.strftime("%Y-%m-%d %H:%M:%S UTC")}\n')
        f.write(f'python : {sys.version.split()[0]} host, '
            f'{python_version} target\n')
        f.write('wheels :\n')
        f.writelines(f'- {wheel}\n' for wheel in wheels)
        f.write(f'usage : <this runtime>{os.sep}{os.sep.join(spec["python"])} '
            '-s -B pycoffer.pyz ...\n')
        f.write('        (-s : never load the site-packages of the host, the\n'
                '        runtime must stay self-contained ; -B : never write\n'
                '        bytecode, the key must stay pristine)\n')
    return runtime
