"""Build and drill the survival USB key (see SURVIVAL_KEY.md)

The survival plugin packages a survival key : it copies the ``survival``
coffers of a configuration, writes the manifest of checksums, the notice and
the profile which built the key, then drills the key. It can be used as a CLI
or as a step of a profile (the one-command build, phase D10).

The keys are never copied on the key : they live on another medium (the rule
of three supports, SURVIVAL_KEY.md part 1.2).

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import glob
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import ClassVar

import click
from cofferfile.decorator import reify

from ..runtime import PYZ_NAME, make_pyz
from . import CliInterface, OtherPlugin, ProfileInterface

log = logging.getLogger(__name__)


class SurvivalError(Exception):
    """The survival key can't be built or drilled."""


class Survival(OtherPlugin, CliInterface, ProfileInterface):
    desc = "Build and drill the survival USB key"
    FAT_TYPES = frozenset(('vfat', 'fat', 'fat16', 'fat32', 'msdos', 'exfat'))
    """The key must sit on one of these filesystems to be readable on
    every OS (Windows, macOS, Linux, live-USBs) without a driver."""
    profile_mode = 'r'
    """The step doesn't change the coffer : it packages it (and can run in
    the read-only mode of the profiles, see SURVIVAL_KEY.md L11)."""
    profile_params: ClassVar[dict] = {
        'target': 'The directory of the survival key to build : a directory, a device (/dev/sdb1), a volume label or "usb" to pick the USB media automatically.',
        'conf': 'The pycoffer configuration file (default : the one of the command).',
        'coffers': 'The list of the survival coffers to copy (default : all the survival coffers of the configuration).',
        'profiles': 'The profiles file to copy on the key (default : none).',
        'extractor': 'The directory of the layer 3 extractor sources (default : the extractor/ directory of the sources tree, see SURVIVAL_KEY.md D2).',
        'runtimes': 'A directory holding the portable runtimes (runtime-<os> dirs, built with pycoffer runtime, default : none, see SURVIVAL_KEY.md D1).',
        'binaries': 'A directory holding the prebuilt static extractor binaries from the release (default : none, convenience only : the sources of the key remain the reference, see SURVIVAL_KEY.md D6).',
        'files': 'Comma separated list of extra files/directories to copy on the key, in files/ (default : none).',
        'build_binaries': 'Build the extractor binaries the host can and put them on the key (default : false, the sources remain the reference).',
        'allow_fs': 'Build even when the target filesystem is not FAT/exFAT (default : false : refuse, the key must be readable on every OS).',
        'drill': 'Run the drill after the build (default : true).',
        'layer3': 'Run the layer 3 proof during the drill : compile the extractor of the key, selftest it and extract through it (default : true, see SURVIVAL_KEY.md D3).',
        'report': 'Write the dated drill report to this file (kept with the keys, never on the key).',
    }
    profile_required = ('target',)

    USB_KEYWORD = 'usb'
    MANIFEST = 'MANIFEST.sha256'
    NOTICE = 'NOTICE.md'
    PAPER_SUFFIX = '.paper.txt'
    BINARIES_DIR = 'binaries'
    CONTRACT_HEADING = '## Reader contract'
    CHECKSUMS_HEADING = '## Checksums (sha256)'
    RESTORE_STEPS = (
        '1. Unplug the network. Boot a healthy offline machine (live-USB).',
        '2. Verify the checksums of the section above (sha256sum -c),',
        '   then MANIFEST.sha256 (sha256sum -c MANIFEST.sha256).',
        '3. Compile the extractor from the sources on the key :',
        '',
        '      cc extractor/*.c -o extractor',
        '',
        '4. Trust no reader before its self-test :',
        '',
        '      ./extractor --selftest extractor/vectors',
        '',
        '5. Extract (KEY : on this sheet\'s medium, 64 hex chars or @keyfile) :',
        '',
        '      ./extractor extract coffers/<name>.coffer DEST KEY',
        '',
        '6. A checksum failure : do not run the artifact (SURVIVAL_KEY.md',
        '   part 4).',
    )
    PROFILE_COPY = 'survival-profile.yml'
    COFFERS_DIR = 'coffers'
    FILES_DIR = 'files'
    EXTRACTOR_DIR = 'extractor'
    EXTRACTOR_FILES = (
        'extractor.c', 'tweetnacl.c', 'tweetnacl.h',
        'zstddeclib.c', 'zstd.h', 'FORMAT.md', 'BUILD.txt',
    )

    def profile_run(self, dry=False, target=None, conf=None, coffers=None,
            profiles=None, extractor=None, runtimes=None, binaries=None,
            files=None, build_binaries=False, allow_fs=False,
            drill=True, layer3=True, report=None):
        """Build (and drill) the survival key (step of a profile)"""
        if dry is True:
            return [f'would build the survival key in {target}']
        return self.build(target, conf=conf, coffers=coffers,
            profiles=profiles, extractor=extractor, runtimes=runtimes,
            binaries=binaries, files=files, build_binaries=build_binaries,
            allow_fs=allow_fs, drill=drill, layer3=layer3, report=report)

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.survival_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    def survival_coffers(self, conf):
        """The survival coffers of a configuration : a list of ``(name, coffer dict)``.

        The returned dicts are augmented with ``coffer_kdf_profile`` : read
        from the raw section, because :meth:`pycoffer.config.Config.coffer`
        keeps only the keys when the auth is ``file``."""
        from pycoffer.config import Config
        if conf is None or not os.path.isfile(conf):
            raise SurvivalError(f'configuration file not found : {conf}')
        confcoff = Config(conf, chkmode=True)
        ret = []
        for section in list(confcoff.parser.keys()):
            try:
                coff = confcoff.coffer(section)
            except (KeyError, ValueError, IndexError):
                continue
            if coff.get('type') == 'survival':
                coff['coffer_kdf_profile'] = confcoff.parser[section].get('coffer_kdf_profile')
                ret.append((section, coff))
        return ret

    @classmethod
    def default_extractor_dir(cls):
        """The layer 3 sources directory of the sources tree, or None.

        Works when pycoffer runs from its sources (or an editable install) :
        the ``extractor/`` directory sits next to the ``pycoffer/`` package.
        A wheel install must pass the directory explicitly (``extractor=``)."""
        import pycoffer
        candidate = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(pycoffer.__file__))), 'extractor')
        if os.path.isfile(os.path.join(candidate, 'extractor.c')):
            return candidate
        return None

    def _copy_extractor(self, src, target):
        """Copy the layer 3 recipe (TEXT ONLY, see SURVIVAL_KEY.md D2)"""
        if not os.path.isfile(os.path.join(src, 'extractor.c')):
            raise SurvivalError(
                f'extractor sources not found in {src} : pass the directory '
                'which holds extractor.c (extractor= ...)')
        dst = os.path.join(target, self.EXTRACTOR_DIR)
        os.makedirs(dst, exist_ok=True)
        count = 0
        for fname in self.EXTRACTOR_FILES:
            path = os.path.join(src, fname)
            if not os.path.isfile(path):
                raise SurvivalError(f'missing extractor file : {path}')
            shutil.copyfile(path, os.path.join(dst, fname))
            count += 1
        vectors = os.path.join(src, 'vectors')
        if not os.path.isdir(vectors):
            raise SurvivalError(f'missing extractor vectors : {vectors}')
        for root, dirs, files in os.walk(vectors):
            dirs.sort()
            rel = os.path.relpath(root, src)
            os.makedirs(os.path.join(dst, rel), exist_ok=True)
            for fname in sorted(files):
                shutil.copyfile(os.path.join(root, fname),
                    os.path.join(dst, rel, fname))
                count += 1
        return count

    @classmethod
    def _filesystem_of(cls, path):
        """The filesystem type holding ``path``, or None when it can't be told.

        Linux : ``/proc/mounts`` (longest mount point holding the path).
        macOS : the output of ``mount``. Windows : ``GetVolumeInformation``
        on the drive of the path."""
        path = os.path.abspath(path)
        if os.name == 'nt':
            try:
                import ctypes
                buf = ctypes.create_unicode_buffer(64)
                drive = os.path.splitdrive(path)[0] + '\\'
                ok = ctypes.windll.kernel32.GetVolumeInformationW(
                    drive, None, 0, None, None, None, buf, 64)
                if not ok:
                    return None
                return (buf.value or '').lower() or None
            except (ImportError, OSError, AttributeError):
                return None
        if os.path.isfile('/proc/mounts'):
            best = None
            with open('/proc/mounts', 'r', encoding='utf-8') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    mnt = parts[1].replace('\\040', ' ').replace('\\011', '\t')
                    if (mnt == path or path.startswith(
                            mnt.rstrip(os.sep) + os.sep)) and (
                            best is None or len(mnt) > len(best[0])):
                        best = (mnt, parts[2])
            return best[1] if best is not None else None
        try:
            proc = subprocess.run(['mount'], capture_output=True, text=True, errors='replace',
                timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        best = None
        for line in proc.stdout.splitlines():
            _, _, tail = line.partition(' on ')
            mnt, _, rest = tail.partition(' (')
            fstype = rest.split(',', 1)[0].strip()
            if not fstype:
                continue
            if (mnt == path or path.startswith(
                    mnt.rstrip(os.sep) + os.sep)) and (
                    best is None or len(mnt) > len(best[0])):
                best = (mnt, fstype)
        return best[1] if best is not None else None

    def _check_fat(self, target, allow_fs):
        """The key must sit on a FAT/exFAT filesystem (readable everywhere).

        Fail-closed : refuse to build on anything else, or when the
        filesystem can't even be determined, unless ``allow_fs`` is True."""
        if allow_fs is True:
            return 'filesystem: not checked (allow_fs)'
        fstype = self._filesystem_of(target)
        if fstype is None:
            raise SurvivalError(
                f'cannot determine the filesystem of {target} : a survival '
                'key must be FAT (or exFAT) to be readable on every OS. '
                'Format the medium, or pass allow_fs=True to build anyway')
        if fstype.lower() not in self.FAT_TYPES:
            raise SurvivalError(
                f'{target} sits on a {fstype} filesystem : a survival key '
                'must be FAT (or exFAT) to be readable on every OS. Format '
                'the medium, or pass allow_fs=True to build anyway')
        return f'filesystem: {fstype} (cross-OS ok)'

    @classmethod
    def resolve_target(cls, target):
        """Resolve ``target`` to the directory where the key must be built.

        Accepts an existing directory (returned as-is), the generic keyword
        ``usb`` (the USB media are scanned, a compatible one is picked, the
        user is asked when several are mounted), a device (``/dev/sdb1`` or
        a short name like ``sdb1``, resolved through the mounted devices) or
        a volume label (resolved through the OS label index). A plain path
        which matches nothing is returned as-is (the directory is created by
        the build, as before). A support name (device or label) which is not
        mounted is an error : building on the wrong medium must not be
        silent.

        :raises SurvivalError: when ``target`` can't be resolved."""
        if not isinstance(target, str) or not target.strip():
            raise SurvivalError('no target given for the survival key')
        name = target.strip()
        if name.lower() == cls.USB_KEYWORD:
            return cls._select_usb_target()
        if os.path.isdir(name):
            return name
        mounted = cls._mount_of(name)
        if mounted is not None:
            return mounted
        if os.name == 'nt':
            if re.fullmatch(r'[A-Za-z]:', name):
                raise SurvivalError(
                    f'device {name!r} is not mounted : plug and mount it, '
                    'or pass its mount point as the target')
            if '\\' not in name and ':' not in name:
                raise SurvivalError(
                    f'no mounted support named {name!r} : pass a directory, '
                    'a device (E:), a volume label or "usb"')
        else:
            if name.startswith('/dev/'):
                raise SurvivalError(
                    f'device {name!r} is not mounted : plug and mount it, '
                    'or pass its mount point as the target')
            if '/' not in name:
                raise SurvivalError(
                    f'no mounted support named {name!r} : pass a directory, '
                    'a device (/dev/sdb1), a volume label or "usb"')
        return name

    @classmethod
    def _mounts(cls):
        """The mounted real block devices, as a list of dicts with the keys
        ``source`` (device), ``mount`` (directory), ``fstype`` and ``label``."""
        if os.name == 'nt':
            return cls._mounts_windows()
        if os.path.isfile('/proc/mounts'):
            return cls._mounts_linux()
        return cls._mounts_darwin()

    @classmethod
    def _mounts_linux(cls):
        mounts = []
        with open('/proc/mounts', 'r', encoding='utf-8') as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                source = parts[0]
                if not source.startswith('/dev/') \
                        or source.startswith('/dev/loop'):
                    continue
                mnt = parts[1].replace('\\040', ' ').replace('\\011', '\t')
                mounts.append({'source': source, 'mount': mnt,
                    'fstype': parts[2], 'label': None})
        return mounts

    @classmethod
    def _mounts_darwin(cls):
        try:
            proc = subprocess.run(['mount'], capture_output=True, text=True, errors='replace',
                timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return []
        if proc.returncode != 0:
            return []
        mounts = []
        for line in proc.stdout.splitlines():
            source, _, tail = line.partition(' on ')
            source = source.strip()
            if not source.startswith('/dev/'):
                continue
            mnt, _, rest = tail.partition(' (')
            fstype = rest.split(',', 1)[0].strip()
            mounts.append({'source': source, 'mount': mnt,
                'fstype': fstype or None, 'label': None})
        return mounts

    @classmethod
    def _mounts_windows(cls):
        try:
            import ctypes
        except ImportError: # pragma: no cover
            return []
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        mounts = []
        for index in range(26):
            if not bitmask & (1 << index):
                continue
            root = chr(ord('A') + index) + ':\\'
            label, fstype = cls._windows_volume(root)
            mounts.append({'source': root, 'mount': root,
                'fstype': fstype, 'label': label})
        return mounts

    @staticmethod
    def _windows_volume(root):
        """The (label, fstype) of a Windows drive, (None, None) on failure"""
        try:
            import ctypes
            name = ctypes.create_unicode_buffer(256)
            fsbuf = ctypes.create_unicode_buffer(64)
            ok = ctypes.windll.kernel32.GetVolumeInformationW(
                os.path.join(root, ''), name, 256, None, None, None,
                fsbuf, 64)
            if not ok:
                return None, None
            return (name.value or None), (fsbuf.value or None)
        except (ImportError, OSError, AttributeError):
            return None, None

    @classmethod
    def _mount_of(cls, target):
        """The mount point of ``target`` when it designates a device (path
        or short name) or a volume label, None otherwise."""
        name = target.strip()
        if os.name == 'nt':
            if re.fullmatch(r'[A-Za-z]:', name):
                for mnt in cls._mounts():
                    if mnt['mount'].upper().rstrip('\\') + '\\' \
                            == name.upper() + '\\':
                        return mnt['mount']
                return None
            for mnt in cls._mounts():
                if mnt.get('label') and mnt['label'].lower() == name.lower():
                    return mnt['mount']
            return None
        mounts = cls._mounts()
        dev = name
        if not dev.startswith('/dev/') and '/' not in dev:
            dev = '/dev/' + dev
        if dev.startswith('/dev/'):
            for mnt in mounts:
                if mnt['source'] == dev:
                    return mnt['mount']
            subs = [mnt for mnt in mounts
                if mnt['source'].startswith(dev) and mnt['source'] != dev]
            if len(subs) == 1:
                return subs[0]['mount']
            if subs:
                return cls._choose_mount(subs)
        return cls._mount_of_label(name)

    @classmethod
    def _mount_of_label(cls, name):
        """The mount point of the volume labelled ``name``, None when unknown

        Linux : ``/dev/disk/by-label/<name>``. macOS : ``/Volumes/<name>``."""
        if os.path.isdir(os.path.join('/Volumes', name)):
            return os.path.join('/Volumes', name)
        link = os.path.join('/dev/disk/by-label', name)
        if os.path.exists(link):
            real = os.path.realpath(link)
            for mnt in cls._mounts():
                if mnt['source'] == real:
                    return mnt['mount']
        return None

    @classmethod
    def _usb_targets(cls):
        """The USB/removable media plugged on the host, mounted or not, as a
        list of dicts with the keys ``device``, ``mount`` (None when not
        mounted), ``fstype`` and ``label``."""
        if os.name == 'nt':
            return cls._usb_targets_windows()
        if os.uname().sysname == 'Darwin':
            return cls._usb_targets_darwin()
        return cls._usb_targets_linux()

    @classmethod
    def _usb_targets_linux(cls):
        try:
            proc = subprocess.run(['lsblk', '-J', '-o',
                'NAME,TRAN,RM,FSTYPE,MOUNTPOINT,LABEL'],
                capture_output=True, text=True, errors='replace', timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            proc = None
        data = None
        if proc is not None and proc.returncode == 0:
            try:
                data = json.loads(proc.stdout)
            except ValueError:
                data = None
        if data:
            return cls._lsblk_nodes(data.get('blockdevices') or [])
        return cls._usb_targets_sysfs()

    @classmethod
    def _lsblk_nodes(cls, nodes):
        found = []
        for node in nodes:
            children = node.get('children') or []
            if node.get('name') and (node.get('tran') == 'usb'
                    or str(node.get('rm') or '') == '1'):
                if children:
                    found.extend(cls._lsblk_entry(child) for child in children)
                else:
                    found.append(cls._lsblk_entry(node))
            else:
                found.extend(cls._lsblk_nodes(children))
        return found

    @staticmethod
    def _lsblk_entry(node):
        mount = node.get('mountpoint')
        if isinstance(mount, list):
            mount = mount[0] if mount else None
        return {'device': '/dev/' + node['name'], 'mount': mount or None,
            'fstype': node.get('fstype') or None,
            'label': node.get('label') or None}

    @classmethod
    def _usb_targets_sysfs(cls):
        """Fallback without lsblk : the removable disks of /sys/block"""
        found = []
        for path in sorted(glob.glob('/sys/block/*')):
            try:
                with open(os.path.join(path, 'removable'), 'r',
                        encoding='utf-8') as f:
                    if f.read().strip() != '1':
                        continue
            except OSError:
                continue
            name = os.path.basename(path)
            for mnt in cls._mounts():
                if mnt['source'].startswith('/dev/' + name):
                    found.append({'device': mnt['source'],
                        'mount': mnt['mount'], 'fstype': mnt['fstype'],
                        'label': None})
        return found

    @classmethod
    def _usb_targets_darwin(cls):
        found = []
        if not os.path.isdir('/Volumes'):
            return found
        for name in sorted(os.listdir('/Volumes')):
            mount = os.path.join('/Volumes', name)
            if not os.path.isdir(mount):
                continue
            try:
                proc = subprocess.run(['diskutil', 'info', '-plist', mount],
                    capture_output=True, timeout=60, check=False)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if proc.returncode != 0:
                continue
            info = cls._diskutil_plist(proc.stdout)
            if not info or not (info.get('RemovableMedia')
                    or info.get('Protocol') == 'USB'):
                continue
            found.append({'device': info.get('DeviceNode'),
                'mount': info.get('MountPoint') or mount,
                'fstype': info.get('FilesystemType')
                    or info.get('FilesystemName'),
                'label': info.get('VolumeName') or name})
        return found

    @staticmethod
    def _diskutil_plist(output):
        """The parsed ``diskutil info -plist`` output, None when unreadable"""
        import plistlib
        try:
            info = plistlib.loads(output)
        except (ValueError, plistlib.InvalidFileException) as exc:
            log.debug('diskutil info output unreadable : %s', exc)
            return None
        return info if isinstance(info, dict) else None

    @classmethod
    def _usb_targets_windows(cls):
        try:
            import ctypes
        except ImportError: # pragma: no cover
            return []
        found = []
        for index in range(2, 26):
            root = chr(ord('A') + index) + ':\\'
            if ctypes.windll.kernel32.GetDriveTypeW(root) != 2:
                continue
            label, fstype = cls._windows_volume(root)
            found.append({'device': root, 'mount': root,
                'fstype': fstype, 'label': label})
        return found

    @classmethod
    def _select_usb_target(cls):
        """The mount point of the USB media to use for the key.

        Only the mounted media with a FAT/exFAT filesystem are compatible.
        Fails when no media is plugged, none is mounted or none is FAT ;
        asks the user when several are compatible."""
        media = cls._usb_targets()
        mounted = [item for item in media if item.get('mount')]
        if not media or not mounted:
            hint = ''
            unmounted = len(media) - len(mounted)
            if unmounted:
                hint = (f' ({unmounted} USB media found but not mounted)')
            raise SurvivalError(
                'no mounted USB media found for the survival key' + hint
                + ' : plug the key, mount it, or pass an explicit target')
        compatible = [item for item in mounted if item.get('fstype')
            and item['fstype'].lower() in cls.FAT_TYPES]
        if not compatible:
            detail = ', '.join(
                f"{item['mount']} ({item.get('fstype') or 'unknown fs'})"
                for item in mounted)
            raise SurvivalError(
                'no compatible USB media : ' + detail + '. A survival key '
                'must be FAT (or exFAT) to be readable on every OS : format '
                'the medium, or pass an explicit target')
        if len(compatible) == 1:
            return compatible[0]['mount']
        return cls._choose_mount(compatible)

    @staticmethod
    def _choose_mount(candidates):
        """Ask the user which mounted medium holds the key"""
        click.echo('Several compatible media are mounted :')
        for index, item in enumerate(candidates, 1):
            label = f" [{item['label']}]" if item.get('label') else ''
            click.echo(f"  {index}. {item['mount']}{label} "
                f"({item.get('fstype') or 'unknown fs'}, "
                f"{item.get('device') or item.get('source')})")
        index = click.prompt('Which one holds the survival key',
            type=click.IntRange(1, len(candidates)))
        return candidates[index - 1]['mount']

    @classmethod
    def _build_one_binary(cls, src, out, cc, extra=()):
        """Compile the extractor with ``cc`` (None on failure)"""
        sources = sorted(glob.glob(os.path.join(src, '*.c')))
        try:
            proc = subprocess.run([cc, '-O2', *extra, '-o', out, *sources],
                capture_output=True, text=True, errors='replace', timeout=600, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return proc if proc.returncode == 0 else None

    def _build_binaries(self, src_extractor, target, lines):
        """Build the extractor binaries the host can, selftest them, ship them.

        For the tomorrow-OS-reinstall scenario (SURVIVAL_KEY.md D6) : when
        a C compiler is available today, the key carries a ready-to-run
        binary in addition to the sources. Only a binary that passes its
        self-test against the golden vectors of the key is shipped
        (fail-closed) : cross-compiled binaries which can't be run here
        are left to the release pipeline (binaries.yml)."""
        import platform
        dst = os.path.join(target, self.BINARIES_DIR)
        os.makedirs(dst, exist_ok=True)
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if cc is None:
            lines.append(f'{self.BINARIES_DIR}: skipped (no C compiler found)')
            return
        system = platform.system().lower() or 'unknown'
        machine = platform.machine().lower() or 'unknown'
        name = f'extractor-{system}-{machine}'
        if system == 'windows':
            name += '.exe'
        vectors = os.path.join(src_extractor, 'vectors')
        with tempfile.TemporaryDirectory(prefix='survival-binaries-') as tmp:
            out = os.path.join(tmp, name)
            proc = self._build_one_binary(src_extractor, out, cc, ('-static',))
            if proc is None:
                proc = self._build_one_binary(src_extractor, out, cc)
            if proc is None:
                lines.append(f'{self.BINARIES_DIR}: skipped (compile failed)')
                return
            try:
                check = subprocess.run([out, '--selftest', vectors],
                    capture_output=True, text=True, errors='replace', timeout=300, check=False)
                ok = check.returncode == 0
                detail = '' if ok else (check.stderr.strip().splitlines()
                    or ['unknown error'])[-1]
            except (OSError, subprocess.TimeoutExpired) as exc:
                ok = False
                detail = f'{type(exc).__name__}: {exc}'
            if not ok:
                raise SurvivalError(
                    f'{self.BINARIES_DIR}: the freshly built {name} failed '
                    f'its self-test ({detail[:200]}) : not shipped')
            shutil.copy2(out, os.path.join(dst, name))
            os.chmod(os.path.join(dst, name), 0o755)
        lines.append(f'{self.BINARIES_DIR}: built {name} (selftest ok, {cc})')

    def _copy_files(self, files, target):
        """Copy the extra files of the profile on the key, in ``files/``

        (the documents, notes, checksums... a profile pins next to the
        coffers). Directories are copied recursively."""
        dst_root = os.path.join(target, self.FILES_DIR)
        os.makedirs(dst_root, exist_ok=True)
        count = 0
        for item in files:
            item = os.path.abspath(item.rstrip(os.sep))
            if not os.path.exists(item):
                raise SurvivalError(f'file not found : {item}')
            dst = os.path.join(dst_root, os.path.basename(item))
            if os.path.isdir(item):
                if os.path.isdir(dst):
                    shutil.rmtree(dst)
                shutil.copytree(item, dst)
                for _, _, fnames in os.walk(dst):
                    count += len(fnames)
            else:
                shutil.copyfile(item, dst)
                count += 1
        return count

    @classmethod
    def _coffer_formats(cls, path):
        """The chunk formats of a coffer, read WITHOUT the key (None when
        the file can't be fingerprinted)"""
        try:
            import cofferfile
            _, formats, _ = cofferfile.read_format_info(path)
            return sorted(formats)
        except (ValueError, OSError):
            return None

    def _migrate_coffer(self, src, dst, coff):
        """Convert a coffer to the current format, when the tooling exists.

        Returns the path of the converted coffer, or None. The hook is
        fail-closed : ``pycoffer migrate`` is not implemented yet (it
        needs the format version in the coffer header, CofferFile
        prerequisite), so old-format coffers are reported, never
        rewritten in place."""
        try:
            from pycoffer.migrate import migrate_coffer
        except ImportError:
            return None
        return migrate_coffer(src, dst, coff)

    def _sync_coffers(self, target, conf, coffers, lines):
        """Copy the survival coffers of the configuration on the key,
        converting them to the pinned survival format when possible.

        Coffers no longer in the configuration are kept (removing data
        from the key silently is not an update)."""
        from pycoffer.coffers.survival import SURVIVAL_CHUNK_FORMAT
        coffers_dir = os.path.join(target, self.COFFERS_DIR)
        os.makedirs(coffers_dir, exist_ok=True)
        found = self.survival_coffers(conf)
        if coffers is not None:
            wanted = list(coffers)
            found = [(name, coff) for name, coff in found if name in wanted]
            missing = sorted(set(wanted) - {name for name, _ in found})
            if missing:
                raise SurvivalError(
                    f'survival coffer(s) not found in the configuration : {missing}')
        described = []
        for name, coff in found:
            src = coff['location']
            if not os.path.isfile(src):
                raise SurvivalError(f'coffer {name!r} not found : {src}')
            dst = os.path.join(coffers_dir, f'{name}.coffer')
            formats = self._coffer_formats(src)
            stale = (formats is not None and formats
                and max(formats) < SURVIVAL_CHUNK_FORMAT)
            copied = False
            if stale:
                lines.append(f'coffer {name}: format {max(formats)} < '
                    f'survival {SURVIVAL_CHUNK_FORMAT}')
                migrated = self._migrate_coffer(src, dst, coff)
                if migrated is not None:
                    src = migrated
                    copied = True
                    lines.append(f'coffer {name}: migrated to format '
                        f'{SURVIVAL_CHUNK_FORMAT}')
                else:
                    lines.append(f'coffer {name}: no migration available '
                        '(kept as is, still readable by this reader)')
            if not copied:
                shutil.copyfile(src, dst)
                lines.append(f'coffer {name}: copied'
                    + (f' (format {max(formats)})' if formats else ''))
            described.append((name, dst, coff.get('coffer_kdf_profile')))
        for fname in sorted(os.listdir(coffers_dir)):
            if not fname.endswith('.coffer'):
                continue
            if fname[:-len('.coffer')] not in {name for name, _ in found}:
                lines.append(f'coffer {fname[:-len(".coffer")]}: not in the '
                    'configuration anymore, kept on the key')
        return described

    def build(self, target, conf=None, coffers=None, profiles=None,
            extractor=None, runtimes=None, binaries=None, files=None,
            build_binaries=False, allow_fs=False, drill=True,
            layer3=True, report=None):
        """Build the survival key in ``target`` (the recipe of SURVIVAL_KEY.md D2).

        Copies the survival coffers of the configuration, the layer 3
        extractor sources with their golden vectors, writes the notice,
        the copy of the profiles file and the manifest of checksums, then
        drills the key (unless ``drill`` is False). The build refuses to
        finish on any missing file or failed drill.

        The key must sit on a FAT (or exFAT) filesystem to be readable on
        every OS : anything else is refused unless ``allow_fs`` is True.
        When ``build_binaries`` is True and the host has a C compiler, a
        ready-to-run extractor binary is built, self-tested and added to
        the key (the OS-reinstall scenario of D6). ``files`` are extra
        files/directories pinned on the key, in ``files/``.

        :param extractor: directory of the layer 3 sources (default : the
            ``extractor/`` directory of the sources tree).
        :param binaries: directory of the prebuilt static extractor
            binaries (default : none, they are a convenience only).
        :returns: the list of the report lines.
        The target is resolved by :meth:`resolve_target` : a directory, a
        device (``/dev/sdb1``), a volume label or the keyword ``usb``.

        :raises SurvivalError: when the key can't be built or doesn't pass
            the drill."""
        lines = []
        target = os.path.abspath(self.resolve_target(target))
        lines.append(f'target: {target}')
        lines.append(self._check_fat(target, allow_fs))
        if not self.survival_coffers(conf):
            raise SurvivalError(
                'no survival coffer in the configuration : nothing to build')
        described = self._sync_coffers(target, conf, coffers, lines)
        if profiles is not None:
            if not os.path.isfile(profiles):
                raise SurvivalError(f'profiles file not found : {profiles}')
            shutil.copyfile(profiles, os.path.join(target, self.PROFILE_COPY))
            lines.append(f'{self.PROFILE_COPY}: copied')
        src_extractor = extractor
        if src_extractor is None:
            src_extractor = self.default_extractor_dir()
        if src_extractor is None:
            raise SurvivalError(
                'extractor sources not found : pass the directory which '
                'holds extractor.c (extractor= ...)')
        count = self._copy_extractor(src_extractor, target)
        lines.append(f'{self.EXTRACTOR_DIR}: copied (layer 3, {count} file(s))')
        make_pyz(target)
        lines.append(f'{PYZ_NAME}: written (layer 2)')
        if runtimes is not None:
            found = sorted(name for name in os.listdir(runtimes)
                if name.startswith('runtime-')
                and os.path.isdir(os.path.join(runtimes, name)))
            if not found:
                raise SurvivalError(
                    f'no runtime-<os> directory in {runtimes} : build them '
                    'with pycoffer runtime (SURVIVAL_KEY.md D1)')
            for name in found:
                dst = os.path.join(target, name)
                if os.path.isdir(dst):
                    shutil.rmtree(dst)
                shutil.copytree(os.path.join(runtimes, name), dst)
                lines.append(f'{name}: copied (layer 2)')
        if binaries is not None:
            count = self._copy_binaries(binaries, target)
            lines.append(f'{self.BINARIES_DIR}: copied ({count} file(s))')
        if build_binaries is True:
            self._build_binaries(src_extractor, target, lines)
        if files is not None:
            count = self._copy_files(files, target)
            lines.append(f'{self.FILES_DIR}: copied ({count} file(s))')
        self._write_notice(target, described)
        lines.append(f'{self.NOTICE}: written')
        count = self._write_manifest(target)
        lines.append(f'{self.MANIFEST}: {count} file(s)')
        paper = self.paper(target, conf=conf)
        lines.append(f'paper: written to {paper}')
        if drill is True:
            lines.extend(self.drill(target, conf=conf, layer3=layer3,
                report=report))
        return lines

    def update(self, target, conf=None, coffers=None, profiles=None,
            extractor=None, runtimes=None, binaries=None, files=None,
            build_binaries=False, allow_fs=False, drill=True,
            layer3=True, report=None):
        """Update an existing survival key (SURVIVAL_KEY.md D2/D10).

        Re-copies the survival coffers of the configuration (converting
        them to the current format when the migration tooling exists,
        reporting and keeping them when it doesn't), re-syncs every
        recipe file (extractor sources with their vectors, pyz, runtimes,
        binaries, profiles file, extra ``files``), rebuilds the binaries
        when ``build_binaries`` is True and the host has the tools, then
        rewrites the notice, the manifest and the paper sheet, and drills
        the updated key (unless ``drill`` is False). Coffers no longer in
        the configuration are kept on the key.

        :raises SurvivalError: when the key was never built or doesn't
            pass the drill."""
        lines = [f'update of {target}']
        target = os.path.abspath(target)
        if not os.path.isfile(os.path.join(target, self.MANIFEST)):
            raise SurvivalError(
                f'no {self.MANIFEST} in {target} : build the key first '
                '(survival build)')
        lines.append(self._check_fat(target, allow_fs))
        if conf is not None and os.path.isfile(conf):
            described = self._sync_coffers(target, conf, coffers, lines)
        else:
            described = []
            lines.append('coffers: not updated (no configuration given)')
        if profiles is not None:
            if not os.path.isfile(profiles):
                raise SurvivalError(f'profiles file not found : {profiles}')
            shutil.copyfile(profiles, os.path.join(target, self.PROFILE_COPY))
            lines.append(f'{self.PROFILE_COPY}: updated')
        src_extractor = extractor
        if src_extractor is None:
            src_extractor = self.default_extractor_dir()
        if src_extractor is None:
            raise SurvivalError(
                'extractor sources not found : pass the directory which '
                'holds extractor.c (extractor= ...)')
        count = self._copy_extractor(src_extractor, target)
        lines.append(f'{self.EXTRACTOR_DIR}: updated (layer 3, {count} file(s))')
        make_pyz(target)
        lines.append(f'{PYZ_NAME}: updated (layer 2)')
        if runtimes is not None:
            found = sorted(name for name in os.listdir(runtimes)
                if name.startswith('runtime-')
                and os.path.isdir(os.path.join(runtimes, name)))
            if not found:
                raise SurvivalError(
                    f'no runtime-<os> directory in {runtimes} : build them '
                    'with pycoffer runtime (SURVIVAL_KEY.md D1)')
            for name in found:
                dst = os.path.join(target, name)
                if os.path.isdir(dst):
                    shutil.rmtree(dst)
                shutil.copytree(os.path.join(runtimes, name), dst)
                lines.append(f'{name}: updated (layer 2)')
        if binaries is not None:
            count = self._copy_binaries(binaries, target)
            lines.append(f'{self.BINARIES_DIR}: updated ({count} file(s))')
        if build_binaries is True:
            self._build_binaries(src_extractor, target, lines)
        if files is not None:
            count = self._copy_files(files, target)
            lines.append(f'{self.FILES_DIR}: updated ({count} file(s))')
        self._write_notice(target, described, updated=True)
        lines.append(f'{self.NOTICE}: updated')
        count = self._write_manifest(target)
        lines.append(f'{self.MANIFEST}: {count} file(s)')
        paper = self.paper(target, conf=conf)
        lines.append(f'paper: written to {paper}')
        if drill is True:
            lines.extend(self.drill(target, conf=conf, layer3=layer3,
                report=report))
        return lines

    def drill(self, target, conf=None, layer3=True, report=None):
        """Drill the survival key in ``target`` (see SURVIVAL_KEY.md D3).

        Proves restorability without touching real data : verifies the
        checksums of the manifest and of the paper sheet (key C), does a
        round trip in a temporary coffer, opens every known coffer of the
        key read-only, then compiles the layer 3 extractor from the
        sources of the key, runs its self-test on its own vectors and
        extracts a temporary coffer through it.

        Nothing on the key is ever modified : the compilation and the
        extractions happen in a temporary directory.

        :param layer3: run the layer 3 proof (default : true). Skipped
            automatically when the checksums already failed.
        :param report: write the dated drill report to this file (default :
            print only). The report is written even when the drill fails,
            to be kept with the keys (key C of the rule of three supports).
        :returns: the list of the report lines.
        :raises SurvivalError: on any failure (checksum, paper, round
            trip, integrity, layer 3)."""
        target = os.path.abspath(target)
        manifest = os.path.join(target, self.MANIFEST)
        if not os.path.isfile(manifest):
            raise SurvivalError(f'no {self.MANIFEST} in {target} : build the key first')
        errors = []
        lines = []
        from pycoffer.contract import contract_line
        lines.append(f'contract: {contract_line()}')
        listed = self._read_manifest(target)
        checked = 0
        for rel, digest in sorted(listed.items()):
            path = os.path.join(target, rel)
            if not os.path.isfile(path):
                errors.append(f'{rel}: missing')
                continue
            if self._hash(path) != digest:
                errors.append(f'{rel}: checksum mismatch')
            else:
                checked += 1
        lines.append(f'{self.MANIFEST}: {checked} file(s) verified')
        for root, dirs, files in os.walk(target):
            dirs.sort()
            for fname in files:
                rel = os.path.relpath(os.path.join(root, fname), target)
                if rel == self.MANIFEST or rel in listed:
                    continue
                if '__pycache__' in rel.split(os.sep):
                    # Derived bytecode, never a tampering signal (the run
                    # of the pyz may create some, even with -B on old
                    # pythons). Everything else unlisted is an error.
                    continue
                errors.append(f'{rel}: not listed in the manifest')
        self._drill_paper(target, listed, errors, lines)
        self._drill_round_trip(errors, lines)
        self._drill_coffers(target, conf, errors, lines)
        if not errors:
            self._drill_pyz(target, errors, lines)
        if layer3 is True and not errors:
            self._drill_layer3(target, errors, lines)
        if report is not None:
            self._write_report(report, lines, errors)
            lines.append(f'report: written to {report}')
        if errors:
            raise SurvivalError('drill failed :\n' + '\n'.join(errors))
        return lines

    def _drill_paper(self, target, listed, errors, lines):
        """The paper sheet (key C) must not diverge from the key"""
        paper = target + self.PAPER_SUFFIX
        if not os.path.isfile(paper):
            lines.append('paper: not found '
                '(generate it with pycoffer survival paper)')
            return
        try:
            wanted = self._read_paper_checksums(paper)
        except SurvivalError as exc:
            errors.append(f'paper: {exc}')
            return
        checked = 0
        for rel, digest in sorted(wanted.items()):
            if rel != self.MANIFEST and rel not in listed:
                errors.append(f'paper: {rel} is not in the manifest')
                continue
            path = os.path.join(target, rel)
            if not os.path.isfile(path):
                errors.append(f'paper: {rel} missing on the key')
                continue
            if self._hash(path) != digest:
                errors.append(f'paper: {rel} checksum mismatch '
                    '(the paper sheet and the key diverged)')
            else:
                checked += 1
        lines.append(f'paper: {checked} checksum(s) verified')

    @classmethod
    def _read_paper_checksums(cls, path):
        """The checksum section of a paper sheet, as ``rel -> digest``"""
        ret = {}
        inchk = False
        with open(path, 'r', encoding='utf-8') as f:
            for num, line in enumerate(f, start=1):
                line = line.rstrip('\n')
                if line.startswith('## '):
                    inchk = line == cls.CHECKSUMS_HEADING
                    continue
                if not inchk or not line.strip() or line.startswith('#'):
                    continue
                parts = line.split('  ', 1)
                if len(parts) != 2 or not parts[0].strip():
                    raise SurvivalError(f'paper line {num} : not a checksum line')
                ret[parts[1].strip()] = parts[0].strip()
        if not ret:
            raise SurvivalError(f'no {cls.CHECKSUMS_HEADING} section')
        return ret

    def paper(self, target, conf=None, out=None):
        """Write the paper sheet of a built key (key C, SURVIVAL_KEY.md D7).

        The sheet is plain text, printable, and never stored on the key :
        it holds the coffer names with their pinned KDF profiles, the
        checksums of the artifacts a reader must verify before being
        trusted, and the restore steps. Printed and kept with the
        decryption keys, it detects a diverging key or a replaced reader.

        :param conf: the configuration (optional : used to pin the KDF
            profiles of the coffers on the sheet).
        :param out: where to write the sheet (default : a sibling of the
            key, ``<target>.paper.txt``).
        :returns: the path of the paper sheet.
        :raises SurvivalError: when the key is not built."""
        target = os.path.abspath(target)
        manifest = os.path.join(target, self.MANIFEST)
        if not os.path.isfile(manifest):
            raise SurvivalError(f'no {self.MANIFEST} in {target} : build the key first')
        listed = self._read_manifest(target)
        if out is None:
            out = target + self.PAPER_SUFFIX
        kdfs = {}
        if conf is not None:
            try:
                kdfs = {name: coff.get('coffer_kdf_profile')
                    for name, coff in self.survival_coffers(conf)}
            except SurvivalError:
                kdfs = {}
        from pycoffer.contract import contract_text
        out = os.path.abspath(out)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        now = datetime.datetime.now(datetime.UTC)
        lines = ['# SURVIVAL KEY PAPER SHEET (key C)', '',
            (f'Date : {now.strftime("%Y-%m-%d %H:%M UTC")}  '
             f'(drill date : {now.strftime("%Y-%m-%d")})'), '',
            f'Key : {target}', '',
            'Print this sheet and keep it with the decryption keys (key B,',
            'another medium) : it is the last resort when no machine can',
            'be trusted. Every drill writes its date on this sheet.', '',
            '## Coffers', '']
        for rel in sorted(l for l in listed if l.startswith(self.COFFERS_DIR + '/')):
            name = os.path.basename(rel)
            size = os.path.getsize(os.path.join(target, rel))
            kdf = kdfs.get(name[:-len('.coffer')])
            lines.append(f'- {rel} : {size} bytes'
                + (f' (KDF profile pinned : {kdf})' if kdf is not None else ''))
        lines.extend(['', self.CONTRACT_HEADING, '',
            'Compare it with pycoffer version --contract before trusting a',
            'reader (fingerprint a coffer without the key: pycoffer version',
            '--contract coffers/<name>.coffer) :', '',
            contract_text(), '',
            'Verify BEFORE running anything (sha256sum -c on the section',
            'below, from the key directory) :', '',
            self.CHECKSUMS_HEADING, ''])
        for rel in self._paper_checksums(listed):
            digest = self._hash(manifest) if rel == self.MANIFEST else listed[rel]
            lines.append(f'{digest}  {rel}')
        lines.extend(['',
            '## Restore without a trusted machine', ''])
        lines.extend(self.RESTORE_STEPS)
        lines.append('')
        with open(out, 'wt', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        return out

    @classmethod
    def _paper_checksums(cls, listed):
        """The manifest entries the paper sheet pins (small and critical)"""
        ret = [cls.MANIFEST]
        for rel in sorted(listed):
            if rel == PYZ_NAME or rel.startswith(
                    (cls.EXTRACTOR_DIR + '/', cls.BINARIES_DIR + '/')) or (
                    rel.startswith('runtime-') and rel.endswith('/RUNTIME.txt')):
                ret.append(rel)
        return ret

    def _drill_pyz(self, target, errors, lines):
        """The layer 2 smoke test : the pyz of the key must run"""
        import sys
        pyz = os.path.join(target, PYZ_NAME)
        if not os.path.isfile(pyz):
            errors.append(f'{PYZ_NAME}: missing')
            return
        try:
            proc = subprocess.run(
                [sys.executable, '-B', pyz, '--help'],
                capture_output=True, text=True, errors='replace', timeout=300, check=False,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f'{PYZ_NAME}: failed to run ({type(exc).__name__}: {exc})')
            return
        if proc.returncode != 0:
            detail = (proc.stderr.strip().splitlines() or ['unknown error'])[-1]
            errors.append(f'{PYZ_NAME}: failed to run ({detail[:200]})')
            return
        lines.append(f'{PYZ_NAME}: runs (python {sys.version.split()[0]})')

    def _write_report(self, path, lines, errors):
        now = datetime.datetime.now(datetime.UTC)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, 'wt', encoding='utf-8') as f:
            f.write('# SURVIVAL KEY DRILL REPORT\n\n')
            f.write(f'Date : {now.strftime("%Y-%m-%d %H:%M:%S UTC")}\n')
            f.write(f'Status : {"FAILED" if errors else "OK"}\n\n')
            f.writelines(f'- {line}\n' for line in lines)
            if errors:
                f.write('\n## Errors\n\n')
                f.writelines(f'- {err}\n' for err in errors)

    def _prebuilt_binary(self, target):
        """A ready-to-run extractor of the key for this platform (the
        ``binaries/`` directory, see :meth:`_build_binaries` and
        ``_copy_binaries``), or ``None``."""
        import platform
        system = platform.system().lower() or 'unknown'
        machine = platform.machine().lower() or 'unknown'
        name = f'extractor-{system}-{machine}'
        if system == 'windows':
            name += '.exe'
        path = os.path.join(target, self.BINARIES_DIR, name)
        return path if os.path.isfile(path) else None

    def _drill_layer3(self, target, errors, lines):
        """Compile the extractor of the key and prove it (never writes on the key).

        Without a C compiler, the drill uses a prebuilt binary of the key
        (``binaries/``, still proven : self-test and extraction) ; with
        neither, the layer 3 proof is skipped with a loud line (the rest of
        the drill keeps running, on this machine the key simply can't be
        compiled).
        """
        src = os.path.join(target, self.EXTRACTOR_DIR)
        if not os.path.isfile(os.path.join(src, 'extractor.c')):
            errors.append(f'layer 3: extractor sources missing in {self.EXTRACTOR_DIR}/')
            return
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if cc is None:
            binary = self._prebuilt_binary(target)
            if binary is None:
                lines.append('layer 3: skipped (no C compiler and no prebuilt '
                    'binary of the key for this platform)')
                return
            lines.append('layer 3: using the prebuilt '
                f'{os.path.relpath(binary, target)} (no C compiler found)')
            self._drill_layer3_selftest(binary, src, errors, lines)
            if not errors:
                self._drill_layer3_extract(binary, errors, lines)
            return
        with tempfile.TemporaryDirectory(prefix='survival-layer3-') as tmp:
            binary = os.path.join(tmp,
                'extractor' if os.name != 'nt' else 'extractor.exe')
            sources = sorted(glob.glob(os.path.join(src, '*.c')))
            try:
                proc = subprocess.run([cc, '-O2', '-o', binary] + sources,
                    capture_output=True, text=True, errors='replace', timeout=600, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                errors.append(f'layer 3: compile failed ({type(exc).__name__}: {exc})')
                return
            if proc.returncode != 0:
                detail = (proc.stderr.strip().splitlines() or ['unknown error'])[-1]
                errors.append(f'layer 3: compile failed ({detail[:200]})')
                return
            lines.append('layer 3: compiled (cc extractor/*.c)')
            self._drill_layer3_selftest(binary, src, errors, lines)
            if not errors:
                self._drill_layer3_extract(binary, errors, lines)

    def _drill_layer3_selftest(self, binary, src, errors, lines):
        """Run the self-test of ``binary`` on the vectors of the key"""
        try:
            proc = subprocess.run([binary, '--selftest',
                os.path.join(src, 'vectors')],
                capture_output=True, text=True, errors='replace', timeout=300, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f'layer 3: selftest failed ({type(exc).__name__}: {exc})')
            return
        if proc.returncode != 0:
            detail = (proc.stderr.strip().splitlines() or ['unknown error'])[-1]
            errors.append(f'layer 3: selftest failed ({detail[:200]})')
            return
        lines.append('layer 3: selftest ok')

    def _drill_layer3_extract(self, binary, errors, lines):
        """Extract a temporary coffer through the extractor"""
        from nacl import utils
        from nacl.secret import SecretBox

        from pycoffer.coffers.survival import CofferSurvival
        try:
            payload = os.urandom(4096)
            key = utils.random(SecretBox.KEY_SIZE)
            with tempfile.TemporaryDirectory(prefix='survival-layer3-') as tmp:
                coffer = os.path.join(tmp, 'drill.coffer')
                out = os.path.join(tmp, 'restored')
                with CofferSurvival(coffer, mode='wb', coffer_key=key) as ff:
                    ff.write(payload, 'drill/member.bin')
                proc = subprocess.run(
                    [binary, 'extract', coffer, out, key.hex()],
                    capture_output=True, text=True, errors='replace', timeout=300, check=False)
                if proc.returncode != 0:
                    detail = (proc.stderr.strip().splitlines() or ['unknown error'])[-1]
                    errors.append(f'layer 3: extraction failed ({detail[:200]})')
                    return
                with open(os.path.join(out, 'drill', 'member.bin'), 'rb') as f:
                    if f.read() != payload:
                        errors.append('layer 3: extraction mismatch')
                        return
            lines.append('layer 3: extraction round trip ok')
        except Exception as exc:  # noqa: BLE001
            errors.append(f'layer 3: extraction failed ({type(exc).__name__}: {exc})')

    def _copy_binaries(self, src, target):
        """Copy the prebuilt static binaries on the key (convenience,
        SURVIVAL_KEY.md D6 : the sources of the key stay the reference)"""
        if not os.path.isdir(src):
            raise SurvivalError(f'binaries directory not found : {src}')
        dst = os.path.join(target, self.BINARIES_DIR)
        os.makedirs(dst, exist_ok=True)
        count = 0
        for fname in sorted(os.listdir(src)):
            path = os.path.join(src, fname)
            if os.path.isfile(path):
                shutil.copy2(path, os.path.join(dst, fname))
                os.chmod(os.path.join(dst, fname), 0o755)
                count += 1
        if not count:
            raise SurvivalError(f'no binary in {src}')
        return count

    def _write_notice(self, target, described, updated=False):
        now = datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%d %H:%M UTC')
        out = ['# SURVIVAL KEY NOTICE', '',
            (f'Updated : {now}' if updated else f'Built : {now}')
            + ' by the pycoffer survival plugin.', '',
            '## Coffers', '']
        for name, path, kdf in described:
            size = os.path.getsize(path)
            out.append(f'- {name}.coffer : {size} bytes'
                + (f' (KDF profile pinned : {kdf})' if kdf is not None else ''))
        out.extend(['',
            'The decryption keys are NOT on this key : they live on another medium.',
            'Print the paper sheet generated next to this key',
            f'(<key>{self.PAPER_SUFFIX}) and keep it with the keys (key C) :',
            'it holds the checksums, the reader contract and the pinned KDF',
            'profiles. Compare pycoffer version --contract with it before',
            'trusting any reader.',
            '',
            '## Restore',
            '',
            '1. Do not plug this key into a compromised machine : use a healthy',
            '   offline machine (ideally a live-USB).',
            f'2. Verify the checksums : sha256sum -c {self.MANIFEST}',
            '3. Compile the extractor from the sources on this key (any C',
            '   compiler, see extractor/BUILD.txt) :',
            '',
            '      cc extractor/*.c -o extractor',
            '',
            '4. Trust no reader before its self-test :',
            '',
            '      ./extractor --selftest extractor/vectors',
            '',
            '5. Extract a coffer (KEY is on your other medium, 64 hex chars or',
            '   @keyfile) :',
            '',
            '      ./extractor extract coffers/<name>.coffer DEST KEY',
            '',
            '6. Follow the full procedure of SURVIVAL_KEY.md (part 4).',
            '',
            'Convenience : a prebuilt binary of this extractor may sit in',
            'binaries/ (checksummed in the manifest, pinned on the paper sheet).',
            'Verify its checksum first, then chmod +x it before running.',
            'The sources above stay the reference.',
            '',
            'Extra documents pinned by the profile may sit in files/ :',
            'they are checksummed in the manifest too.',
            ''])
        with open(os.path.join(target, self.NOTICE), 'wt', encoding='utf-8') as f:
            f.write('\n'.join(out))

    def _write_manifest(self, target):
        entries = []
        for root, dirs, files in os.walk(target):
            dirs.sort()
            for fname in sorted(files):
                path = os.path.join(root, fname)
                rel = os.path.relpath(path, target)
                if rel == self.MANIFEST:
                    continue
                entries.append(f'{self._hash(path)}  {rel}')
        with open(os.path.join(target, self.MANIFEST), 'wt', encoding='utf-8') as f:
            f.write('\n'.join(entries) + '\n')
        return len(entries)

    def _read_manifest(self, target):
        ret = {}
        with open(os.path.join(target, self.MANIFEST), 'r', encoding='utf-8') as f:
            for num, line in enumerate(f, start=1):
                line = line.rstrip('\n')
                if not line:
                    continue
                parts = line.split('  ', 1)
                if len(parts) != 2:
                    raise SurvivalError(f'{self.MANIFEST} line {num} : not a checksum line')
                ret[parts[1]] = parts[0]
        return ret

    def _hash(self, path):
        digest = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                digest.update(chunk)
        return digest.hexdigest()

    def _drill_round_trip(self, errors, lines):
        from nacl import utils
        from nacl.secret import SecretBox

        from pycoffer.coffers.survival import CofferSurvival
        try:
            payload = os.urandom(1024)
            name = 'drill.data'
            with tempfile.TemporaryDirectory(prefix='survival-drill-') as tmp:
                path = os.path.join(tmp, 'drill.coffer')
                key = utils.random(SecretBox.KEY_SIZE)
                with CofferSurvival(path, mode='wb', coffer_key=key) as ff:
                    ff.write(payload, name)
                with CofferSurvival(path, mode='r', coffer_key=key) as ff:
                    if ff.read(name) != payload:
                        errors.append('round trip: mismatch')
            lines.append('round trip: ok')
        except Exception as exc:  # noqa: BLE001
            errors.append(f'round trip: {type(exc).__name__}: {exc}')

    def _drill_coffers(self, target, conf, errors, lines):
        from pycoffer.coffers.survival import CofferSurvival
        coffers_dir = os.path.join(target, self.COFFERS_DIR)
        known = {}
        if conf is not None:
            try:
                known = {name: coff for name, coff in self.survival_coffers(conf)}
            except SurvivalError as exc:
                lines.append(f'coffers: not verified ({exc})')
                return
        else:
            lines.append('coffers: not verified (no configuration given)')
            return
        if not os.path.isdir(coffers_dir):
            errors.append(f'{self.COFFERS_DIR}: missing directory')
            return
        for fname in sorted(os.listdir(coffers_dir)):
            if not fname.endswith('.coffer'):
                continue
            name = fname[:-len('.coffer')]
            coff = known.get(name)
            if coff is None:
                lines.append(f'coffer {name}: not in the configuration, skipped')
                continue
            key = coff.get('coffer_key')
            if key is None:
                lines.append(f'coffer {name}: keys not in the configuration, skipped')
                continue
            try:
                path = os.path.join(coffers_dir, fname)
                with CofferSurvival(path, mode='r', coffer_key=key) as ff:
                    members = len(ff.getmembers())
                lines.append(f'coffer {name}: integrity ok ({members} member(s))')
            except Exception as exc:  # noqa: BLE001
                errors.append(f'coffer {name}: {type(exc).__name__}: {exc}')
