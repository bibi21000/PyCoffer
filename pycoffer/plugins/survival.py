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
import hashlib
import logging
import os
import shutil
import tempfile
from typing import ClassVar

from cofferfile.decorator import reify

from . import CliInterface, OtherPlugin, ProfileInterface

log = logging.getLogger(__name__)


class SurvivalError(Exception):
    """The survival key can't be built or drilled."""


class Survival(OtherPlugin, CliInterface, ProfileInterface):
    desc = "Build and drill the survival USB key"
    profile_mode = 'r'
    """The step doesn't change the coffer : it packages it (and can run in
    the read-only mode of the profiles, see SURVIVAL_KEY.md L11)."""
    profile_params: ClassVar[dict] = {
        'target': 'The directory of the survival key to build.',
        'conf': 'The pycoffer configuration file (default : the one of the command).',
        'coffers': 'The list of the survival coffers to copy (default : all the survival coffers of the configuration).',
        'profiles': 'The profiles file to copy on the key (default : none).',
        'drill': 'Run the drill after the build (default : true).',
    }
    profile_required = ('target',)

    MANIFEST = 'MANIFEST.sha256'
    NOTICE = 'NOTICE.md'
    PROFILE_COPY = 'survival-profile.yml'
    COFFERS_DIR = 'coffers'

    def profile_run(self, dry=False, target=None, conf=None, coffers=None,
            profiles=None, drill=True):
        """Build (and drill) the survival key (step of a profile)"""
        if dry is True:
            return [f'would build the survival key in {target}']
        return self.build(target, conf=conf, coffers=coffers,
            profiles=profiles, drill=drill)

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

    def build(self, target, conf=None, coffers=None, profiles=None, drill=True):
        """Build the survival key in ``target``.

        Copies the survival coffers of the configuration, writes the notice,
        the copy of the profiles file and the manifest of checksums, then
        drills the key (unless ``drill`` is False).

        :returns: the list of the report lines.
        :raises SurvivalError: when the key can't be built or doesn't pass
            the drill."""
        lines = []
        target = os.path.abspath(target)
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
        if not found:
            raise SurvivalError('no survival coffer in the configuration : nothing to build')
        described = []
        for name, coff in found:
            src = coff['location']
            if not os.path.isfile(src):
                raise SurvivalError(f'coffer {name!r} not found : {src}')
            dst = os.path.join(coffers_dir, f'{name}.coffer')
            shutil.copyfile(src, dst)
            described.append((name, dst, coff.get('coffer_kdf_profile')))
            lines.append(f'coffer {name}: copied')
        if profiles is not None:
            if not os.path.isfile(profiles):
                raise SurvivalError(f'profiles file not found : {profiles}')
            shutil.copyfile(profiles, os.path.join(target, self.PROFILE_COPY))
            lines.append(f'{self.PROFILE_COPY}: copied')
        self._write_notice(target, described)
        lines.append(f'{self.NOTICE}: written')
        count = self._write_manifest(target)
        lines.append(f'{self.MANIFEST}: {count} file(s)')
        if drill is True:
            lines.extend(self.drill(target, conf=conf))
        return lines

    def drill(self, target, conf=None):
        """Drill the survival key in ``target``.

        Verifies the checksums of the manifest, does a round trip in a
        temporary coffer and opens every known coffer of the key read-only.

        :returns: the list of the report lines.
        :raises SurvivalError: on any failure (checksum, round trip,
            integrity)."""
        target = os.path.abspath(target)
        manifest = os.path.join(target, self.MANIFEST)
        if not os.path.isfile(manifest):
            raise SurvivalError(f'no {self.MANIFEST} in {target} : build the key first')
        errors = []
        lines = []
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
                if rel != self.MANIFEST and rel not in listed:
                    errors.append(f'{rel}: not listed in the manifest')
        self._drill_round_trip(errors, lines)
        self._drill_coffers(target, conf, errors, lines)
        if errors:
            raise SurvivalError('drill failed :\n' + '\n'.join(errors))
        return lines

    def _write_notice(self, target, described):
        now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        out = ['# SURVIVAL KEY NOTICE', '',
            f'Built : {now} by the pycoffer survival plugin.', '',
            '## Coffers', '']
        for name, path, kdf in described:
            size = os.path.getsize(path)
            out.append(f'- {name}.coffer : {size} bytes'
                + (f' (KDF profile pinned : {kdf})' if kdf is not None else ''))
        out.extend(['',
            'The decryption keys are NOT on this key : they live on another medium.',
            '',
            '## Restore',
            '',
            '1. Do not plug this key into a compromised machine : use a healthy',
            '   offline machine (ideally a live-USB).',
            f'2. Verify the checksums : sha256sum -c {self.MANIFEST}',
            '3. Trust no reader before its self-test (see extractor/BUILD.txt).',
            '4. Follow the full procedure of SURVIVAL_KEY.md (part 4).',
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
