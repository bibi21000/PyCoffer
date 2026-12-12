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
import logging
import os
import shutil
import subprocess
import tempfile
from typing import ClassVar

from cofferfile.decorator import reify

from ..runtime import PYZ_NAME, make_pyz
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
        'extractor': 'The directory of the layer 3 extractor sources (default : the extractor/ directory of the sources tree, see SURVIVAL_KEY.md D2).',
        'runtimes': 'A directory holding the portable runtimes (runtime-<os> dirs, built with pycoffer runtime, default : none, see SURVIVAL_KEY.md D1).',
        'binaries': 'A directory holding the prebuilt static extractor binaries from the release (default : none, convenience only : the sources of the key remain the reference, see SURVIVAL_KEY.md D6).',
        'drill': 'Run the drill after the build (default : true).',
        'layer3': 'Run the layer 3 proof during the drill : compile the extractor of the key, selftest it and extract through it (default : true, see SURVIVAL_KEY.md D3).',
        'report': 'Write the dated drill report to this file (kept with the keys, never on the key).',
    }
    profile_required = ('target',)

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
    EXTRACTOR_DIR = 'extractor'
    EXTRACTOR_FILES = (
        'extractor.c', 'tweetnacl.c', 'tweetnacl.h',
        'zstddeclib.c', 'zstd.h', 'FORMAT.md', 'BUILD.txt',
    )

    def profile_run(self, dry=False, target=None, conf=None, coffers=None,
            profiles=None, extractor=None, runtimes=None, binaries=None,
            drill=True, layer3=True, report=None):
        """Build (and drill) the survival key (step of a profile)"""
        if dry is True:
            return [f'would build the survival key in {target}']
        return self.build(target, conf=conf, coffers=coffers,
            profiles=profiles, extractor=extractor, runtimes=runtimes,
            binaries=binaries, drill=drill, layer3=layer3, report=report)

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

    def build(self, target, conf=None, coffers=None, profiles=None,
            extractor=None, runtimes=None, binaries=None, drill=True,
            layer3=True, report=None):
        """Build the survival key in ``target`` (the recipe of SURVIVAL_KEY.md D2).

        Copies the survival coffers of the configuration, the layer 3
        extractor sources with their golden vectors, writes the notice,
        the copy of the profiles file and the manifest of checksums, then
        drills the key (unless ``drill`` is False). The build refuses to
        finish on any missing file or failed drill.

        :param extractor: directory of the layer 3 sources (default : the
            ``extractor/`` directory of the sources tree).
        :param binaries: directory of the prebuilt static extractor
            binaries (default : none, they are a convenience only).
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
        now = datetime.datetime.now(datetime.timezone.utc)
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
                capture_output=True, text=True, timeout=300, check=False,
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
        now = datetime.datetime.now(datetime.timezone.utc)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, 'wt', encoding='utf-8') as f:
            f.write('# SURVIVAL KEY DRILL REPORT\n\n')
            f.write(f'Date : {now.strftime("%Y-%m-%d %H:%M:%S UTC")}\n')
            f.write(f'Status : {"FAILED" if errors else "OK"}\n\n')
            f.writelines(f'- {line}\n' for line in lines)
            if errors:
                f.write('\n## Errors\n\n')
                f.writelines(f'- {err}\n' for err in errors)

    def _drill_layer3(self, target, errors, lines):
        """Compile the extractor of the key and prove it (never writes on the key)"""
        src = os.path.join(target, self.EXTRACTOR_DIR)
        if not os.path.isfile(os.path.join(src, 'extractor.c')):
            errors.append(f'layer 3: extractor sources missing in {self.EXTRACTOR_DIR}/')
            return
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if cc is None:
            errors.append('layer 3: no C compiler found (cc, gcc or clang)')
            return
        binary = 'extractor' if os.name != 'nt' else 'extractor.exe'
        with tempfile.TemporaryDirectory(prefix='survival-layer3-') as tmp:
            out = os.path.join(tmp, binary)
            sources = sorted(glob.glob(os.path.join(src, '*.c')))
            try:
                proc = subprocess.run([cc, '-O2', '-o', out] + sources,
                    capture_output=True, text=True, timeout=600, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                errors.append(f'layer 3: compile failed ({type(exc).__name__}: {exc})')
                return
            if proc.returncode != 0:
                detail = (proc.stderr.strip().splitlines() or ['unknown error'])[-1]
                errors.append(f'layer 3: compile failed ({detail[:200]})')
                return
            lines.append('layer 3: compiled (cc extractor/*.c)')
            try:
                proc = subprocess.run([out, '--selftest',
                    os.path.join(src, 'vectors')],
                    capture_output=True, text=True, timeout=300, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                errors.append(f'layer 3: selftest failed ({type(exc).__name__}: {exc})')
                return
            if proc.returncode != 0:
                detail = (proc.stderr.strip().splitlines() or ['unknown error'])[-1]
                errors.append(f'layer 3: selftest failed ({detail[:200]})')
                return
            lines.append('layer 3: selftest ok')
            self._drill_layer3_extract(out, errors, lines)

    def _drill_layer3_extract(self, binary, errors, lines):
        """Extract a temporary coffer through the freshly compiled extractor"""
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
                    capture_output=True, text=True, timeout=300, check=False)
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
                shutil.copyfile(path, os.path.join(dst, fname))
                count += 1
        if not count:
            raise SurvivalError(f'no binary in {src}')
        return count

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
