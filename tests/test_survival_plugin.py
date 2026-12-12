"""Tests for the survival plugin (see SURVIVAL_KEY.md, D10)

"""
import glob
import os
import subprocess

import pytest
import yaml
from click.testing import CliRunner

import pycoffer.plugins.survival_cli
from pycoffer import main_lib
from pycoffer import profile as plib
from pycoffer.config import Config
from pycoffer.plugins.survival import Survival, SurvivalError


@pytest.fixture
def env(random_path):
    """A survival coffer (and its configuration), a profiles file helper"""
    confdict = Config.generate('surv', type='survival',
        location=os.path.join(random_path, 'surv.coffer'))
    conffile = os.path.join(random_path, 'test.conf')
    with open(conffile, 'wt') as f:
        yaml.safe_dump(confdict, f)
    os.chmod(conffile, 0o600)
    with main_lib.open_coffer(conffile, 'surv', 'wb') as ff:
        ff.write(b'init', 'init.data')

    class Env:
        pass
    e = Env()
    e.path = random_path
    e.conf = conffile
    e.target = os.path.join(random_path, 'key')
    e.profiles = os.path.join(random_path, 'profiles.yml')

    def write(profiles):
        with open(e.profiles, 'wt') as f:
            yaml.safe_dump(profiles, f)
    e.write = write
    return e


def test_survival_coffers_pin_the_cipher_suite(random_path):
    """Whatever the installed naclfile writes (its suite evolves), survival
    coffers keep the exact framing the extractor decodes (suite 0,
    format 1). Regression of the 'unknown cipher suite' CI failure."""
    import cofferfile

    from pycoffer.coffers.survival import (
        SURVIVAL_CHUNK_FORMAT,
        SURVIVAL_SUITE,
        SurvivalCryptor,
    )
    assert SurvivalCryptor.SUITE_VERSION == SURVIVAL_SUITE == 0
    confdict = Config.generate('surv', type='survival',
        location=os.path.join(random_path, 'surv.coffer'))
    conffile = os.path.join(random_path, 'test.conf')
    with open(conffile, 'wt') as f:
        yaml.safe_dump(confdict, f)
    os.chmod(conffile, 0o600)
    with main_lib.open_coffer(conffile, 'surv', 'wb') as ff:
        ff.write(b'survival bytes', 'surv.data')
    _, formats, suites = cofferfile.read_format_info(
        confdict['surv']['location'])
    assert formats == (SURVIVAL_CHUNK_FORMAT,)
    assert suites == (SURVIVAL_SUITE,)


def test_build_creates_the_layout(env):
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    assert any('coffer surv: copied' in line for line in lines)
    assert os.path.isfile(os.path.join(env.target, 'coffers', 'surv.coffer'))
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        assert 'coffers/surv.coffer' in f.read()
    with open(os.path.join(env.target, 'NOTICE.md')) as f:
        notice = f.read()
    assert 'surv.coffer' in notice
    assert 'KDF profile pinned : 3' in notice
    assert 'keys are NOT on this key' in notice


def test_build_copies_the_profiles_file(env):
    env.write({'survival-key': {'steps': [{'plugin': 'survival', 'target': env.target, 'allow_fs': True}]}})
    lines = Survival().build(env.target, conf=env.conf, profiles=env.profiles, drill=False, allow_fs=True)
    assert any('survival-profile.yml: copied' in line for line in lines)
    assert os.path.isfile(os.path.join(env.target, 'survival-profile.yml'))


def test_build_copies_the_extractor_recipe(env):
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    assert any('extractor: copied (layer 3' in line for line in lines)
    for fname in ('extractor.c', 'tweetnacl.c', 'tweetnacl.h',
            'zstddeclib.c', 'zstd.h', 'FORMAT.md', 'BUILD.txt'):
        assert os.path.isfile(os.path.join(env.target, 'extractor', fname)), fname
    assert os.path.isfile(os.path.join(env.target, 'extractor', 'vectors', 'v1', 'coffer.bin'))
    assert os.path.isfile(os.path.join(env.target, 'extractor', 'vectors', 'v1', 'ANSWER.txt'))
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        manifest = f.read()
    assert 'extractor/extractor.c' in manifest
    assert 'extractor/vectors/v1/ANSWER.txt' in manifest
    with open(os.path.join(env.target, 'NOTICE.md')) as f:
        notice = f.read()
    assert 'cc extractor/*.c -o extractor' in notice
    assert '--selftest extractor/vectors' in notice
    assert 'extract coffers/<name>.coffer' in notice


def test_build_copies_the_runtimes(env, random_path):
    runtimes = os.path.join(random_path, 'runtimes')
    for name in ('runtime-linux', 'runtime-win'):
        os.makedirs(os.path.join(runtimes, name))
        with open(os.path.join(runtimes, name, 'RUNTIME.txt'), 'wt') as f:
            f.write('fake runtime\n')
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
        runtimes=runtimes)
    assert any('runtime-linux: copied (layer 2)' in line for line in lines)
    assert os.path.isfile(os.path.join(env.target, 'runtime-linux', 'RUNTIME.txt'))
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        assert 'runtime-linux/RUNTIME.txt' in f.read()
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
        runtimes=runtimes)
    assert any('runtime-linux: copied (layer 2)' in line for line in lines)


def test_build_with_empty_runtimes_dir_raises(env, random_path):
    runtimes = os.path.join(random_path, 'runtimes')
    os.makedirs(runtimes)
    with pytest.raises(SurvivalError, match='no runtime-<os> directory'):
        Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
            runtimes=runtimes)


def test_build_writes_the_pyz(env):
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    assert any('pycoffer.pyz: written (layer 2)' in line for line in lines)
    assert os.path.isfile(os.path.join(env.target, 'pycoffer.pyz'))
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        assert 'pycoffer.pyz' in f.read()


def test_drill_checks_the_pyz(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().drill(env.target, conf=env.conf, layer3=False)
    assert any('pycoffer.pyz: runs' in line for line in lines)


def test_build_with_unknown_extractor_dir_raises(env, random_path):
    with pytest.raises(SurvivalError, match='extractor sources not found'):
        Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
            extractor=os.path.join(random_path, 'nothere'))


def test_build_with_incomplete_extractor_dir_raises(env, random_path):
    incomplete = os.path.join(random_path, 'incomplete')
    os.makedirs(incomplete)
    with open(os.path.join(incomplete, 'extractor.c'), 'wt') as f:
        f.write('int main(void) { return 0; }\n')
    with pytest.raises(SurvivalError, match='missing extractor file'):
        Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
            extractor=incomplete)


def test_build_without_survival_coffers_raises(env, random_path):
    confdict = Config.generate('banked', type='bank',
        location=os.path.join(random_path, 'banked.coffer'))
    conffile = os.path.join(random_path, 'bank.conf')
    with open(conffile, 'wt') as f:
        yaml.safe_dump(confdict, f)
    os.chmod(conffile, 0o600)
    with pytest.raises(SurvivalError, match='no survival coffer'):
        Survival().build(env.target, conf=conffile, allow_fs=True)


def test_build_with_unknown_coffer_raises(env):
    with pytest.raises(SurvivalError, match='not found in the configuration'):
        Survival().build(env.target, conf=env.conf, coffers=['nothere'], allow_fs=True)


def test_build_without_configuration_raises(env):
    with pytest.raises(SurvivalError, match='not found'):
        Survival().build(env.target, conf=os.path.join(env.path, 'nothere.conf'), allow_fs=True)


def test_drill_ok(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().drill(env.target, conf=env.conf)
    assert any('MANIFEST.sha256: ' in line and 'verified' in line for line in lines)
    assert any('round trip: ok' in line for line in lines)
    assert any('coffer surv: integrity ok' in line for line in lines)


def test_drill_without_conf_skips_the_coffers(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().drill(env.target)
    assert any('not verified (no configuration given)' in line for line in lines)


def test_drill_detects_tampering(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    with open(os.path.join(env.target, 'NOTICE.md'), 'at') as f:
        f.write('tampered\n')
    with pytest.raises(SurvivalError, match='checksum mismatch'):
        Survival().drill(env.target, conf=env.conf)


def test_drill_detects_extra_file(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    with open(os.path.join(env.target, 'extra.txt'), 'wt') as f:
        f.write('extra')
    with pytest.raises(SurvivalError, match='not listed in the manifest'):
        Survival().drill(env.target, conf=env.conf)


def test_drill_detects_missing_file(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    os.remove(os.path.join(env.target, 'coffers', 'surv.coffer'))
    with pytest.raises(SurvivalError, match='missing'):
        Survival().drill(env.target, conf=env.conf)


def test_drill_runs_the_layer3_proof(env):
    _require_c_compiler()
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().drill(env.target, conf=env.conf)
    assert any('layer 3: compiled' in line for line in lines)
    assert any('layer 3: selftest ok' in line for line in lines)
    assert any('layer 3: extraction round trip ok' in line for line in lines)


def test_drill_without_layer3(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().drill(env.target, conf=env.conf, layer3=False)
    assert not any('layer 3' in line for line in lines)


def test_drill_without_compiler_skips_layer3(env, mocker):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    mocker.patch('shutil.which', return_value=None)
    lines = Survival().drill(env.target, conf=env.conf)
    assert any('layer 3: skipped' in line for line in lines)


def test_drill_without_compiler_uses_the_prebuilt_binary(env, random_path, mocker):
    import platform
    import shutil as real_shutil
    _require_c_compiler()
    cc = real_shutil.which('cc') or real_shutil.which('gcc') \
        or real_shutil.which('clang')
    system = platform.system().lower()
    machine = platform.machine().lower()
    name = f'extractor-{system}-{machine}' + ('.exe' if system == 'windows' else '')
    staging = os.path.join(random_path, 'staging-binaries')
    os.makedirs(staging)
    sources = sorted(glob.glob(os.path.join('extractor', '*.c')))
    subprocess.run([cc, '-O2', '-o', os.path.join(staging, name)] + sources,
        check=True)
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
        binaries=staging)
    mocker.patch('shutil.which', return_value=None)
    lines = Survival().drill(env.target, conf=env.conf)
    assert any('layer 3: using the prebuilt' in line for line in lines)
    assert any('layer 3: selftest ok' in line for line in lines)
    assert any('layer 3: extraction round trip ok' in line for line in lines)


def _require_c_compiler():
    import shutil
    if shutil.which('cc') is None and shutil.which('gcc') is None \
            and shutil.which('clang') is None:
        pytest.skip('a C compiler is needed for this test')


def test_drill_report(env, random_path):
    _require_c_compiler()
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    report = os.path.join(random_path, 'reports', 'drill.txt')
    lines = Survival().drill(env.target, conf=env.conf, report=report)
    assert any('report: written' in line for line in lines)
    with open(report) as f:
        content = f.read()
    assert 'Status : OK' in content
    assert 'Date :' in content
    assert 'layer 3: selftest ok' in content


def test_drill_report_on_failure(env, random_path):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    report = os.path.join(random_path, 'reports', 'drill.txt')
    with open(os.path.join(env.target, 'coffers', 'surv.coffer'), 'ab') as f:
        f.write(b'tampered')
    with pytest.raises(SurvivalError, match='drill failed'):
        Survival().drill(env.target, conf=env.conf, layer3=False, report=report)
    with open(report) as f:
        assert 'Status : FAILED' in f.read()


def test_drill_layer3_detects_vectors_tampering(env):
    _require_c_compiler()
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    answer = os.path.join(env.target, 'extractor', 'vectors', 'v1', 'ANSWER.txt')
    with open(answer, 'a') as f:
        f.write('member extra.bin\n')
    Survival()._write_manifest(env.target)
    Survival().paper(env.target, conf=env.conf)
    with pytest.raises(SurvivalError, match='layer 3: selftest failed'):
        Survival().drill(env.target, conf=env.conf)


def test_drill_needs_a_build(env):
    with pytest.raises(SurvivalError, match='build the key first'):
        Survival().drill(env.target, conf=env.conf)


def test_profile_step(env):
    env.write({'survival-key': {'steps': [
        {'plugin': 'survival', 'target': env.target, 'conf': env.conf, 'allow_fs': True},
    ]}})
    prof = plib.get_profile('survival-key', env.profiles)
    results = plib.run_profile(lambda mode: main_lib.open_coffer(env.conf, 'surv', mode), prof)
    assert all(r.ok for r in results), [r.error for r in results if not r.ok]
    assert os.path.isfile(os.path.join(env.target, 'MANIFEST.sha256'))


def test_profile_step_in_read_only_mode(env):
    env.write({'survival-key': {'steps': [
        {'plugin': 'survival', 'target': env.target, 'conf': env.conf, 'allow_fs': True},
    ]}})
    prof = plib.get_profile('survival-key', env.profiles)
    results = plib.run_profile(lambda mode: main_lib.open_coffer(env.conf, 'surv', mode),
        prof, read_only=True)
    assert all(r.ok for r in results), [r.error for r in results if not r.ok]
    assert os.path.isfile(os.path.join(env.target, 'MANIFEST.sha256'))


def test_profile_step_dry(env):
    env.write({'survival-key': {'steps': [
        {'plugin': 'survival', 'target': env.target, 'conf': env.conf, 'allow_fs': True},
    ]}})
    prof = plib.get_profile('survival-key', env.profiles)
    results = plib.run_profile(lambda mode: main_lib.open_coffer(env.conf, 'surv', mode),
        prof, dry=True)
    assert any('would build the survival key' in line for line in results[0].lines)
    assert not os.path.exists(env.target)


def test_cli_build_and_drill(env):
    env.write({'survival-key': {'steps': [{'plugin': 'survival', 'target': env.target, 'allow_fs': True}]}})
    runner = CliRunner()
    result = runner.invoke(pycoffer.plugins.survival_cli.build,
        ['--conf', env.conf, '--target', env.target, '--profiles', env.profiles, '--allow-any-fs'])
    assert result.exit_code == 0, result.output
    assert 'coffer surv: copied' in result.output
    assert 'round trip: ok' in result.output
    result = runner.invoke(pycoffer.plugins.survival_cli.drill,
        ['--conf', env.conf, env.target])
    assert result.exit_code == 0, result.output
    assert 'integrity ok' in result.output


def test_cli_drill_failure(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    with open(os.path.join(env.target, 'NOTICE.md'), 'at') as f:
        f.write('tampered\n')
    result = CliRunner().invoke(pycoffer.plugins.survival_cli.drill,
        ['--conf', env.conf, env.target])
    assert result.exit_code != 0
    assert 'checksum mismatch' in result.output


def test_build_writes_the_paper_sheet(env):
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    assert any('paper: written to' in line for line in lines)
    paper = env.target + '.paper.txt'
    assert os.path.isfile(paper)
    with open(paper) as f:
        content = f.read()
    assert 'PAPER SHEET (key C)' in content
    assert 'coffers/surv.coffer' in content
    assert 'KDF profile pinned : 3' in content
    assert '## Checksums (sha256)' in content
    assert '  MANIFEST.sha256' in content
    assert '  pycoffer.pyz' in content
    assert '  extractor/extractor.c' in content
    assert 'cc extractor/*.c -o extractor' in content
    assert not os.path.exists(os.path.join(env.target, 'surv.paper.txt'))
    with open(os.path.join(env.target, 'NOTICE.md')) as f:
        assert '.paper.txt' in f.read()


def test_build_paper_sheet_pins_the_runtime_provenance(env, random_path):
    runtimes = os.path.join(random_path, 'runtimes')
    os.makedirs(os.path.join(runtimes, 'runtime-linux'))
    with open(os.path.join(runtimes, 'runtime-linux', 'RUNTIME.txt'), 'wt') as f:
        f.write('fake runtime\n')
    Survival().build(env.target, conf=env.conf, drill=False, runtimes=runtimes, allow_fs=True)
    with open(env.target + '.paper.txt') as f:
        assert '  runtime-linux/RUNTIME.txt' in f.read()


def test_drill_verifies_the_paper_sheet(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().drill(env.target, conf=env.conf, layer3=False)
    assert any('paper: ' in line and 'verified' in line for line in lines)


def test_drill_without_paper_sheet(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    os.remove(env.target + '.paper.txt')
    lines = Survival().drill(env.target, conf=env.conf, layer3=False)
    assert any('paper: not found' in line for line in lines)


def test_drill_detects_a_diverging_paper_sheet(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    paper = env.target + '.paper.txt'
    with open(paper) as f:
        content = f.read()
    line = next(l for l in content.splitlines() if l.endswith('  pycoffer.pyz'))
    with open(paper, 'wt') as f:
        f.write(content.replace(line, line[:2] + ('0' if line[1] != '0' else '1') + line[2:]))
    with pytest.raises(SurvivalError, match='diverged'):
        Survival().drill(env.target, conf=env.conf, layer3=False)


def test_paper_command(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    out = os.path.join(env.path, 'sheets', 'key-c.txt')
    result = CliRunner().invoke(pycoffer.plugins.survival_cli.paper,
        ['--conf', env.conf, '--out', out, env.target])
    assert result.exit_code == 0, result.output
    assert os.path.isfile(out)
    result = CliRunner().invoke(pycoffer.plugins.survival_cli.paper,
        [os.path.join(env.path, 'nokey')])
    assert result.exit_code != 0
    assert 'build the key first' in result.output


def test_build_copies_the_prebuilt_binaries(env, random_path):
    src = os.path.join(random_path, 'release')
    os.makedirs(src)
    for fname in ('extractor-linux-musl', 'extractor.exe',
            'extractor-macos', 'SHA256SUMS-linux-musl.txt'):
        with open(os.path.join(src, fname), 'wt') as f:
            f.write('binary ' + fname)
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
        binaries=src)
    assert any('binaries: copied (4 file(s))' in line for line in lines)
    for fname in ('extractor-linux-musl', 'extractor.exe', 'extractor-macos'):
        assert os.path.isfile(os.path.join(env.target, 'binaries', fname))
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        manifest = f.read()
    assert 'binaries/extractor-linux-musl' in manifest
    with open(env.target + '.paper.txt') as f:
        assert '  binaries/extractor-linux-musl' in f.read()
    with open(os.path.join(env.target, 'NOTICE.md')) as f:
        assert 'binaries/' in f.read()
    lines = Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
        binaries=src)
    assert any('binaries: copied (4 file(s))' in line for line in lines)


def test_build_with_empty_binaries_dir_raises(env, random_path):
    src = os.path.join(random_path, 'empty')
    os.makedirs(src)
    with pytest.raises(SurvivalError, match='no binary in'):
        Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
            binaries=src)


def test_build_with_missing_binaries_dir_raises(env, random_path):
    with pytest.raises(SurvivalError, match='binaries directory not found'):
        Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True,
            binaries=os.path.join(random_path, 'nothere'))


def test_paper_sheet_pins_the_reader_contract(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    with open(env.target + '.paper.txt') as f:
        content = f.read()
    assert '## Reader contract' in content
    assert 'container format : 1' in content
    assert '<B16sQB' in content
    assert 'KDF profile 3 pinned, legacy refused' in content
    assert 'Compare it with pycoffer version --contract' in content


def test_drill_reports_the_contract(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    report = os.path.join(env.path, 'reports', 'drill.txt')
    lines = Survival().drill(env.target, conf=env.conf, report=report)
    assert any(line.startswith('contract: pycoffer reader ')
        and 'container format 1' in line for line in lines)
    with open(report) as f:
        assert 'contract: pycoffer reader' in f.read()


def test_filesystem_of(env):
    fstype = Survival()._filesystem_of(env.target)
    if os.path.isfile('/proc/mounts'):
        assert isinstance(fstype, str) and fstype


def test_build_refuses_a_non_fat_filesystem(env):
    fstype = Survival()._filesystem_of(env.target)
    if fstype is not None and fstype.lower() in Survival.FAT_TYPES:
        pytest.skip(f'{env.target} sits on a FAT filesystem ({fstype})')
    with pytest.raises(SurvivalError, match='filesystem'):
        Survival().build(env.target, conf=env.conf, drill=False)
    assert not os.path.exists(env.target)


def test_build_builds_the_binaries(env):
    import shutil
    if shutil.which('cc') is None and shutil.which('gcc') is None \
            and shutil.which('clang') is None:
        pytest.skip('no C compiler on this host')
    lines = Survival().build(env.target, conf=env.conf, drill=False,
        allow_fs=True, build_binaries=True)
    assert any('selftest ok' in line for line in lines)
    binaries = os.path.join(env.target, 'binaries')
    names = os.listdir(binaries)
    assert len(names) == 1
    assert names[0].startswith('extractor-')
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        assert 'binaries/' in f.read()


def test_build_copies_the_profile_files(env, random_path):
    docs = os.path.join(random_path, 'docs')
    os.makedirs(os.path.join(docs, 'sub'))
    with open(os.path.join(docs, 'readme.txt'), 'wt') as f:
        f.write('pinned\n')
    with open(os.path.join(docs, 'sub', 'deep.txt'), 'wt') as f:
        f.write('deep\n')
    one = os.path.join(random_path, 'one.txt')
    with open(one, 'wt') as f:
        f.write('one\n')
    lines = Survival().build(env.target, conf=env.conf, drill=False,
        allow_fs=True, files=[one, docs])
    assert any('files: copied (3 file(s))' in line for line in lines)
    with open(os.path.join(env.target, 'MANIFEST.sha256')) as f:
        manifest = f.read()
    assert 'files/one.txt' in manifest
    assert 'files/docs/readme.txt' in manifest
    assert 'files/docs/sub/deep.txt' in manifest
    with pytest.raises(SurvivalError, match='file not found'):
        Survival().build(env.target + '2', conf=env.conf, drill=False,
            allow_fs=True, files=[os.path.join(random_path, 'nothere')])


def test_update_rebuilds_the_key(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    os.remove(os.path.join(env.target, 'NOTICE.md'))
    lines = Survival().update(env.target, conf=env.conf, drill=False,
        allow_fs=True)
    assert lines[0].startswith('update of')
    assert any(f'{Survival.NOTICE}: updated' in line for line in lines)
    assert os.path.isfile(os.path.join(env.target, 'NOTICE.md'))
    with open(os.path.join(env.target, 'NOTICE.md')) as f:
        assert 'Updated : ' in f.read()
    Survival().drill(env.target, conf=env.conf, layer3=False)


def test_update_reports_the_coffer_format(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().update(env.target, conf=env.conf, drill=False,
        allow_fs=True)
    assert any('coffer surv: copied (format 1)' in line for line in lines)


def test_update_without_conf_keeps_the_coffers(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    lines = Survival().update(env.target, conf=None, drill=False,
        allow_fs=True)
    assert any('coffers: not updated' in line for line in lines)
    assert os.path.isfile(os.path.join(env.target, 'coffers', 'surv.coffer'))


def test_update_needs_a_build(env):
    with pytest.raises(SurvivalError, match='build the key first'):
        Survival().update(env.target, conf=env.conf, allow_fs=True)


def test_cli_update(env):
    Survival().build(env.target, conf=env.conf, drill=False, allow_fs=True)
    result = CliRunner().invoke(pycoffer.plugins.survival_cli.update,
        ['--conf', env.conf, '--allow-any-fs', '--no-drill', env.target])
    assert result.exit_code == 0, result.output
    assert 'update of' in result.output
    assert 'MANIFEST.sha256' in result.output
    result = CliRunner().invoke(pycoffer.plugins.survival_cli.update,
        ['--conf', env.conf, '--allow-any-fs', env.target + 'nothere'])
    assert result.exit_code != 0
    assert 'build the key first' in result.output
