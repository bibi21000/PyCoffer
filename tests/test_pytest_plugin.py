"""Tests of pycoffer.pytest_plugin : the fixtures and contract validation
shipped for the third party plugins (PyCoffer-Plugins repository).

"""
import io
import json
import os
import types

import pytest

import pycoffer.pytest_plugin as pytest_plugin_module
from pycoffer import safepickle
from pycoffer.plugins import CliInterface, FilePlugin, Plugin, ProfileInterface

pytest_plugins = ['pycoffer.pytest_plugin']


class FakeInfo:
    """A data class of the fake plugin (loaded through safepickle)"""

    def __init__(self, name=None, value=''):
        self.name = name
        self.value = value


class FakePlugin(FilePlugin):
    """A well-behaved third party plugin"""

    desc = 'A fake third party plugin'
    arcname = '.plugins/fake.json'
    store_classes = (FakeInfo,)
    manifest = True

    def __init__(self):
        super().__init__()
        self.store = {}

    def store_dump(self):
        return {'entries': self.store, 'probe': FakeInfo('probe')}

    def store_load(self, data):
        self.store = (data or {}).get('entries', {})
        self._modified = False

    def manifest_data(self):
        return {'plugin': 'fake'}

    @classmethod
    def cli(cls):
        import click

        @click.command()
        def fake():
            """The fake cli"""

        return fake


class FakeProfilePlugin(FakePlugin, ProfileInterface):
    """A fake plugin which can be used in a profile"""
    profile_mode = 'r'
    profile_params = {'profile': 'The home to scan', 'replace': 'Replace entries'}
    profile_required = ('profile',)

    def profile_run(self, dry=False, **params):
        return ['fake step']


class BrokenPlugin(FilePlugin):
    """A third party plugin which breaks the contract in many ways"""
    desc = ''
    arcname = 'wrong.json'
    store_classes = ()

    def store_dump(self):
        return {'probe': FakeInfo('probe')}

    def store_load(self, data):
        self._modified = False


class NoRunProfilePlugin(FakePlugin, ProfileInterface):
    """A profile plugin which forgets to implement profile_run"""


class NoCliPlugin(FakePlugin, CliInterface):
    """A cli plugin whose cli() fails"""

    @classmethod
    def cli(cls):
        raise RuntimeError('no cli')


class FakeEntryPoint:
    """A stand-in for an importlib metadata entry point"""

    def __init__(self, name, value, cls):
        self.name = name
        self.value = value
        self._cls = cls

    def load(self):
        return self._cls


class BoomEntryPoint:
    """An entry point which fails to load"""

    name = 'fake'
    value = 'nowhere:Boom'

    def load(self):
        raise ImportError('boom')


class _FakeSelectable(list):
    """The result of entry_points() : a list with a .groups attribute"""

    def __init__(self, items, groups):
        super().__init__(items)
        self.groups = groups


def _fake_metadata(*eps):
    """A fake importlib metadata module, as used by Plugin.collect"""
    eps = list(eps)

    def entry_points(**kwargs):
        if 'group' in kwargs:
            return [ep for ep in eps if getattr(ep, 'group', 'cofferfile.plugin') == kwargs['group']]
        return _FakeSelectable(eps, ['cofferfile.plugin'] * len(eps))

    return types.SimpleNamespace(entry_points=entry_points)


@pytest.fixture
def register(monkeypatch):
    """Register fake entry points in pycoffer (Plugin.collect) and here"""
    def do(*eps):
        fake = _fake_metadata(*eps)
        monkeypatch.setattr(pytest_plugin_module, '_metadata', lambda: fake)
        monkeypatch.setattr(Plugin, '_imp_metadata', fake, raising=False)
    return do


def test_validate_ok(register):
    register(FakeEntryPoint('fake', __name__ + ':FakePlugin', FakePlugin))
    assert pytest_plugin_module.validate_plugin('fake') == []


def test_validate_profile_ok(register):
    register(FakeEntryPoint('fake', __name__ + ':FakeProfilePlugin', FakeProfilePlugin))
    assert pytest_plugin_module.validate_plugin('fake') == []


def test_validate_clash_with_builtin():
    problems = pytest_plugin_module.validate_plugin('password')
    assert any('built-in' in problem for problem in problems)


def test_validate_unknown():
    problems = pytest_plugin_module.validate_plugin('does_not_exist')
    assert len(problems) == 1
    assert 'No entry point' in problems[0]


def test_validate_not_unique(register):
    register(
        FakeEntryPoint('fake', __name__ + ':FakePlugin', FakePlugin),
        FakeEntryPoint('fake', 'pycoffer.plugins.password:Password', FakePlugin),
    )
    problems = pytest_plugin_module.validate_plugin('fake')
    assert any('not unique' in problem for problem in problems)
    assert any('built-in' in problem for problem in problems)


def test_validate_broken_reports_all_together(register):
    register(FakeEntryPoint('broken', __name__ + ':BrokenPlugin', BrokenPlugin))
    problems = pytest_plugin_module.validate_plugin('broken')
    assert any('desc' in problem for problem in problems)
    assert any("not in '.plugins/'" in problem for problem in problems)
    assert any('declares no store_classes' in problem for problem in problems)
    assert any('Loading' in problem and 'forbidden' in problem for problem in problems)


def test_validate_load_failure(register):
    register(BoomEntryPoint())
    problems = pytest_plugin_module.validate_plugin('fake')
    assert any("can't be loaded" in problem for problem in problems)


def test_validate_cli_failure(register):
    register(FakeEntryPoint('nocli', __name__ + ':NoCliPlugin', NoCliPlugin))
    problems = pytest_plugin_module.validate_plugin('nocli')
    assert any('cli()' in problem for problem in problems)


def test_validate_profile_without_run(register):
    register(FakeEntryPoint('norf', __name__ + ':NoRunProfilePlugin', NoRunProfilePlugin))
    problems = pytest_plugin_module.validate_plugin('norf')
    assert any("doesn't implement profile_run" in problem for problem in problems)


def test_plugin_contract_fixture(register, plugin_contract):
    register(FakeEntryPoint('fake', __name__ + ':FakePlugin', FakePlugin))
    assert plugin_contract('fake') == []


def test_plugin_contract_fixture_reports(register, plugin_contract):
    register(FakeEntryPoint('broken', __name__ + ':BrokenPlugin', BrokenPlugin))
    with pytest.raises(AssertionError) as exc:
        plugin_contract('broken')
    assert 'does not follow the contract' in str(exc.value)


def test_coffer_env(coffer_env):
    assert coffer_env.type == 'bank'
    assert os.path.isfile(coffer_env.conffile)
    with coffer_env.open('wb') as ff:
        ff.write(b'data', 'entry')
    with coffer_env.open('rb') as ff:
        assert ff.read('entry') == b'data'


def test_coffer_open(coffer_open):
    coffer_open.write(b'data', 'entry')


def test_safepickle_round_trip_of_store_classes():
    data = io.BytesIO()
    safepickle.dump({'probe': FakeInfo('probe')}, data)
    data.seek(0)
    loaded = safepickle.load(data, allowed=FakePlugin.store_allowed())
    assert loaded['probe'].name == 'probe'


def test_manifest_of_fake_plugin_is_json_readable(register):
    register(FakeEntryPoint('fake', __name__ + ':FakePlugin', FakePlugin))
    env = pytest_plugin_module.CofferEnv('store')
    try:
        with env.open('wb') as ff:
            with ff.plugin('fake') as plg:
                plg._modified = True
        with env.open('rb') as ff:
            manifest = json.loads(ff.read(FakePlugin.arcname + '.json'))
            assert manifest == {'plugin': 'fake'}
    finally:
        env.cleanup()
