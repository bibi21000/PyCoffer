"""Tests for the profiles

"""
import json
import os
from typing import ClassVar

import pytest
import yaml
from click.testing import CliRunner

from pycoffer import main_cli
from pycoffer import profile as plib
from pycoffer.config import Config
from pycoffer.main_lib import open_coffer
from pycoffer.plugins import CofferPlugin, Plugin, ProfileInterface

# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

@pytest.fixture
def env(random_path):
    """A bank coffer (and its configuration), a directory to synchronise,
    a Chrome profile, a passwords CSV and a profiles file helper"""
    conf = Config.generate('test', type='bank', location=os.path.join(random_path, 'test.coffer'))
    conffile = os.path.join(random_path, 'test.conf')
    with open(conffile, 'wt') as f:
        yaml.safe_dump(conf, f)
    os.chmod(conffile, 0o600)

    # Create the coffer
    cofferfactory = Config(conffile).coffer('test')
    with cofferfactory['class'](cofferfactory['location'], mode='wb',
            coffer_key=cofferfactory['coffer_key'], secure_key=cofferfactory['secure_key']) as ff:
        ff.write(b'init', 'init.data')

    docs = os.path.join(random_path, 'docs')
    os.makedirs(os.path.join(docs, 'sub'))
    with open(os.path.join(docs, 'a.txt'), 'wt') as f:
        f.write('aaa')
    with open(os.path.join(docs, 'sub', 'b.txt'), 'wt') as f:
        f.write('bbb')

    chrome = os.path.join(random_path, 'chrome', 'Default')
    os.makedirs(chrome)
    with open(os.path.join(chrome, 'Bookmarks'), 'wt', encoding='utf-8') as f:
        json.dump({'roots': {'bookmark_bar': {'type': 'folder', 'name': 'Bar', 'children': [
            {'type': 'url', 'name': 'Example', 'url': 'https://www.example.com/', 'date_added': '1'}]}}}, f)

    class Env:
        pass
    e = Env()
    e.path = random_path
    e.conf = conffile
    e.docs = docs
    e.chrome = chrome
    e.passwords = os.path.abspath('tests/chrome-password.csv')
    e.profiles = os.path.join(random_path, 'profiles.yml')

    def write(profiles):
        with open(e.profiles, 'wt') as f:
            yaml.safe_dump(profiles, f)
    e.write = write

    def run(*args):
        return CliRunner().invoke(main_cli.profile, list(args))
    e.run_profile_cmd = run

    def invoke(*args):
        return CliRunner().invoke(main_cli.cli, list(args))
    e.invoke = invoke

    def members():
        with open_coffer(conffile, 'test', 'r') as ff:
            return sorted(m.name for m in ff.getmembers())
    e.members = members
    return e


def daily(env, **extra):
    profile = {
        'description': 'daily',
        'steps': [
            {'plugin': 'rsync', 'source': env.docs, 'target': 'docs'},
            {'plugin': 'chrome', 'profile': env.chrome, 'categories': ['bookmarks', 'passwords'],
             'passwords': env.passwords},
        ],
    }
    profile.update(extra)
    return {'daily': profile}


# --------------------------------------------------------------------------
# Parsing and validation
# --------------------------------------------------------------------------

def test_missing_profiles_file_is_empty(random_path):
    assert plib.load_profiles(os.path.join(random_path, 'nothere.yml')) == {}


def test_load_profiles(env):
    env.write(daily(env, coffer='test'))
    profiles = plib.load_profiles(env.profiles)
    prof = profiles['daily']
    assert prof.coffer == 'test'
    assert [s.plugin for s in prof.steps] == ['rsync', 'chrome']
    assert prof.steps[0].index == 1
    assert prof.steps[0].params == {'source': env.docs, 'target': 'docs'}
    assert prof.to_dict()['steps'][0]['plugin'] == 'rsync'
    assert 'daily' in repr(prof)
    assert 'rsync' in repr(prof.steps[0])


@pytest.mark.parametrize('data, message', [
    ('- a\n- b\n', 'mapping of profiles'),
    ('daily: 3\n', 'must be a mapping'),
    ('daily:\n  steps: []\n', "non empty list of 'steps'"),
    ('daily:\n  steps: [rsync]\n', "'plugin' name"),
    ('daily:\n  steps: [{source: x}]\n', "'plugin' name"),
    ('daily:\n  stepz: []\n', 'unknown key'),
    ('daily: [\n', 'not a valid YAML'),
])
def test_bad_profiles_file(random_path, data, message):
    fname = os.path.join(random_path, 'p.yml')
    with open(fname, 'wt') as f:
        f.write(data)
    with pytest.raises(plib.ProfileError, match=message):
        plib.load_profiles(fname)


def test_empty_profiles_file(random_path):
    fname = os.path.join(random_path, 'p.yml')
    with open(fname, 'wt') as f:
        f.write('')
    assert plib.load_profiles(fname) == {}


def test_unknown_profile(env):
    env.write(daily(env))
    with pytest.raises(plib.ProfileError, match='Unknown profile'):
        plib.get_profile('nothere', env.profiles)


def test_validate_ok(env):
    env.write(daily(env))
    steps = plib.validate(plib.get_profile('daily', env.profiles))
    assert [cls.__name__ for _, cls in steps] == ['Rsync', 'Chrome']


@pytest.mark.parametrize('step, message', [
    ({'plugin': 'nothere'}, 'Unknown plugin'),
    # A plugin which is not made for the profiles
    ({'plugin': 'fido'}, 'ProfileInterface'),
    ({'plugin': 'rsync', 'source': 'x', 'bad': 1}, r"unknown parameter\(s\) \['bad'\]"),
    ({'plugin': 'rsync', 'target': 'x'}, r"missing parameter\(s\) \['source'\]"),
])
def test_validate_errors(step, message):
    prof = plib.parse_profile('p', {'steps': [step]})
    with pytest.raises(plib.ProfileError, match=message) as exc:
        plib.validate(prof)
    assert "Profile 'p', step 1" in str(exc.value)


def test_open_mode():
    assert plib.open_mode([]) == 'r'
    classes = [plib.load_plugin('crypt')]
    assert plib.open_mode(classes) == 'r'
    classes.append(plib.load_plugin('rsync'))
    assert plib.open_mode(classes) == 'a'
    assert plib.open_mode(classes, dry=True) == 'r'
    assert plib.open_mode(classes, read_only=True) == 'r'


def test_read_only_mode_refuses_changing_steps(env):
    env.write(daily(env))
    prof = plib.get_profile('daily', env.profiles)
    before = env.members()
    with pytest.raises(plib.ProfileError, match='refuses a step which may change the coffer'):
        plib.validate(prof, read_only=True)
    with pytest.raises(plib.ProfileError, match='refuses a step which may change the coffer'):
        plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof, read_only=True)
    assert env.members() == before


def test_read_only_mode_runs_read_only_plugins(env):
    target = os.path.join(env.path, 'a.txt.enc')
    env.write({'p': {'steps': [
        {'plugin': 'crypt', 'source': os.path.join(env.docs, 'a.txt'), 'target': target},
    ]}})
    prof = plib.get_profile('p', env.profiles)
    steps = plib.validate(prof, read_only=True)
    assert [cls.__name__ for _, cls in steps] == ['Crypt']
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof, read_only=True)
    assert [r.ok for r in results] == [True]
    assert os.path.isfile(target)


def test_plugins_for_profile():
    found = plib.plugins_for_profile()
    assert {'rsync', 'chrome', 'firefox', 'opera', 'password', 'crypt'} <= set(found)
    assert 'fido' not in found


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------

def test_run_profile_lib(env):
    env.write(daily(env))
    prof = plib.get_profile('daily', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert [r.ok for r in results] == [True, True]
    assert any('docs/a.txt' in line for line in results[0].lines)
    assert any('bookmarks: imported 1' in line for line in results[1].lines)
    assert any('passwords: imported 4' in line for line in results[1].lines)
    assert 'docs/a.txt' in env.members()
    assert 'docs/sub/b.txt' in env.members()


def test_run_twice_is_idempotent_for_rsync(env):
    env.write(daily(env))
    prof = plib.get_profile('daily', env.profiles)
    plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert all(r.ok for r in results)
    assert env.members().count('docs/a.txt') == 1


def test_dry_run_changes_nothing(env):
    env.write(daily(env))
    before = env.members()
    prof = plib.get_profile('daily', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof, dry=True)
    assert all(r.ok for r in results)
    assert any('would import' in line for line in results[1].lines)
    assert env.members() == before
    with open_coffer(env.conf, 'test', 'r') as ff, ff.plugin('chrome') as plg:
        assert plg.getmembers() == []


def test_failure_stops_the_profile(env):
    env.write({'p': {'steps': [
        {'plugin': 'rsync', 'source': os.path.join(env.path, 'nothere')},
        {'plugin': 'rsync', 'source': env.docs, 'target': 'docs'},
    ]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert len(results) == 1
    assert results[0].ok is False
    assert 'FileNotFoundError' in results[0].error
    assert 'docs/a.txt' not in env.members()


def test_keep_going(env):
    env.write({'p': {'steps': [
        {'plugin': 'rsync', 'source': os.path.join(env.path, 'nothere')},
        {'plugin': 'rsync', 'source': env.docs, 'target': 'docs'},
    ]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof, keep_going=True)
    assert [r.ok for r in results] == [False, True]
    assert 'docs/a.txt' in env.members()


def test_nothing_is_run_if_a_step_is_invalid(env):
    env.write({'p': {'steps': [
        {'plugin': 'rsync', 'source': env.docs, 'target': 'docs'},
        {'plugin': 'rsync', 'source': env.docs, 'typo': 'x'},
    ]}})
    prof = plib.get_profile('p', env.profiles)
    with pytest.raises(plib.ProfileError, match='step 2'):
        plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert 'docs/a.txt' not in env.members()


def test_user_is_expanded(env, monkeypatch):
    monkeypatch.setenv('HOME', env.path)
    env.write({'p': {'steps': [{'plugin': 'rsync', 'source': '~/docs', 'target': 'docs'}]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert results[0].ok
    assert 'docs/a.txt' in env.members()


def test_password_and_crypt_steps(env):
    target = os.path.join(env.path, 'a.txt.enc')
    clear = os.path.join(env.path, 'a.clear')
    env.write({'p': {'steps': [
        {'plugin': 'password', 'file': env.passwords},
        {'plugin': 'crypt', 'source': os.path.join(env.docs, 'a.txt'), 'target': target},
        {'plugin': 'crypt', 'source': target, 'target': clear, 'action': 'decrypt'},
    ]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert [r.ok for r in results] == [True, True, True]
    with open(clear) as f:
        assert f.read() == 'aaa'
    with open(target, 'rb') as f:
        assert f.read() != b'aaa'
    with open_coffer(env.conf, 'test', 'r') as ff, ff.plugin('password') as plg:
        assert len(plg.getmembers()) == 4


def test_step_parameters_errors(env):
    env.write({'p': {'steps': [
        {'plugin': 'crypt', 'source': 'a', 'target': 'b', 'action': 'nothing'},
        {'plugin': 'chrome', 'profile': env.chrome, 'categories': ['nothing']},
        {'plugin': 'password', 'file': os.path.join(env.path, 'nothere.csv')},
        {'plugin': 'chrome', 'categories': 'passwords', 'passwords': os.path.join(env.path, 'nothere.csv')},
    ]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof, keep_going=True)
    assert [r.ok for r in results] == [False, False, False, False]
    assert "'encrypt' or 'decrypt'" in results[0].error
    assert 'Unknown chrome category' in results[1].error
    assert 'FileNotFoundError' in results[2].error
    assert 'FileNotFoundError' in results[3].error


def test_chrome_passwords_only_needs_no_profile(env):
    env.write({'p': {'steps': [
        {'plugin': 'chrome', 'categories': 'passwords', 'passwords': env.passwords}]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert results[0].ok
    assert results[0].lines == [f'passwords: imported 4 entries from {env.passwords}']


# --------------------------------------------------------------------------
# A new plugin can be used without changing pycoffer
# --------------------------------------------------------------------------

class Hello(CofferPlugin, ProfileInterface):
    desc = 'A plugin of the tests'
    profile_mode = 'r'
    profile_params: ClassVar[dict] = {'who': 'Who to greet.'}
    profile_required = ('who',)

    def profile_run(self, dry=False, who=None):
        return [f'hello {who}' + (' (dry)' if dry else '')]


def test_new_plugin(env, monkeypatch):
    original = Plugin.collect.__func__

    def collect(cls, name=None, group='cofferfile.plugin'):
        if name == 'hello':
            return [Hello]
        return original(cls, name=name, group=group)
    monkeypatch.setattr(Plugin, 'collect', classmethod(collect))

    env.write({'p': {'steps': [{'plugin': 'hello', 'who': 'world'}]}})
    prof = plib.get_profile('p', env.profiles)
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof)
    assert results[0].lines == ['hello world']
    results = plib.run_profile(lambda mode: open_coffer(env.conf, 'test', mode), prof, dry=True)
    assert results[0].lines == ['hello world (dry)']

    base = ProfileInterface()
    with pytest.raises(NotImplementedError):
        base.profile_run()


def test_plugin_must_inherit_the_interface(monkeypatch):
    class NotForProfiles(CofferPlugin):
        pass
    monkeypatch.setattr(Plugin, 'collect', classmethod(lambda cls, name=None, group='x': [NotForProfiles]))
    with pytest.raises(plib.ProfileError, match='ProfileInterface'):
        plib.load_plugin('x')
    monkeypatch.setattr(Plugin, 'collect', classmethod(lambda cls, name=None, group='x': [int]))
    with pytest.raises(plib.ProfileError, match='not a subclass'):
        plib.load_plugin('x')
    monkeypatch.setattr(Plugin, 'collect', classmethod(lambda cls, name=None, group='x': []))
    with pytest.raises(plib.ProfileError, match='found 0 matches'):
        plib.load_plugin('x')


def test_collect_profile():
    names = {plg.__name__ for plg in Plugin.collect_profile()}
    assert {'Rsync', 'Chrome', 'Password', 'Crypt'} <= names
    assert 'Fido' not in names


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def test_cli_ls_show_check_plugins(env):
    env.write(daily(env, coffer='test'))
    result = env.run_profile_cmd('ls', '-P', env.profiles)
    assert result.exit_code == 0, result.output
    assert 'daily test rsync,chrome daily' in result.output

    result = env.run_profile_cmd('show', '-P', env.profiles, 'daily')
    assert result.exit_code == 0
    shown = yaml.safe_load(result.output)
    assert shown['daily']['steps'][0]['plugin'] == 'rsync'
    assert shown['daily']['coffer'] == 'test'

    result = env.run_profile_cmd('check', '-P', env.profiles)
    assert result.exit_code == 0
    assert '1 profile(s) valid' in result.output
    result = env.run_profile_cmd('check', '-P', env.profiles, 'daily')
    assert result.exit_code == 0

    result = env.run_profile_cmd('plugins')
    assert result.exit_code == 0
    assert 'rsync' in result.output
    assert 'source (required)' in result.output
    assert 'fido' not in result.output


def test_cli_errors(env):
    env.write({'bad': {'steps': [{'plugin': 'nothere'}]}})
    for args in (['show', 'nothere'], ['check'], ['check', 'bad'], ['run', 'bad'], ['run', 'nothere']):
        result = env.run_profile_cmd(*args, '-P', env.profiles) if args[0] != 'run' else \
            env.run_profile_cmd('run', '--conf', env.conf, '--coffer', 'test', '-P', env.profiles, args[1])
        assert result.exit_code == 1, (args, result.output)
        assert 'Error' in result.output

    with open(env.profiles, 'wt') as f:
        f.write('- x\n')
    result = env.run_profile_cmd('ls', '-P', env.profiles)
    assert result.exit_code == 1


def test_cli_run(env):
    env.write(daily(env))
    result = env.run_profile_cmd('run', '--conf', env.conf, '--coffer', 'test', '-P', env.profiles, 'daily')
    assert result.exit_code == 0, result.output
    assert '[1/2] rsync' in result.output
    assert '[2/2] chrome' in result.output
    assert 'passwords: imported 4' in result.output
    assert 'docs/a.txt' in env.members()


def test_cli_run_dry(env):
    env.write(daily(env))
    before = env.members()
    result = env.run_profile_cmd('run', '--conf', env.conf, '--coffer', 'test', '-P', env.profiles,
        'daily', '--dry')
    assert result.exit_code == 0, result.output
    assert 'would import' in result.output
    assert env.members() == before


def test_cli_run_read_only(env):
    env.write(daily(env))
    before = env.members()
    result = env.run_profile_cmd('run', '--conf', env.conf, '--coffer', 'test', '-P', env.profiles,
        'daily', '--read-only')
    assert result.exit_code != 0
    assert 'refuses a step which may change the coffer' in result.output
    assert env.members() == before


def test_cli_run_uses_the_coffer_of_the_profile(env):
    env.write(daily(env, coffer='test'))
    # The default coffer of the command line is not 'test' : the profile wins
    result = env.run_profile_cmd('run', '--conf', env.conf, '-P', env.profiles, 'daily')
    assert result.exit_code == 0, result.output
    assert 'docs/a.txt' in env.members()


def test_cli_run_coffer_option_wins(env):
    env.write(daily(env, coffer='nothere'))
    result = env.run_profile_cmd('run', '--conf', env.conf, '--coffer', 'test', '-P', env.profiles, 'daily')
    assert result.exit_code == 0, result.output
    assert 'docs/a.txt' in env.members()


def test_cli_run_failure(env):
    env.write({'p': {'steps': [
        {'plugin': 'rsync', 'source': os.path.join(env.path, 'nothere')},
        {'plugin': 'rsync', 'source': env.docs, 'target': 'docs'},
    ]}})
    args = ['run', '--conf', env.conf, '--coffer', 'test', '-P', env.profiles, 'p']
    result = env.run_profile_cmd(*args)
    assert result.exit_code == 1
    assert 'ERROR FileNotFoundError' in result.output
    assert '1 step(s) not run' in result.output
    assert 'docs/a.txt' not in env.members()

    result = env.run_profile_cmd(*args, '--keep-going')
    assert result.exit_code == 1
    assert 'ERROR FileNotFoundError' in result.output
    assert 'not run' not in result.output
    assert 'docs/a.txt' in env.members()


def test_profile_is_in_the_main_command():
    from pycoffer import main
    assert 'profile' in main.cli.list_commands(None)
