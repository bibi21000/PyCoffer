"""Safety and robustness of the plugin system (S4)

- the pickle of a coffer is loaded with an allow-list (no code execution),
- a plugin which can't be loaded doesn't break the others,
- what is found in the entry points is checked before being used.
"""
import datetime
import io
import os
import pickle
from collections import OrderedDict
from decimal import Decimal

import pytest

from pycoffer import safepickle
from pycoffer.coffers.bank import CofferBank
from pycoffer.coffers.null import CofferNull
from pycoffer.plugins import (
    CATEGORIES,
    FilePlugin,
    OtherPlugin,
    Plugin,
    PluginError,
    PluginInfo,
    PluginNotFoundError,
)
from pycoffer.plugins.password import Password, PasswordInfo, PasswordInfoPublic
from pycoffer.safepickle import UnsafePickleError

pytestmark = pytest.mark.filterwarnings('ignore::pycoffer.InsecureCofferWarning')


class Point:
    """A user class, only loadable when allowed"""
    def __init__(self, x=0):
        self.x = x


def roundtrip(obj, allowed=()):
    buf = io.BytesIO()
    safepickle.dump(obj, buf)
    buf.seek(0)
    return safepickle.load(buf, allowed=allowed)


def raw_load(payload, allowed=()):
    return safepickle.load(io.BytesIO(payload), allowed=allowed)


# --------------------------------------------------------------------------
# Restricted loading
# --------------------------------------------------------------------------

def test_safe_types_roundtrip():
    value = {
        'a': [1, 2.5, None, True, 3 + 4j],
        'b': (b'bytes', 'é', bytearray(b'x')),
        'c': {1, 2}, 'd': frozenset({3}),
        'e': datetime.datetime(2026, 12, 10, 8, 30),
        'f': datetime.date(2026, 12, 10),
        'g': datetime.timedelta(hours=3),
        'h': datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
        'i': OrderedDict(x=1), 'j': Decimal('1.5'),
    }
    assert roundtrip(value) == value


def test_declared_class_roundtrip_and_refused_otherwise():
    obj = roundtrip(Point(3), allowed=[Point])
    assert isinstance(obj, Point) and obj.x == 3
    with pytest.raises(UnsafePickleError):
        roundtrip(Point(3))


class _Rce:
    def __init__(self, target):
        self.target = target

    def __reduce__(self):
        return self.target


@pytest.mark.parametrize('target', [
    (os.system, ('echo pwned',)),
    (eval, ('1+1',)),
    (exec, ('x=1',)),
    (open, ('/tmp/x', 'w')),
    (getattr, (dict, 'fromkeys')),
    (__import__, ('os',)),
    (pickle.loads, (b'.',)),
])
def test_dangerous_globals_are_refused(target):
    with pytest.raises(UnsafePickleError):
        roundtrip(_Rce(target))


def test_refuses_before_calling(tmp_path):
    proof = tmp_path / 'proof'
    with pytest.raises(UnsafePickleError):
        roundtrip(_Rce((open, (str(proof), 'w'))))
    assert not proof.exists()


def test_dotted_names_never_match():
    # protocol 4 STACK_GLOBAL with a qualified name
    payload = b'\x80\x04\x8c\x08builtins\x8c\x0bdict.keys..\x93.'
    with pytest.raises(UnsafePickleError):
        raw_load(payload)
    with pytest.raises(UnsafePickleError):
        raw_load(b'cos\nsystem\n.')


def test_allowed_must_be_classes():
    with pytest.raises(TypeError):
        safepickle.RestrictedUnpickler(io.BytesIO(b'.'), allowed=[print])


def test_coffer_pickle_load_allowed(random_path):
    fname = os.path.join(random_path, 'a.coffer')
    keys = CofferBank.gen_params()
    with CofferBank(fname, mode='w', **keys) as ff:
        ff.pickle_dump({'p': Point(7)}, 'pts')
    with CofferBank(fname, mode='r', **keys) as ff:
        with pytest.raises(UnsafePickleError):
            ff.pickle_load('pts')
        assert ff.pickle_load('pts', allowed=[Point])['p'].x == 7


# --------------------------------------------------------------------------
# Password plugin
# --------------------------------------------------------------------------

def test_password_plugin_roundtrip_with_restricted_loading(random_path):
    fname = os.path.join(random_path, 'p.coffer')
    keys = CofferBank.gen_params()
    with CofferBank(fname, mode='w', **keys) as ff, ff.plugin('password') as plg:
        plg.add(PasswordInfo(name='n', username='u', password='secret', owner='o'))
    with CofferBank(fname, mode='r', **keys) as ff, ff.plugin('password') as plg:
        assert plg.get(('o', 'n')).password == 'secret'
        assert isinstance(plg.get(('o', 'n')).ctime, datetime.datetime)
        assert all(isinstance(m, PasswordInfoPublic) for m in plg.getmembers())


@pytest.mark.parametrize('store', [
    [1, 2],
    {'k': 1},
    {('o', 'n'): 'not an info'},
    {('o',): PasswordInfo(name='n')},
])
def test_password_store_is_validated(store):
    with pytest.raises(ValueError):
        Password().store_load(store)


def test_password_store_with_foreign_class_in_coffer_is_refused(random_path):
    from pycoffer.safepickle import UnsafePickleError
    fname = os.path.join(random_path, 'f.coffer')
    keys = CofferBank.gen_params()
    with CofferBank(fname, mode='w', **keys) as ff:
        ff.pickle_dump({('o', 'n'): Point()}, Password.arcname)
    with CofferBank(fname, mode='a', **keys) as ff:
        with pytest.raises(UnsafePickleError):
            with ff.plugin('password'):
                pass


def test_plugin_info_to_dict_is_a_copy():
    info = PluginInfo(name='n')
    info.to_dict()['name'] = 'changed'
    assert info.name == 'n'


def test_store_allowed_always_has_plugin_info():
    assert PluginInfo in FilePlugin.store_allowed()
    assert set(Password.store_allowed()) >= {PluginInfo, PasswordInfo, PasswordInfoPublic}


# --------------------------------------------------------------------------
# Plugin loading
# --------------------------------------------------------------------------

class _EP:
    def __init__(self, name, load):
        self.name, self.value, self._load = name, 'x:' + name, load

    def load(self):
        return self._load()


def _fake_entry_points(monkeypatch, groups):
    class Eps(dict):
        @property
        def groups(self):
            return set(self)

    def entry_points(group=None):
        eps = Eps(groups)
        return eps if group is None else groups.get(group, [])

    monkeypatch.setattr(Plugin, '_imp_metadata', type('M', (), {'entry_points': staticmethod(entry_points)}), raising=False)


def _broken():
    raise ImportError('missing dependency')


def test_collect_skips_broken_plugin_when_listing(monkeypatch, caplog):
    _fake_entry_points(monkeypatch, {'cofferfile.plugin': [
        _EP('good', lambda: Password), _EP('bad', _broken)]})
    assert Plugin.collect() == [Password]
    assert 'bad' in caplog.text


def test_collect_raises_when_the_broken_plugin_is_asked(monkeypatch):
    _fake_entry_points(monkeypatch, {'cofferfile.plugin': [_EP('bad', _broken)]})
    with pytest.raises(PluginError, match='missing dependency'):
        Plugin.collect(name='bad')


def test_collect_group_boundary(monkeypatch):
    _fake_entry_points(monkeypatch, {
        'cofferfile.plugin': [_EP('a', lambda: Password)],
        'cofferfile.plugin.extra': [_EP('b', lambda: Password)],
        'cofferfile.plugins_evil': [_EP('c', lambda: Password)],
        'cofferfile.pluginX': [_EP('d', lambda: Password)],
    })
    assert len(Plugin.collect()) == 2
    assert Plugin.collect(name='c') == []
    assert Plugin.collect(name='d') == []


def test_plugin_not_found_is_an_index_error(random_path):
    with CofferNull(os.path.join(random_path, 'n.coffer'), mode='w') as ff:
        with pytest.raises(PluginNotFoundError), ff.plugin('nothere'):
            pass
        with pytest.raises(IndexError), ff.plugin('nothere'):
            pass


def test_plugin_must_be_a_plugin_subclass(random_path, mocker):
    class NotAPlugin:
        category = 'other'

    with CofferNull(os.path.join(random_path, 'v.coffer'), mode='w') as ff:
        mocker.patch.object(Plugin, 'collect', return_value=[NotAPlugin])
        with pytest.raises(PluginError, match='not a subclass'), ff.plugin('x'):
            pass
        mocker.patch.object(Plugin, 'collect', return_value=['a string'])
        with pytest.raises(PluginError), ff.plugin('x'):
            pass


def test_plugin_unknown_category_is_a_clear_error(random_path, mocker):
    class Weird(OtherPlugin):
        category = 'weird'

    with CofferNull(os.path.join(random_path, 'c.coffer'), mode='w') as ff:
        mocker.patch.object(Plugin, 'collect', return_value=[Weird])
        with pytest.raises(PluginError, match='unknown category'):
            with ff.plugin('x'):
                pass
    assert set(CATEGORIES) == {'coffer', 'file', 'other', 'auth'}
