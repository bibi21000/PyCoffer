"""Restricted pickle : load data from a coffer without running foreign code.

``pickle`` (and ``dill``) can execute anything while loading : a booby-trapped
object stored in a coffer (a plugin store for example) runs code as soon as it
is read. Knowing the key is enough to write such an object, so this matters
for a shared coffer, a leaked key or a coffer received from someone else.

Here, only an explicit allow-list of globals can be resolved while loading :

- the plain builtin types (``dict``, ``list``, ``tuple``, ``set``, ...),
- the ``datetime`` types, ``OrderedDict`` and ``Decimal``,
- the classes explicitly given by the caller (``allowed``). A plugin gives
  its data classes with ``FilePlugin.store_classes``.

Anything else (functions, ``os.system``, ``builtins.eval``, any other class)
is refused with an :class:`UnsafePickleError`, **before** being called.

Data are still dumped with the standard ``pickle`` module : ``dill`` can
serialize objects (lambdas, local classes, ...) which could never be loaded
back by a restricted loader.
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import pickle  # nosec B403 : only used through the restricted Unpickler below

# (module, name) which are always allowed : data only, no behavior.
SAFE_GLOBALS = frozenset({
    ('builtins', 'bool'),
    ('builtins', 'bytearray'),
    ('builtins', 'bytes'),
    ('builtins', 'complex'),
    ('builtins', 'dict'),
    ('builtins', 'float'),
    ('builtins', 'frozenset'),
    ('builtins', 'int'),
    ('builtins', 'list'),
    ('builtins', 'set'),
    ('builtins', 'str'),
    ('builtins', 'tuple'),
    ('collections', 'OrderedDict'),
    ('datetime', 'date'),
    ('datetime', 'datetime'),
    ('datetime', 'time'),
    ('datetime', 'timedelta'),
    ('datetime', 'timezone'),
    ('decimal', 'Decimal'),
})


class UnsafePickleError(pickle.UnpicklingError):
    """The data tries to load something which is not in the allow-list."""


class RestrictedUnpickler(pickle.Unpickler):
    """An ``Unpickler`` which only resolves the globals of an allow-list."""

    def __init__(self, file, allowed=(), **kwargs):
        """Constructor.

        :param file: A binary file object to read from.
        :param allowed: The classes (not names) which can be loaded, in
            addition to the safe builtin types.
        """
        super().__init__(file, **kwargs)
        self._allowed = {}
        for cls in allowed:
            if not isinstance(cls, type):
                raise TypeError(f"allowed must contain classes, not {cls!r}")
            self._allowed[(cls.__module__, cls.__qualname__)] = cls

    def find_class(self, module, name):
        """Resolve a global, only if allowed."""
        # Exact match only : a dotted name ('dict.fromkeys', 'os.system', ...)
        # or any other module never matches.
        if (module, name) in self._allowed:
            return self._allowed[(module, name)]
        if (module, name) in SAFE_GLOBALS:
            return super().find_class(module, name)
        raise UnsafePickleError(f"Loading {module}.{name} is forbidden")


def load(file, allowed=()):
    """Load an object from a binary file, restricted to the allow-list."""
    return RestrictedUnpickler(file, allowed=allowed).load()


def dump(data, file):
    """Dump an object to a binary file (standard pickle)."""
    pickle.dump(data, file)
