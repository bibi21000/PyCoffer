"""CofferSurvival : the survival type of coffer (see SURVIVAL_KEY.md)

A CofferStore with a creation policy which makes the coffer decodable in the
long run. Same bytes, same crypto (Nacl SecretBox / XSalsa20-Poly1305) : no
new cryptography, no framing change. The type only refuses what could make
the coffer unreadable by the survival extractor (layer 3) :

- one cryptor, one KDF profile, pinned in the configuration : the KDF profile
  is not stored in the encrypted files, a default profile would silently
  follow the future strengthenings of the library ;
- the cipher suite and the chunk format are pinned too (see SurvivalCryptor)
  : the installed naclfile may bump its current suite (header AAD binding,
  ...), the survival extractor decodes the original framing only ;
- the legacy format is refused ;
- reproducible defaults (compression level, chunking) are the ones of
  CofferStore and can't be overridden.

Register it in pyproject.toml :

    [project.entry-points."cofferfile.coffer"]
    survival = "pycoffer.coffers.survival:CofferSurvival"

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os
import tarfile

import naclfile
import pyzstd
from cofferfile.zstd import clean_level_or_option
from naclfile import CHUNK_SIZE, NaclCryptor
from naclfile.tar import TarFile as TarZstdNaclFile
from naclfile.zstd import NaclFile as ZstdNaclFile

from pycoffer.coffers.store import CofferStore

SURVIVAL_SUITE = 0
"""The cipher suite of the survival coffers, pinned forever.

The survival extractor (layer 3, ``extractor/extractor.c``) decodes only
this suite : plain Nacl SecretBox (XSalsa20-Poly1305) on the chunk payload,
without header authentication. Newer naclfile releases may write another
suite (a header AAD binding, ...): survival coffers never follow them.
"""

SURVIVAL_CHUNK_FORMAT = 1
"""The chunk format of the survival coffers, pinned forever (see
``cofferfile.formats``). The extractor refuses the legacy format 0 and
any newer one."""


class SurvivalCryptor(NaclCryptor):
    """The nacl cryptor pinned on the survival framing.

    Whatever the installed naclfile writes by default (its current suite
    evolves with the library), this cryptor always writes the exact bytes
    the survival extractor decodes : cipher suite :data:`SURVIVAL_SUITE`
    (plain SecretBox, no header AAD) and chunk format
    :data:`SURVIVAL_CHUNK_FORMAT`. Any other format is refused.
    """

    SUITE_VERSION = SURVIVAL_SUITE
    AAD_SUITE = None

    def __init__(self, *args, **kwargs):
        format_version = kwargs.pop('format_version', None)
        if format_version is None:
            format_version = SURVIVAL_CHUNK_FORMAT
        if format_version != SURVIVAL_CHUNK_FORMAT:
            raise ValueError("survival coffers pin the chunk format "
                f"{SURVIVAL_CHUNK_FORMAT}, not {format_version!r}")
        kwargs['format_version'] = format_version
        super().__init__(*args, **kwargs)


class SurvivalNaclFile(naclfile.NaclFile):
    """The chunked nacl file of the survival coffers.

    naclfile resolves its cryptor by name (``cryptor='nacl'``) with no way
    to inject another one: intercept :meth:`cryptor_factory` to always
    return :class:`SurvivalCryptor`.
    """

    def cryptor_factory(self, name=None):
        return SurvivalCryptor


class SurvivalZstdNaclFile(ZstdNaclFile):
    """The zstd compressed nacl file of the survival coffers.

    Same as ``naclfile.zstd.NaclFile``, but the inner chunked file is a
    :class:`SurvivalNaclFile` (the pinned cryptor).
    """

    def __init__(self, filename=None, mode='r', fileobj=None,
            level_or_option=None, zstd_dict=None,
            secret_key=None, **kwargs):
        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        chunk_size = kwargs.pop('chunk_size', CHUNK_SIZE)
        self.nacl_file = SurvivalNaclFile(filename, mode, fileobj=fileobj,
            secret_key=secret_key, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy,
            **kwargs)
        try:
            pyzstd.ZstdFile.__init__(self, self.nacl_file, zstd_dict=zstd_dict,
                level_or_option=clean_level_or_option(level_or_option, mode=mode),
                mode=mode, **kwargs)
        except Exception:
            self.nacl_file.close()
            raise


class SurvivalTarFile(TarZstdNaclFile):
    """The tar container of the survival coffers.

    Same as ``naclfile.tar.TarFile``, but the compressed file is a
    :class:`SurvivalZstdNaclFile` (the pinned cryptor).
    """

    def __init__(self, name=None, mode='r', fileobj=None, secret_key=None,
            **kwargs):
        kwargs.pop('cryptor', None)
        level_or_option = kwargs.pop('level_or_option', None)
        zstd_dict = kwargs.pop('zstd_dict', None)
        chunk_size = kwargs.pop('chunk_size', CHUNK_SIZE)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        self.nacl_file = SurvivalZstdNaclFile(name, mode, fileobj=fileobj,
            secret_key=secret_key, level_or_option=level_or_option,
            zstd_dict=zstd_dict, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy,
            **kwargs)
        try:
            tarfile.TarFile.__init__(self, fileobj=self.nacl_file,
                mode=mode.replace('b', ''), **kwargs)
        except Exception:
            self.nacl_file.close()
            raise


class CofferSurvival(CofferStore):
    """A CofferStore with the survival policy (see SURVIVAL_KEY.md).

    The container is encrypted with Nacl (naclfile, SecretBox) : the only
    cryptor the survival extractor decodes. Everything which could drift
    over time is pinned at creation.
    """

    kdf_profile = 3
    """The pinned KDF profile of the survival coffers (naclfile profile 3 :
    argon2id, 8 passes, 512 MiB). Pinned explicitly because the profile is
    not stored in the encrypted files."""

    container_class = SurvivalTarFile
    """The pinned container of the survival coffers (see SurvivalCryptor):
    the cipher suite and the chunk format never follow the library."""

    def __init__(self, filename=None, mode=None, fileobj=None,
            auto_flush=False, backup=None,
            coffer_key=None,
            **kwargs):
        """Constructor of CofferSurvival.

        Same arguments as CofferStore. The legacy format is refused, even
        when explicitly asked (``allow_legacy=True`` raises).
        """
        allow_legacy = kwargs.pop('allow_legacy', False)
        if allow_legacy is True:
            raise ValueError("survival coffers refuse the legacy format")
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            auto_flush=auto_flush, backup=backup,
            coffer_key=coffer_key,
            **kwargs)

    def __repr__(self):
        """A repr of the survival coffer"""
        s = repr(self.filename)
        return '<CofferSurvival ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    @classmethod
    def gen_params(cls):
        """Generate params for a new survival coffer : keys and pinned
        KDF profile (as a dict)."""
        params = super().gen_params()
        params['coffer_kdf_profile'] = cls.kdf_profile
        return params

    @classmethod
    def derive(cls, config):
        """Derive a config, with the pinned KDF profile (mandatory).

        The profile is not stored in the encrypted files : a survival coffer
        can't rely on the default profile of the installed library. Only the
        pinned profile (:attr:`kdf_profile`) is accepted.
        """
        if config.get('coffer_kdf_profile') is None:
            raise ValueError("survival coffers require 'coffer_kdf_profile' "
                f"in their configuration (pinned to {cls.kdf_profile})")
        if config['coffer_kdf_profile'] != cls.kdf_profile:
            raise ValueError(f"survival coffers pin the KDF profile "
                f"{cls.kdf_profile}, not {config['coffer_kdf_profile']!r}")
        return super().derive(config)


def open(filename, mode="rb",
        auto_flush=False, backup=None,
        coffer_key=None,
        **kwargs):
    """Open a CofferSurvival file in binary mode.

    Same contract as :func:`pycoffer.coffers.store.open`.
    """
    if "t" in mode:
        raise ValueError(f"Invalid mode: {mode!r}")

    if isinstance(filename, (str, bytes, os.PathLike)):
        binary_file = CofferSurvival(filename, mode=mode,
            coffer_key=coffer_key,
            **kwargs)
    elif hasattr(filename, "read") or hasattr(filename, "write"):
        binary_file = CofferSurvival(None, mode=mode, fileobj=filename,
            coffer_key=coffer_key,
            **kwargs)
    else:
        raise TypeError("filename must be a str or bytes object, or a file")

    return binary_file
