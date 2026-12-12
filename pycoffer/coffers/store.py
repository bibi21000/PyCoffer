"""CofferStore : fast and small

- Coffer encryption with Nacl
- File compression with Pyzstd
- Autoflush disable : close coffer or call flush to write update to coffer file.
- Files are store in clear in temp directory

Usage:

- Archiving : can use external zstd dict to maximize data compression

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os

from naclfile import NaclCryptor
from naclfile.tar import TarFile as TarZstdNaclFile
from naclfile.zstd import open as nacl_open
from pyzstd import CParameter
from pyzstd import open as zstd_open

from pycoffer import Coffer


class CofferStore(Coffer):
    chunked_container = True
    """Container encrypted with Nacl (naclfile), files only compressed in the temporary directory."""

    container_class = TarZstdNaclFile
    """The container class (a naclfile tar). Subclasses may pin another one
    (CofferSurvival pins a container whose cipher suite never drifts)."""

    def __init__(self, filename=None, mode=None, fileobj=None,
            auto_flush=False, backup=None,
            coffer_key=None,
            **kwargs):
        """Constructor for the CofferStore class.

        At least one of fileobj and filename must be given a
        non-trivial value.

        The new class instance is based on fileobj, which can be a regular
        file, an io.BytesIO object, or any other object which simulates a file.
        It defaults to None, in which case filename is opened to provide
        a file object.

        When fileobj is not None, the filename argument is only used to be
        included in the gzip file header, which may include the original
        filename of the uncompressed file.  It defaults to the filename of
        fileobj, if discernible; otherwise, it defaults to the empty string,
        and in this case the original filename is not included in the header.

        The mode argument can be any of 'r', 'rb', 'a', 'ab', 'w', 'wb', 'x', or
        'xb' depending on whether the file will be read or written.  The default
        is the mode of fileobj if discernible; otherwise, the default is 'rb'.
        A mode of 'r' is equivalent to one of 'rb', and similarly for 'w' and
        'wb', 'a' and 'ab', and 'x' and 'xb'.

        The aes_key argument is the AES key used to crypt/decrypt data.
        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        Files are stored in clear mode when opening archive (in a directory in /tmp).
        You can give a "secured open" command to avoid that (in dev)

        Everytime data are written in archive, it is flushed to file : this means
        that the archive is compressed and encrypted. You can change this with auto_flush.
        Data will be flushed only on close.

        This store is thread safe, this allows you to flush from a timer for example.

        If you want to backup archive before flushing it, pass the extension to this parameter.
        """
        allow_legacy = kwargs.pop('allow_legacy', False)
        if 'r' in mode:
            secure_params = {
            }
        else:
            secure_params = {
                'level_or_option' : {
                    CParameter.compressionLevel : 12,
                }
            }
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            auto_flush=auto_flush, backup=backup,
            secure_open=zstd_open, secure_params=secure_params,
            container_class=self.container_class,
            container_params={'secret_key': coffer_key, 'allow_legacy': allow_legacy is True},
            allow_legacy=allow_legacy,
            **kwargs)

    def __repr__(self):
        """A repr of the store"""
        s = repr(self.filename)
        return '<CofferStore ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    @classmethod
    def gen_params(cls):
        """Generate params for a new store : keys, ... as a dict"""
        from nacl import utils
        from nacl.secret import SecretBox
        return {
            "coffer_key": utils.random(SecretBox.KEY_SIZE),
        }

    def crypt_open(self, filename, mode='r', **kwargs):
        """Return an encrypting open function, to encrypt external files for example.
        Use keys of the coffer."""
        return nacl_open(filename, mode=mode, **self.container_params, **kwargs)

    @classmethod
    def derive(cls, config):
        """Derive a config.

        The key depends on the KDF profile of the cryptor (aesfile, naclfile),
        which is not stored in the encrypted files. Put 'coffer_kdf_profile'
        and/or 'secure_kdf_profile' in the config to pin it (otherwise the
        default profile of the installed library is used)."""
        _, config['coffer_key'] = NaclCryptor.derive(config['coffer_hmac'], salt=config['coffer_salt'],
            profile=config.get('coffer_kdf_profile'))
        config['secure_key'] = None
        return config


def open(filename, mode="rb",
        auto_flush=False, backup=None,
        coffer_key=None,
        **kwargs):
    """Open a CofferStore file in binary mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    For binary mode, this function is equivalent to the CofferStore constructor:
    CofferStore(filename, mode, aes_key). In this case, the encoding, errors
    and newline arguments must not be provided.


    """
    if "t" in mode:
        raise ValueError(f"Invalid mode: {mode!r}")

    if isinstance(filename, (str, bytes, os.PathLike)):
        binary_file = CofferStore(filename, mode=mode,
            coffer_key=coffer_key,
            **kwargs)
    elif hasattr(filename, "read") or hasattr(filename, "write"):
        binary_file = CofferStore(None, mode=mode, fileobj=filename,
            coffer_key=coffer_key,
            **kwargs)
    else:
        raise TypeError("filename must be a str or bytes object, or a file")

    return binary_file
