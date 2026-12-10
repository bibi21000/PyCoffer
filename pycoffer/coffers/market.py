"""MarketStore :

.. warning::
    **For tests only : do not use it for real-world data** (see S11 in
    SECURITY_AUDIT.md). Only the **content** of the files is encrypted :

    - names, sizes and dates of the files are **public** (readable without the key),
    - the structure of the container is **not authenticated** : without the key,
      an attacker can remove or swap a file and nothing detects it.

    Use ``CofferBank`` or ``CofferStore`` for data which matter. Opening a
    ``CofferMarket`` emits an :class:`pycoffer.InsecureCofferWarning`.

- File encyption with Nacl
- Coffer compression with Pyzstd
- Autoflush disable : close coffer or call flush to write update to coffer file.

Usage:

- Tests, benchmarks, archiving non confidential big files

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os

from cofferfile.zstd import ZstdTarFile
from naclfile import NaclCryptor
from naclfile.zstd import open as nacl_open
from pyzstd import CParameter

from pycoffer import Coffer


class CofferMarket(Coffer):
    """Container only compressed (zstd), the content of each file is encrypted with Nacl.

    .. warning::
        **For tests only, never for real-world data.**
        Names, sizes and dates of the files are not encrypted, and the
        container is not authenticated : a file can be removed or swapped
        without the key and without any error. Use ``CofferBank`` or
        ``CofferStore`` instead. An :class:`pycoffer.InsecureCofferWarning`
        is emitted when a ``CofferMarket`` is opened.
    """

    chunked_members = True

    insecure_warning = (
        "CofferMarket is for tests only and must not be used in the real world : "
        "names, sizes and dates of the files are public and the structure of the "
        "coffer is not authenticated (a file can be removed or swapped without the key). "
        "Use CofferBank or CofferStore."
    )

    def __init__(self, filename=None, mode=None, fileobj=None,
            auto_flush=False, backup=None,
            secure_key=None,
            **kwargs):
        """Constructor for the CofferMarket class.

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

        The secret_key argument is the Nacl key used to crypt/decrypt data.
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
                'secret_key' : secure_key,
            }
            container_params = {
            }
        else:
            secure_params = {
                'secret_key' : secure_key,
                'level_or_option' : {
                    CParameter.compressionLevel : 12,
                }
            }
            container_params = {
                'level_or_option' : {
                    CParameter.compressionLevel : 12,
                }
            }
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            auto_flush=auto_flush, backup=backup,
            secure_open=nacl_open,
            secure_params={**secure_params, 'allow_legacy': allow_legacy is True},
            container_class=ZstdTarFile, container_params=container_params,
            allow_legacy=allow_legacy,
            **kwargs)

    def __repr__(self):
        """A repr of the store"""
        s = repr(self.filename)
        return '<CofferMarket ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    @classmethod
    def gen_params(cls):
        """Generate params for a new store : keys, ... as a dict"""
        from nacl import utils
        from nacl.secret import SecretBox
        return {
            "secure_key": utils.random(SecretBox.KEY_SIZE),
        }

    def crypt_open(self, filename, mode='r', **kwargs):
        """Return an encrypting open function, to encrypt external files for example.
        Use keys of the coffer."""
        return nacl_open(filename, mode=mode, **self.secure_params, **kwargs)

    @classmethod
    def derive(cls, config):
        """Derive a config.

        The key depends on the KDF profile of the cryptor (aesfile, naclfile),
        which is not stored in the encrypted files. Put 'coffer_kdf_profile'
        and/or 'secure_kdf_profile' in the config to pin it (otherwise the
        default profile of the installed library is used)."""
        _, config['secure_key'] = NaclCryptor.derive(config['secure_hmac'], salt=config['secure_salt'],
            profile=config.get('secure_kdf_profile'))
        config['coffer_key'] = None
        return config


def open(filename, mode="rb",
        auto_flush=False, backup=None,
        secure_key=None,
        **kwargs):
    """Open a CofferMarket file in binary mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    For binary mode, this function is equivalent to the CofferMarket constructor:
    CofferMarket(filename, mode, secret_key). In this case, the encoding, errors
    and newline arguments must not be provided.


    """
    if "t" in mode:
        raise ValueError(f"Invalid mode: {mode!r}")

    if isinstance(filename, (str, bytes, os.PathLike)):
        binary_file = CofferMarket(filename, mode=mode,
            secure_key=secure_key,
            **kwargs)
    elif hasattr(filename, "read") or hasattr(filename, "write"):
        binary_file = CofferMarket(None, mode=mode, fileobj=filename,
            secure_key=secure_key,
            **kwargs)
    else:
        raise TypeError("filename must be a str or bytes object, or a file")

    return binary_file
