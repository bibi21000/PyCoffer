"""NullStore :

.. warning::
    **For tests only : do not use it for real-world data.** Nothing is
    encrypted nor authenticated (compression only) : anybody can read and
    modify the coffer. Opening a ``CofferNull`` emits an
    :class:`pycoffer.InsecureCofferWarning`.

- No encyption at all !!! for testing only
- Coffer compression with Pyzstd
- Files use internal open
- Autoflush disable : close coffer or call flush to write update to coffer file.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import builtins
import os

from cofferfile.zstd import ZstdTarFile

from pycoffer import Coffer


class CofferNull(Coffer):
    """A coffer without any encryption (compression only) : for tests, never for secrets.

    .. warning::
        **For tests only, never for real-world data.** The coffer is readable
        and modifiable by anybody. An :class:`pycoffer.InsecureCofferWarning`
        is emitted when a ``CofferNull`` is opened.
    """

    insecure_warning = (
        "CofferNull is for tests only and must not be used in the real world : "
        "nothing is encrypted nor authenticated (compression only). "
        "Use CofferBank or CofferStore."
    )

    def __init__(self, filename=None, mode=None, fileobj=None,
            auto_flush=False, backup=None, **kwargs):
        """Constructor for the CofferNull class.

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

        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        Everytime data are written in archive, it is flushed to file : this means
        that the archive is compressed and encrypted. You can change this with auto_flush.
        Data will be flushed only on close.

        This store is thread safe, this allows you to flush from a timer for example.

        If you want to backup archive before flushing it, pass the extension to this parameter.
        """
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            auto_flush=auto_flush, backup=backup,
            container_class=ZstdTarFile, container_params={},
            **kwargs)

    def __repr__(self):
        """A repr of the store"""
        s = repr(self.filename)
        return '<CofferNull ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    def crypt_open(self, filename, mode='r', **kwargs):
        """Return an encrypting open function, to encrypt external files for example.
        Use keys of the coffer."""
        return builtins.open(filename, mode=mode, **kwargs)

def open(filename, mode="rb",
        auto_flush=False, backup=None,
        **kwargs):
    """Open a CofferNull file in binary mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    For binary mode, this function is equivalent to the CofferNull constructor:
    CofferNull(filename, mode). In this case, the encoding, errors
    and newline arguments must not be provided.


    """
    if "t" in mode:
        raise ValueError(f"Invalid mode: {mode!r}")

    if isinstance(filename, (str, bytes, os.PathLike)):
        binary_file = CofferNull(filename, mode=mode, **kwargs)
    elif hasattr(filename, "read") or hasattr(filename, "write"):
        binary_file = CofferNull(None, mode=mode, fileobj=filename,
            **kwargs)
    else:
        raise TypeError("filename must be a str or bytes object, or a file")

    return binary_file
