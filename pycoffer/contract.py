"""The format contract of this reader (SURVIVAL_KEY.md D4)

A coffer written in 2025 must be readable in 2075 (risk L5): the accord
between a writer and a reader must not stay implicit. The contract is the
identity card of the installed reader : which container format it reads
and writes, the exact layouts (introspected from the installed libraries,
not from this documentation), the cryptor, the KDF profiles, the pinned
profile of the survival coffers.

Compare it with the contract pinned on the paper sheet (key C) before
trusting a reader, and fingerprint a coffer itself with
``pycoffer version --contract COFFER`` : the chunk headers are read
*without the key* (``cofferfile.read_format_info``), so the files of the
key tell which formats they use before any secret is involved.
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os

FRAMING = 'member -> zstd (pyzstd) -> tar PAX -> zstd -> Nacl chunks'
"""The layer stack of the container (see SURVIVAL_KEY.md part 2)."""


def _package_version(name):
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version(name)
    except PackageNotFoundError:
        return 'unknown'


def _chunk_desc(fmt):
    header = getattr(fmt, 'HEADER', None)
    if header is None:
        return f'v{fmt.version} (legacy, no chunk header)'
    ret = f'v{fmt.version} {header.format} ({header.size} bytes)'
    if getattr(fmt, 'FLAG_FINAL', None) is not None:
        ret += f', FLAG_FINAL bit {fmt.FLAG_FINAL}'
    if getattr(fmt, 'STREAM_ID_SIZE', None) is not None:
        ret += f', stream id {fmt.STREAM_ID_SIZE} bytes'
    return ret


def _kdf_desc(params):
    return (f"{params['algo']} {params['ops']} passes "
        f"{params['mem'] // (1024 * 1024)} MiB")


def reader_contract():
    """The contract of the installed reader, as a dict.

    Every value comes from the installed code (cofferfile, naclfile,
    pycoffer), never from a copy of the documentation.
    """
    import platform

    import cofferfile
    from cofferfile.formats import CHUNK_FORMATS
    from naclfile import NaclCryptor

    from pycoffer.coffers.survival import (
        SURVIVAL_CHUNK_FORMAT,
        SURVIVAL_SUITE,
        CofferSurvival,
    )
    profiles = NaclCryptor.KDF_PROFILES
    kdfs = {number: _kdf_desc(profiles.params(number))
        for number in profiles.numbers}
    survival_chunk = CHUNK_FORMATS.get(SURVIVAL_CHUNK_FORMAT)
    return {
        'reader': f'pycoffer {_package_version("pycoffer")} '
            f'(python {platform.python_version()})',
        'libraries': ', '.join(f'{name} {_package_version(name)}'
            for name in ('cofferfile', 'naclfile', 'pynacl', 'pyzstd')),
        'container_format': SURVIVAL_CHUNK_FORMAT,
        'chunk_header': _chunk_desc(survival_chunk) if survival_chunk is not None else 'unknown',
        'cipher_suite': SURVIVAL_SUITE,
        'meta_header': f'{cofferfile.META_STRUCT.format} '
            f'({cofferfile.META_STRUCT.size} bytes) '
            '[size, chunk format version, cipher suite version, reserved x5]',
        'framing': FRAMING,
        'cryptor': 'NaclCryptor (SecretBox XSalsa20-Poly1305)',
        'kdf_profiles': kdfs,
        'survival_kdf_profile': CofferSurvival.kdf_profile,
        'reads': [SURVIVAL_CHUNK_FORMAT],
        'writes': SURVIVAL_CHUNK_FORMAT,
    }


def contract_line():
    """The one-line contract (for a drill report)."""
    contract = reader_contract()
    reads = ', '.join(f'{v}' + (' (legacy)' if v == 0 else '')
        for v in contract['reads'])
    return (f"pycoffer reader {_package_version('pycoffer')} : "
        f"container format {contract['container_format']}, "
        f"reads {reads}, writes {contract['writes']}")


def contract_text():
    """The full contract, as printable text (paper sheet, key C)."""
    contract = reader_contract()
    reads = ', '.join(f'{v}' + (' (legacy)' if v == 0 else '')
        for v in contract['reads'])
    kdfs = '\n'.join(f'  {profile}: {desc}'
        for profile, desc in sorted(contract['kdf_profiles'].items()))
    return '\n'.join([
        f"pycoffer reader : {contract['reader']}",
        f"libraries : {contract['libraries']}",
        f"container format : {contract['container_format']}",
        f"  chunk header : {contract['chunk_header']}",
        f"  meta header : {contract['meta_header']}",
        f"  framing : {contract['framing']}",
        f"  cryptor : {contract['cryptor']}",
        'kdf profiles :',
        kdfs,
        (f"survival coffers : KDF profile {contract['survival_kdf_profile']} "
        'pinned, legacy refused'),
        f"reads : {reads}",
        f"writes : {contract['writes']}",
    ])


def file_contract(path):
    """Fingerprint a coffer file and compare it with this reader.

    Reads only the chunk headers, **without the key** : this is not an
    integrity check (the headers are not authenticated), it tells which
    formats the file uses.

    :returns: ``(lines, readable)`` : the report lines and whether this
        reader accepts every format of the file.
    :raises Exception: whatever ``cofferfile.read_format_info`` raises
        (truncated file, not a coffer at all...): the caller decides.
    """
    import cofferfile

    from pycoffer.coffers.survival import SURVIVAL_CHUNK_FORMAT, SURVIVAL_SUITE

    path = os.fspath(path)
    chunks, formats, suites = cofferfile.read_format_info(path)
    lines = [
        f'coffer : {path}',
        (f'  chunks : {chunks}, chunk formats {sorted(formats)}, '
        f'cipher suites {sorted(suites)}'),
    ]
    if formats != (SURVIVAL_CHUNK_FORMAT,) or suites != (SURVIVAL_SUITE,):
        lines.append(f'  verdict : NOT readable by this reader '
            f'(expected chunk format {SURVIVAL_CHUNK_FORMAT} and cipher suite '
            f'{SURVIVAL_SUITE})')
        return lines, False
    lines.append('  verdict : readable by this reader')
    return lines, True
