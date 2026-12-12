"""Shamir secret sharing over GF(2^8) (SURVIVAL_KEY.md D9)

Splits a decryption key into ``shares`` parts of which any ``threshold``
are enough to rebuild it (2-of-3 by default : one share lost or one
corrupted is survivable, one place stolen reveals nothing).

Pure python, standard library only : the rebuild must be runnable on any
machine decades from now, even without the usual stack. Arithmetic is the
classical GF(2^8) with the primitive polynomial 0x11d (the QR code field);
each byte of the secret is split independently with a random polynomial
of degree ``threshold - 1``. A share is ``index (1 byte, 1..N)`` plus one
evaluated byte per payload byte.

The payload is ``secret + sha256(secret)[:8]`` : :func:`join` verifies the
digest and fails closed. Without it, ``threshold - 1`` shares (or one
corrupted share) would silently rebuild garbage that looks like a key.

A share is as sensitive as the key itself : print it on paper (it is
plain hex), keep every share in a separate place, and never leave the
rebuilt key on an untrusted machine.

Shares and secrets are not handled in constant time (python) : this
module protects against loss and corruption, not against an attacker
measuring the timing of your rebuild.
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import hashlib
import os

GFPOLY = 0x11D
"""Primitive polynomial of the field (x^8 + x^4 + x^3 + x^2 + 1)."""

DIGEST_SIZE = 8
"""Bytes of sha256 appended to the secret to make the rebuild fail closed."""

MAX_SHARES = 255
"""Non-zero x values available in GF(2^8)."""


class ShamirError(Exception):
    """The secret can't be split or rebuilt."""


_EXP = [0] * 510
_LOG = [0] * 256


def _build_tables():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x = _mul(x, 2)
    for i in range(255, 510):
        _EXP[i] = _EXP[i - 255]


def _mul(a, b):
    """Multiply in GF(2^8) modulo GFPOLY."""
    ret = 0
    while b:
        if b & 1:
            ret ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= GFPOLY
    return ret


def _pow(a, exp):
    """a**exp in GF(2^8), a != 0."""
    return _EXP[(_LOG[a] * exp) % 255]


def _div(a, b):
    """Divide in GF(2^8), b != 0."""
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


_build_tables()


def split(secret, shares, threshold, rng=None):
    """Split ``secret`` into ``shares`` shares (``threshold`` needed).

    :param secret: the key to split (bytes, at least 1 byte).
    :param shares: the number of shares N (2..255).
    :param threshold: the shares needed to rebuild M (2..N).
    :param rng: the random source (default : os.urandom), for tests.
    :returns: the list of the N shares (``index byte + evaluated bytes``).
    :raises ShamirError: on invalid parameters.
    """
    rng = os.urandom if rng is None else rng
    secret = bytes(secret)
    if not secret:
        raise ShamirError('empty secret : nothing to split')
    if not 2 <= threshold <= shares <= MAX_SHARES:
        raise ShamirError(
            f'invalid split : need 2 <= threshold ({threshold}) <= shares '
            f'({shares}) <= {MAX_SHARES}')
    payload = secret + hashlib.sha256(secret).digest()[:DIGEST_SIZE]
    coeffs = [payload] + [rng(len(payload)) for _ in range(threshold - 1)]
    ret = []
    for index in range(1, shares + 1):
        vals = bytearray([index])
        for k in range(len(payload)):
            acc = coeffs[0][k]
            for c in range(1, len(coeffs)):
                acc ^= _mul(coeffs[c][k], _pow(index, c))
            vals.append(acc)
        ret.append(bytes(vals))
    return ret


def join(parts):
    """Rebuild the secret from at least ``threshold`` shares.

    Works with any number of shares greater than or equal to the
    threshold : correct shares all lie on the split polynomial, so the
    Lagrange interpolation through all of them gives it back.

    :param parts: the shares (as returned by :func:`split`).
    :returns: the secret (bytes).
    :raises ShamirError: on insufficient, inconsistent or corrupted
        shares (fail closed, never returns a plausible garbage key).
    """
    points = []
    for num, part in enumerate(parts, start=1):
        part = bytes(part)
        if len(part) < 2 or part[0] == 0:
            raise ShamirError(f'share {num} : invalid (empty or index 0)')
        points.append((part[0], part[1:]))
    if len(points) < 2:
        raise ShamirError(
            f'not enough shares : got {len(points)}, need at least 2')
    size = len(points[0][1])
    for num, (_, payload) in enumerate(points, start=1):
        if len(payload) != size:
            raise ShamirError(f'share {num} : inconsistent length')
    if len({x for x, _ in points}) != len(points):
        raise ShamirError('duplicate share index : the shares are not distinct')
    payload = bytes(_lagrange_zero(points, k) for k in range(size))
    secret, digest = payload[:-DIGEST_SIZE], payload[-DIGEST_SIZE:]
    if hashlib.sha256(secret).digest()[:DIGEST_SIZE] != digest:
        raise ShamirError(
            'rebuilding failed : checksum mismatch (not enough shares, '
            'or a corrupted share)')
    return secret


def _lagrange_zero(points, k):
    """The k-th byte of the polynomial at x=0 (in GF(2^8), -x == x)."""
    acc = 0
    for j, (xj, payload) in enumerate(points):
        num = den = 1
        for m, (xm, _) in enumerate(points):
            if m == j:
                continue
            num = _mul(num, xm)
            den = _mul(den, xj ^ xm)
        acc ^= _mul(payload[k], _div(num, den))
    return acc


def encode_share(share, count, threshold):
    """Format a share as its printable paper text (plain hex + header)."""
    index = bytes(share)[0]
    return '\n'.join([
        f'# pycoffer shamir share {index}/{count} (threshold {threshold})',
        '# rebuild : pycoffer survival join <share files...>',
        '# a share is as sensitive as the key : paper, separate places',
        bytes(share).hex(),
    ]) + '\n'


def decode_share(text):
    """Parse the printable text of a share back to its bytes.

    Comment lines (``#``) and whitespace are ignored.
    :raises ShamirError: when the text holds no valid hex share.
    """
    chars = []
    for line in text.splitlines():
        line = ''.join(line.split())
        if not line or line.startswith('#'):
            continue
        chars.append(line)
    if not chars:
        raise ShamirError('not a hex share : no share found in the text')
    try:
        return bytes.fromhex(''.join(chars))
    except ValueError as exc:
        raise ShamirError(f'not a hex share : {exc}') from None
