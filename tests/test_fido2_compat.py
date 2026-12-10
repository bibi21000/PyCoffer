"""python-fido2 compatibility checks for pycoffer's Fido plugin.

pycoffer (plugins/fido.py) was written against an unreleased fido2 API.
These tests document exactly where the incompatibilities are.
"""

import inspect

import pytest

fido2 = pytest.importorskip('fido2')


def _fido2_version():
    from importlib.metadata import version
    return version('fido2')


def test_rp_id_bytes_coercion():
    """fido2 <=1.1.x silently stringifies a bytes rp_id : pycoffer derives
    with rp_id.encode() -> the RP hash never matches a real registration."""
    from fido2.webauthn import PublicKeyCredentialRequestOptions
    import secrets
    options = PublicKeyCredentialRequestOptions(
        rp_id=b'pycoffer', challenge=secrets.token_bytes(32))
    if isinstance(options.rp_id, bytes):
        pytest.skip('this fido2 version keeps bytes rp_id : no coercion bug')
    assert options.rp_id == "b'pycoffer'", (
        f'fido2 {_fido2_version()} coerced bytes rp_id to {options.rp_id!r}'
    )


@pytest.mark.xfail(reason='pycoffer fido plugin written against an unreleased '
                         'fido2 API : documented incompatibility', strict=False)
def test_pycoffer_get_client_call_is_supported():
    """pycoffer calls Fido2Client(..., extensions=[...], user_interaction=...)
    and HmacSecretExtension(allow_hmac_secret=True)."""
    from fido2.ctap2.extensions import HmacSecretExtension
    sig = inspect.signature(fido2.client.Fido2Client.__init__).parameters
    problems = []
    if 'extensions' not in sig:
        problems.append(
            "Fido2Client has no 'extensions' kwarg "
            f"(has: {sorted(sig)})")
    try:
        HmacSecretExtension(allow_hmac_secret=True)
    except TypeError:
        problems.append(
            'HmacSecretExtension does not accept allow_hmac_secret=True '
            f"(signature: {inspect.signature(HmacSecretExtension.__init__)})")
    if problems:
        pytest.fail(
            f'pycoffer fido plugin incompatible with fido2 {_fido2_version()} : '
            + '; '.join(problems)
        )
