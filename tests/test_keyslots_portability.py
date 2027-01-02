"""Same results on every OS (fake keys, no hardware)"""
import shutil
import sys
from pathlib import Path
from unittest import mock

import pytest

from pycoffer import hwkey
from pycoffer.keyslots import _private_key

from .keyslots_cross import A, check

VECTORS = Path(__file__).parent / 'vectors_keyslots'


def test_committed_coffer_opens(tmp_path):
    for name in ('test.pcof', 'test.pcof.keys'):
        shutil.copy(VECTORS / name, tmp_path / name)
    check(str(tmp_path / 'test.pcof'))


def test_frozen_values():
    """Changing one of these locks users out of their coffers"""
    assert hwkey.RP_ID == 'pycoffer.local'
    assert hwkey.SALT.hex() == 'ca04aa8a1dff733ca8cdfc3087454a933dd43b655f6116f9933521f69ec0fb99'
    assert bytes(_private_key(A).public_key).hex() == '6aeaff4f15abe681fc54b3d7f0a423c4fb33a069f73f5df3255a6a98bd821a3a'


@pytest.mark.skipif(sys.platform != 'win32', reason='Windows WebAuthn API')
def test_windows_asks_raw_salt_and_pin():
    """What we send to webauthn.dll must match what a direct USB access sends"""
    from fido2.client import ClientError, windows

    assert windows.WindowsClient.is_available()
    with mock.patch.object(windows, 'WEBAUTHN') as dll:
        dll.WebAuthNAuthenticatorGetAssertion.side_effect = OSError('stop here')
        with pytest.raises(ClientError):
            hwkey.derive([b'c' * 32])
    options = dll.WebAuthNAuthenticatorGetAssertion.call_args[0][3]._obj
    assert options.dwVersion >= 6, 'Windows too old for hmac-secret'
    # WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG : the salt is not hashed
    assert options.dwFlags & 0x00100000
    assert options.dwUserVerificationRequirement == windows.WebAuthNUserVerificationRequirement.REQUIRED
    salts = options.pHmacSecretSaltValues.contents.pGlobalHmacSalt.contents
    assert salts.first == hwkey.SALT
