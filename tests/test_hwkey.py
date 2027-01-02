from types import SimpleNamespace
from unittest import mock

import pytest
from fido2.client import ClientError
from fido2.webauthn import AuthenticationExtensionsClientOutputs

from pycoffer import hwkey


def client(secret=None, cred_id=b'cred-a'):
    fake = mock.MagicMock()
    if secret is None:
        fake.get_assertion.side_effect = ClientError(ClientError.ERR.DEVICE_INELIGIBLE)
    else:
        outputs = AuthenticationExtensionsClientOutputs({'hmacGetSecret': {'output1': secret}})
        fake.get_assertion.return_value.get_response.return_value = SimpleNamespace(
            raw_id=cred_id, client_extension_results=outputs)
    return fake


def test_derive_skips_other_keys_and_requires_pin():
    good = client(b'k' * 32)
    with mock.patch.object(hwkey, '_clients', return_value=[client(), good]):
        assert hwkey.derive([b'cred-a']) == (b'cred-a', b'k' * 32)
    assert good.get_assertion.call_args[0][0]['userVerification'] == 'required'


def test_derive_no_enrolled_key():
    for clients in ([], [client()]):
        with mock.patch.object(hwkey, '_clients', return_value=clients):
            with pytest.raises(hwkey.HwKeyError):
                hwkey.derive([b'cred-a'])


def test_register_needs_one_key():
    with mock.patch.object(hwkey, '_clients', return_value=[client(), client()]):
        with pytest.raises(hwkey.HwKeyError):
            hwkey.register()
