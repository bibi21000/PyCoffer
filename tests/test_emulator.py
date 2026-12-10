"""Emulator-specific tests : validate the emulator itself against the spec.

These run only on the soft backend and pin the exact HMAC semantics
expected from hmac-secret, so any emulator change is caught.
"""

import hashlib
import hmac as hmac_mod
import secrets

import pytest

try:
    from .soft_authenticator import SoftAuthenticator, SoftClient
except ImportError:  # standalone / fido-testkit layout
    from soft_authenticator import SoftAuthenticator, SoftClient


@pytest.fixture()
def auth():
    return SoftAuthenticator()


@pytest.fixture()
def client(auth):
    return SoftClient(auth)


def _register(client, auth, rp_id='pycoffer'):
    from fido2.webauthn import (
        PublicKeyCredentialCreationOptions,
        PublicKeyCredentialRpEntity,
        PublicKeyCredentialUserEntity,
    )
    options = PublicKeyCredentialCreationOptions(
        rp=PublicKeyCredentialRpEntity(id=rp_id, name='emutest'),
        user=PublicKeyCredentialUserEntity(id=secrets.token_bytes(16), name='u'),
        challenge=secrets.token_bytes(32),
        pub_key_cred_params=[],
        extensions={'hmacCreateSecret': True},
    )
    result = client.make_credential(options)
    cred_id = result.attestation_object.auth_data.credential_data.credential_id
    return cred_id, auth.credentials[cred_id]['cred_random']


class TestEmulatorSemantics:

    def test_output_matches_hmac_sha256(self, client, auth):
        cred_id, cred_random = _register(client, auth)
        salt = secrets.token_bytes(32)
        from fido2.webauthn import (
            PublicKeyCredentialDescriptor,
            PublicKeyCredentialRequestOptions,
            PublicKeyCredentialType,
        )
        options = PublicKeyCredentialRequestOptions(
            rp_id='pycoffer',
            challenge=secrets.token_bytes(32),
            allow_credentials=[PublicKeyCredentialDescriptor(
                type=PublicKeyCredentialType.PUBLIC_KEY, id=cred_id)],
            extensions={'hmacGetSecret': {'salt1': salt}},
        )
        out = client.get_assertion(options).get_response(0).client_extension_results
        expected = hmac_mod.new(cred_random, salt, hashlib.sha256).digest()
        assert out['hmacGetSecret']['output1'] == expected

    def test_no_hmac_secret_extension_refused(self, client, auth):
        from fido2.webauthn import (
            PublicKeyCredentialCreationOptions,
            PublicKeyCredentialRpEntity,
            PublicKeyCredentialUserEntity,
        )
        options = PublicKeyCredentialCreationOptions(
            rp=PublicKeyCredentialRpEntity(id='x', name='x'),
            user=PublicKeyCredentialUserEntity(id=secrets.token_bytes(8), name='u'),
            challenge=secrets.token_bytes(32),
            pub_key_cred_params=[],
            extensions={},
        )
        with pytest.raises(Exception):
            client.make_credential(options)

    def test_credential_ids_are_unique(self, client, auth):
        c1, _ = _register(client, auth)
        c2, _ = _register(client, auth)
        assert c1 != c2

    def test_cred_random_is_32_bytes(self, client, auth):
        _, cred_random = _register(client, auth)
        assert len(cred_random) == 32

    def test_info_advertises_hmac_secret(self, auth):
        assert 'hmac-secret' in auth.info.extensions

    def test_pin_set_changes_info(self):
        from .soft_authenticator import SoftAuthenticator as S
        assert S(pin='1234').info.options['clientPin'] is True
        assert S().info.options['clientPin'] is False

    def test_user_presence_failure(self, client):
        auth = SoftAuthenticator(fail_user_presence=True)
        client = SoftClient(auth)
        from fido2.webauthn import (
            PublicKeyCredentialCreationOptions,
            PublicKeyCredentialRpEntity,
            PublicKeyCredentialUserEntity,
        )
        options = PublicKeyCredentialCreationOptions(
            rp=PublicKeyCredentialRpEntity(id='x', name='x'),
            user=PublicKeyCredentialUserEntity(id=secrets.token_bytes(8), name='u'),
            challenge=secrets.token_bytes(32),
            pub_key_cred_params=[],
            extensions={'hmacCreateSecret': True},
        )
        with pytest.raises(Exception):
            client.make_credential(options)
