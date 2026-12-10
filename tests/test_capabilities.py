"""Capability tests : identical semantics expected from emulator AND real keys."""

import secrets

import pytest

from fido2.webauthn import PublicKeyCredentialParameters
from fido2.webauthn import PublicKeyCredentialType

try:
    from .conftest import derive
except ImportError:  # standalone / fido-testkit layout
    from conftest import derive


class TestReportedCapabilities:

    def test_ctap2_version_reported(self, backend):
        if backend.is_emulator:
            info = backend.client.info
        else:
            device = backend.devices()[0]
            info = backend.ctap2(device).get_info()
        assert 'FIDO_2_0' in info.versions, info.versions

    def test_hmac_secret_extension_supported(self, backend):
        if backend.is_emulator:
            info = backend.client.info
        else:
            device = backend.devices()[0]
            info = backend.ctap2(device).get_info()
        if 'hmac-secret' not in info.extensions:
            pytest.fail(
                'Key does not advertise hmac-secret : pycoffer cannot use it'
            )

    def test_user_presence_capability(self, backend):
        if backend.is_emulator:
            info = backend.client.info
        else:
            device = backend.devices()[0]
            info = backend.ctap2(device).get_info()
        assert info.options.get('up') is True

    def test_pin_protocols_reported(self, backend):
        if backend.is_emulator:
            info = backend.client.info
        else:
            device = backend.devices()[0]
            info = backend.ctap2(device).get_info()
        assert isinstance(info.pin_uv_protocols, list)


@pytest.mark.hardware
class TestHardwareOnly:
    """Extra checks that only make sense on a physical key."""

    @pytest.mark.skipif('--backend' not in 'x', reason='applied via backend fixture')
    def test_aaguid_format(self, backend):
        if backend.is_emulator:
            pytest.skip('emulator aaguid is None by design')
        device = backend.devices()[0]
        info = backend.ctap2(device).get_info()
        assert info.aaguid is not None
        assert len(info.aaguid) == 16 or str(info.aaguid).count('-') == 4


class TestRegistration:

    def test_register_with_hmac_secret(self, enrolled):
        rp_id, cred_id = enrolled
        assert isinstance(cred_id, bytes) and len(cred_id) >= 16

    def test_excluded_credential_rejected(self, backend, enrolled):
        import types as _t
        from fido2.cose import ES256
        rp_id, cred_id = enrolled
        from fido2.webauthn import (
            PublicKeyCredentialCreationOptions,
            PublicKeyCredentialDescriptor,
            PublicKeyCredentialRpEntity,
            PublicKeyCredentialType,
            PublicKeyCredentialUserEntity,
        )
        options = PublicKeyCredentialCreationOptions(
            rp=PublicKeyCredentialRpEntity(id=rp_id, name='testkit'),
            user=PublicKeyCredentialUserEntity(id=secrets.token_bytes(16), name='other'),
            challenge=secrets.token_bytes(32),
            pub_key_cred_params=[PublicKeyCredentialParameters(
                type=PublicKeyCredentialType.PUBLIC_KEY, alg=ES256.ALGORITHM)],
            exclude_credentials=[PublicKeyCredentialDescriptor(
                type=PublicKeyCredentialType.PUBLIC_KEY, id=cred_id)],
            extensions={'hmacCreateSecret': True},
        )
        if backend.is_emulator:
            client = backend.client
        else:
            client = backend.client_for(backend.devices()[0])
        with pytest.raises(Exception):
            client.make_credential(options)


class TestDerivation:

    def test_output1_is_32_bytes(self, backend, enrolled):
        rp_id, cred_id = enrolled
        out = derive(backend, rp_id, cred_id, secrets.token_bytes(32))
        assert len(out['output1']) == 32

    def test_deterministic_same_salt(self, backend, enrolled):
        rp_id, cred_id = enrolled
        salt = secrets.token_bytes(32)
        out1 = derive(backend, rp_id, cred_id, salt)
        out2 = derive(backend, rp_id, cred_id, salt)
        assert out1['output1'] == out2['output1']

    def test_different_salt_different_output(self, backend, enrolled):
        rp_id, cred_id = enrolled
        out1 = derive(backend, rp_id, cred_id, secrets.token_bytes(32))
        out2 = derive(backend, rp_id, cred_id, secrets.token_bytes(32))
        assert out1['output1'] != out2['output1']

    def test_dual_salt_supported(self, backend, enrolled):
        rp_id, cred_id = enrolled
        out = derive(backend, rp_id, cred_id,
                     secrets.token_bytes(32), secrets.token_bytes(32))
        assert len(out['output1']) == 32
        assert len(out['output2']) == 32

    def test_rp_isolation(self, backend, enrolled):
        """Same credential + same salt but different rp_id must not derive."""
        rp_id, cred_id = enrolled
        options_rp = 'other-rp.example'
        from fido2.webauthn import (
            PublicKeyCredentialDescriptor,
            PublicKeyCredentialRequestOptions,
            PublicKeyCredentialType,
        )
        options = PublicKeyCredentialRequestOptions(
            rp_id=options_rp,
            challenge=secrets.token_bytes(32),
            allow_credentials=[PublicKeyCredentialDescriptor(
                type=PublicKeyCredentialType.PUBLIC_KEY, id=cred_id)],
            extensions={'hmacGetSecret': {'salt1': secrets.token_bytes(32)}},
        )
        if backend.is_emulator:
            client = backend.client
        else:
            client = backend.client_for(backend.devices()[0])
        with pytest.raises(Exception):
            client.get_assertion(options)

    def test_unknown_credential_rejected(self, backend):
        from fido2.webauthn import (
            PublicKeyCredentialDescriptor,
            PublicKeyCredentialRequestOptions,
            PublicKeyCredentialType,
        )
        options = PublicKeyCredentialRequestOptions(
            rp_id=backend.rp_id.encode(),
            challenge=secrets.token_bytes(32),
            allow_credentials=[PublicKeyCredentialDescriptor(
                type=PublicKeyCredentialType.PUBLIC_KEY,
                id=secrets.token_bytes(64))],
            extensions={'hmacGetSecret': {'salt1': secrets.token_bytes(32)}},
        )
        if backend.is_emulator:
            client = backend.client
        else:
            client = backend.client_for(backend.devices()[0])
        with pytest.raises(Exception):
            client.get_assertion(options)
