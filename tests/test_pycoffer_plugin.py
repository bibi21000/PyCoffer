"""Integration tests : pycoffer Fido plugin against the emulator (or a real key).

pycoffer must be importable (installed or via PYTHONPATH).
pycoffer's Fido.get_devices / get_client are routed to the selected backend,
with a version-adaptive Fido2Client construction (fido2 0.9/1.x/2.x).

NOTE: pycoffer's own get_client() calls
    Fido2Client(..., extensions=[HmacSecretExtension(allow_hmac_secret=True)])
which matches NO released python-fido2 (0.9/1.x use ``extension_types=`` and
``HmacSecretExtension()``; 2.x removed ``origin=``). The wrapper below shows
the correct call per version.
"""

import secrets

import pytest

pytest.importorskip('pycoffer')

from pycoffer.plugins.fido import Fido


def _build_client(backend, device, origin):
    from fido2.client import Fido2Client
    from fido2.ctap2.extensions import HmacSecretExtension
    import inspect
    kwargs = {}
    sig = inspect.signature(Fido2Client.__init__).parameters
    if 'extension_types' in sig:
        kwargs['extension_types'] = [HmacSecretExtension]
    elif 'extensions' in sig:
        kwargs['extensions'] = [HmacSecretExtension]
    if 'origin' in sig:
        return Fido2Client(device, origin,
                           user_interaction=_Interaction(), **kwargs)
    return Fido2Client(device, user_interaction=_Interaction(), **kwargs)


class _Interaction:
    def prompt_up(self):
        print('\n>>> Touch your key now...')

    def request_pin(self, permissions, rd_id):
        pytest.skip('Device has a PIN set')

    def request_uv(self, permissions, rd_id):
        return True


@pytest.fixture()
def fido_cls(monkeypatch, backend):
    if backend.is_emulator:
        monkeypatch.setattr(Fido, 'get_devices', classmethod(
            lambda cls, extension=None: backend.devices()))
        monkeypatch.setattr(Fido, 'get_client', classmethod(
            lambda cls, device, origin='local', **kw:
            (backend.client, backend.client.info)))
    else:
        monkeypatch.setattr(Fido, 'get_devices', classmethod(
            lambda cls, extension=None: backend.devices()))
        monkeypatch.setattr(Fido, 'get_client', classmethod(
            lambda cls, device, origin='local', **kw:
            (_build_client(backend, device, origin), None)))
    return Fido


def _make_credential_id(fido_cls, backend, rp_id):
    """Register a credential bound to rp_id through the routed client."""
    from fido2.webauthn import (
        PublicKeyCredentialCreationOptions,
        PublicKeyCredentialRpEntity,
        PublicKeyCredentialUserEntity,
    )
    device = backend.devices()[0]
    client, _ = fido_cls.get_client(device, origin=rp_id)
    options = PublicKeyCredentialCreationOptions(
        rp=PublicKeyCredentialRpEntity(id=rp_id, name='pycoffer testkit'),
        user=PublicKeyCredentialUserEntity(id=secrets.token_bytes(16),
                                           name='pycoffer'),
        challenge=secrets.token_bytes(32),
        pub_key_cred_params=[],
        extensions={'hmacCreateSecret': True},
    )
    result = client.make_credential(options)
    ext = getattr(result, 'client_extension_results', None) \
        or getattr(result, 'extension_results') or {}
    if not ext.get('hmacCreateSecret'):
        pytest.skip('hmacCreateSecret refused by this key')
    attobj = getattr(result, 'attestation_object', None) \
        or result.response.attestation_object
    return attobj.auth_data.credential_data.credential_id


class TestPycofferFlow:

    def test_generate_config(self, fido_cls):
        private, cert = fido_cls.generate_config()
        assert private['rp_id'] == cert['rp_id']
        assert cert['credential_id'] == []

    def test_register_and_authorize(self, fido_cls, backend):
        private, cert = fido_cls.generate_config()
        cred_id = _make_credential_id(fido_cls, backend, private['rp_id'])
        config = {
            'fido_rp_id': private['rp_id'],
            'fido_credential_id': [cred_id],
            'fido_coffer': secrets.token_bytes(32),
            'fido_secure': secrets.token_bytes(32),
        }
        out = fido_cls.authorize(dict(config))
        assert len(out['coffer_hmac']) == 32
        assert out.get('secure_hmac') is None or len(out['secure_hmac']) == 32

    def test_check_credentials(self, fido_cls, backend):
        private, _ = fido_cls.generate_config()
        cred_id = _make_credential_id(fido_cls, backend, private['rp_id'])
        assert fido_cls.check(None, cred_id, private['rp_id']) is True
        assert fido_cls.check(None, secrets.token_bytes(64),
                              private['rp_id']) is False

    def test_derive_is_deterministic(self, fido_cls, backend):
        private, _ = fido_cls.generate_config()
        cred_id = _make_credential_id(fido_cls, backend, private['rp_id'])
        salt = secrets.token_bytes(32)
        k1, _ = fido_cls.derive(cred_id, private['rp_id'], salt)
        k2, _ = fido_cls.derive(cred_id, private['rp_id'], salt)
        assert k1 == k2

    def test_wrong_credential_not_authorized(self, fido_cls, backend):
        private, _ = fido_cls.generate_config()
        with pytest.raises(ValueError):
            fido_cls.derive(secrets.token_bytes(64), private['rp_id'],
                            secrets.token_bytes(32))
