"""Soft FIDO2 authenticator (in-process emulator).

Emulates the exact surface used by pycoffer: Fido2Client-like object with
make_credential / get_assertion, hmac-secret (create + get) support.
HMAC semantics follow the CTAP2 hmac-secret spec:
output = HMAC-SHA256(credRandom, salt)
"""

import hashlib
import hmac as hmac_mod
import secrets
import types

from fido2.client import ClientError
from fido2.ctap2 import Info
from fido2.cose import ES256
from fido2.webauthn import (
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialType,
    PublicKeyCredentialUserEntity,
)

ES256 = PublicKeyCredentialParameters(
    type=PublicKeyCredentialType.PUBLIC_KEY, alg=ES256.ALGORITHM
)


class CredNotFound(ClientError):
    def __init__(self):
        super().__init__(ClientError.ERR.DEVICE_INELIGIBLE)


def _rp_str(value):
    """Compensate fido2's bytes->str coercion of rp_id.

    python-fido2 (<=1.1.x) silently turns a bytes rp_id (b'abc') into the
    literal string "b'abc'". pycoffer passes rp_id.encode() when asserting,
    so emulate what a fixed fido2 would receive.
    """
    if isinstance(value, str) and value.startswith("b'") and value.endswith("'"):
        return value[2:-1]
    return value


def _ns(**kwargs):
    return types.SimpleNamespace(**kwargs)


class SoftAuthenticator:
    """State of the virtual authenticator (credentials, pin, policy)."""

    def __init__(self, pin=None, rk=True, uv=True, cred_protect=False,
                 max_creds_in_list=8, fail_user_presence=False):
        self.pin = pin
        self.rk = rk
        self.uv = uv
        self.cred_protect = cred_protect
        self.max_creds_in_list = max_creds_in_list
        self.fail_user_presence = fail_user_presence
        self.credentials = {}
        self.info = Info(
            versions=['FIDO_2_0', 'FIDO_2_1'],
            extensions=['hmac-secret', 'credProtect'] if cred_protect else ['hmac-secret'],
            aaguid=None,
            options={'rk': rk, 'up': True, 'uv': uv, 'clientPin': pin is not None},
            max_msg_size=2048,
            pin_uv_protocols=[1] if pin is not None else [],
            max_creds_in_list=max_creds_in_list,
            max_cred_id_length=96,
            transports=['usb'],
            algorithms=[{'alg': ES256.alg, 'type': 'public-key'}],
        )

    def make_credential(self, options):
        if self.fail_user_presence:
            raise ClientError(ClientError.ERR.TIMEOUT)
        rp_id = _rp_str(options.rp.id)
        extensions = options.extensions or {}
        if not extensions.get('hmacCreateSecret'):
            raise ClientError(ClientError.ERR.CONFIGURATION_UNSUPPORTED)
        exclude = getattr(options, 'exclude_credentials', None) or []
        for desc in exclude:
            if desc.id in self.credentials:
                raise ClientError(ClientError.ERR.DEVICE_INELIGIBLE)
        cred_id = secrets.token_bytes(64)
        self.credentials[cred_id] = {
            'rp_id': rp_id,
            'cred_random': secrets.token_bytes(32),
            'user_name': options.user.name,
        }
        credential_data = _ns(credential_id=cred_id)
        auth_data = _ns(credential_data=credential_data)
        attestation_object = _ns(auth_data=auth_data)
        return _ns(
            client_extension_results={'hmacCreateSecret': True},
            extension_results={'hmacCreateSecret': True},
            attestation_object=attestation_object,
        )

    def get_assertion(self, options):
        rp_id = _rp_str(options.rp_id)
        extensions = options.extensions or {}
        hmac_ext = extensions.get('hmacGetSecret')
        allow = getattr(options, 'allow_credentials', None) or []
        if not allow or not hmac_ext:
            raise ClientError(ClientError.ERR.BAD_REQUEST)
        if len(allow) > self.max_creds_in_list:
            raise ClientError(ClientError.ERR.DEVICE_INELIGIBLE)
        for desc in allow:
            cred = self.credentials.get(desc.id)
            if cred is not None and cred['rp_id'] == rp_id:
                break
        else:
            raise CredNotFound()
        if self.fail_user_presence:
            raise ClientError(ClientError.ERR.TIMEOUT)
        outputs = {
            'output1': self._hmac(cred['cred_random'], hmac_ext['salt1']),
        }
        if 'salt2' in hmac_ext:
            outputs['output2'] = self._hmac(cred['cred_random'], hmac_ext['salt2'])
        result = {'hmacGetSecret': outputs}
        assertion = _ns(client_extension_results=result,
                        extension_results=result)
        return _ns(get_response=lambda index: assertion)

    @staticmethod
    def _hmac(cred_random, salt):
        return hmac_mod.new(cred_random, salt, hashlib.sha256).digest()


class SoftClient:
    """Fido2Client-like wrapper over a SoftAuthenticator."""

    def __init__(self, authenticator, origin='local'):
        self.authenticator = authenticator
        self.origin = origin
        self.info = authenticator.info

    def make_credential(self, options):
        if self.authenticator.pin is not None:
            self._require_pin(options)
        return self.authenticator.make_credential(options)

    def get_assertion(self, options):
        if self.authenticator.pin is not None:
            self._require_pin(options)
        return self.authenticator.get_assertion(options)

    @staticmethod
    def _require_pin(options):
        uv = getattr(options, 'user_verification', None)
        if uv == 'required':
            raise ClientError(ClientError.ERR.OTHER_ERROR)
