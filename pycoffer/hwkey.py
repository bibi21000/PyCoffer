"""hmac-secret from a FIDO2 key, on Linux, macOS and Windows (fido2 2.x)

Windows : the system WebAuthn API (no admin rights, Windows asks for the PIN).
Linux, macOS : direct USB HID access.
The PIN (user verification) is always required : the key gives a different
secret without it.
"""
import getpass
import hashlib
import secrets

from fido2.client import (
    ClientError,
    DefaultClientDataCollector,
    Fido2Client,
    UserInteraction,
)
from fido2.ctap2.extensions import HmacSecretExtension
from fido2.hid import CtapHidDevice
from fido2.utils import websafe_decode

# Must never change, and be the same on every computer
RP_ID = 'pycoffer.local'
SALT = hashlib.sha256(b'pycoffer-slot-salt-v1').digest()


class HwKeyError(Exception):
    pass


class _Interaction(UserInteraction):

    def prompt_up(self):
        print('Touch your key...')

    def request_pin(self, permissions, rp_id):
        return getpass.getpass('PIN of the key: ')


def _windows_client(collector):
    """Return a WindowsClient, or None when not on a usable Windows"""
    try:
        from fido2.client.windows import WindowsClient
    except (ImportError, OSError, AttributeError):
        return None
    if not WindowsClient.is_available():
        return None
    return WindowsClient(collector, allow_hmac_secret=True)


def _clients():
    collector = DefaultClientDataCollector(f'https://{RP_ID}', verify=lambda rp_id, origin: rp_id == RP_ID)
    windows = _windows_client(collector)
    if windows is not None:
        return [windows]
    return [Fido2Client(dev, collector, user_interaction=_Interaction(),
                extensions=[HmacSecretExtension(allow_hmac_secret=True)])
            for dev in CtapHidDevice.list_devices()]


def _descriptors(cred_ids):
    return [{'type': 'public-key', 'id': cred_id} for cred_id in cred_ids]


def register(exclude=()) -> bytes:
    """Create a credential on the plugged key and return its id"""
    clients = _clients()
    if len(clients) != 1:
        raise HwKeyError(f'Plug exactly one FIDO2 key ({len(clients)} found)')
    result = clients[0].make_credential({
        'rp': {'id': RP_ID, 'name': 'PyCoffer'},
        'user': {'id': secrets.token_bytes(32), 'name': 'pycoffer', 'displayName': 'PyCoffer'},
        'challenge': secrets.token_bytes(32),
        'pubKeyCredParams': [{'type': 'public-key', 'alg': -7}],
        'excludeCredentials': _descriptors(exclude),
        'authenticatorSelection': {'userVerification': 'required'},
        'extensions': {'hmacCreateSecret': True},
    })
    if not (result.client_extension_results or {}).get('hmacCreateSecret'):
        raise HwKeyError('This key did not enable hmac-secret')
    return result.response.attestation_object.auth_data.credential_data.credential_id


def derive(cred_ids: list):
    """Return (cred_id, 32 bytes secret) from the first plugged key which is enrolled"""
    clients = _clients()
    if not clients:
        raise HwKeyError('No FIDO2 key found')
    for client in clients:
        try:
            response = client.get_assertion({
                'rpId': RP_ID,
                'challenge': secrets.token_bytes(32),
                'allowCredentials': _descriptors(cred_ids),
                'userVerification': 'required',
                'extensions': {'hmacGetSecret': {'salt1': SALT}},
            }).get_response(0)
        except ClientError as exc:
            if exc.code == ClientError.ERR.DEVICE_INELIGIBLE:
                continue
            raise
        results = response.client_extension_results or {}
        if not results.get('hmacGetSecret'):
            raise HwKeyError('No hmac-secret returned (key or Windows too old ?)')
        output = results['hmacGetSecret']['output1']
        if isinstance(output, str):
            output = websafe_decode(output)
        return response.raw_id, output
    raise HwKeyError('No plugged key is enrolled for this coffer')
