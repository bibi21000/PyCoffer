#!/usr/bin/env python3
"""Probe the capabilities of every connected FIDO key.

Non-interactive by default (no touch needed). Use --hmac-test for a live
round-trip (requires touching the key). Use --json FILE to save the matrix
and compare models side by side.

Usage:
    python probe_capabilities.py [--hmac-test] [--json out.json]
"""

import argparse
import json
import secrets
import sys

from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

FIELDS = (
    'versions', 'extensions', 'options', 'pin_uv_protocols', 'max_msg_size',
    'max_creds_in_list', 'max_cred_id_length', 'transports', 'algorithms',
    'max_large_blob', 'force_pin_change', 'min_pin_length', 'firmware_version',
    'max_cred_blob_length', 'max_rpids_for_min_pin', 'uv_modality',
    'remaining_disc_creds', 'certifications',
)


def probe(device, hmac_test=False):
    ctap2 = Ctap2(device)
    info = ctap2.get_info()
    ret = {
        'product_name': device.product_name,
        'path': device.descriptor.path,
        'usb_id': f'{device.descriptor.vid:04x}:{device.descriptor.pid:04x}',
        'aaguid': str(info.aaguid),
    }
    for field in FIELDS:
        ret[field] = getattr(info, field, None)

    ret['hmac_secret_advertised'] = 'hmac-secret' in (info.extensions or [])
    ret['cred_mgmt'] = bool(
        info.options.get('credentialMgmtPreview')
        or info.options.get('credMgmt')
    )
    ret['pin_set'] = bool(info.options.get('clientPin'))

    if hmac_test:
        ret['hmac_secret_live'] = hmac_live(device)
    return ret


def hmac_live(device):
    from fido2.client import Fido2Client, UserInteraction
    from fido2.ctap2.extensions import HmacSecretExtension
    from fido2.webauthn import (
        PublicKeyCredentialCreationOptions,
        PublicKeyCredentialRpEntity,
        PublicKeyCredentialUserEntity,
    )

    class Interaction(UserInteraction):
        def prompt_up(self):
            print('   >>> Touch your key now...')

        def request_pin(self, permissions, rd_id):
            from getpass import getpass
            return getpass('   >>> Enter PIN: ')

        def request_uv(self, permissions, rd_id):
            return True

    rp_id = 'pycoffer-probe'
    client = Fido2Client(device, rp_id, user_interaction=Interaction(),
                         extension_types=[HmacSecretExtension])
    options = PublicKeyCredentialCreationOptions(
        rp=PublicKeyCredentialRpEntity(id=rp_id, name='probe'),
        user=PublicKeyCredentialUserEntity(
            id=secrets.token_bytes(16), name='probe-temp'),
        challenge=secrets.token_bytes(32),
        pub_key_cred_params=[],
        extensions={'hmacCreateSecret': True},
    )
    try:
        result = client.make_credential(options)
        ext = getattr(result, 'client_extension_results', None) \
            or getattr(result, 'extension_results') or {}
        if not ext.get('hmacCreateSecret'):
            return {'make_credential': False, 'reason': 'extension refused'}
        attobj = getattr(result, 'attestation_object', None) \
            or result.response.attestation_object
        cred_id = attobj.auth_data.credential_data.credential_id
        return {'make_credential': True, 'cred_id_len': len(cred_id)}
    except Exception as exc:
        return {'make_credential': False, 'reason': f'{type(exc).__name__}: {exc}'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--hmac-test', action='store_true',
                        help='Live hmac-secret registration (needs touch)')
    parser.add_argument('--json', help='Write the matrix as JSON')
    args = parser.parse_args()

    devices = list(CtapHidDevice.list_devices())
    if not devices:
        print('No FIDO device detected.')
        sys.exit(1)

    results = [probe(d, hmac_test=args.hmac_test) for d in devices]
    for i, r in enumerate(results, 1):
        print(f'\n=== Key {i} : {r["product_name"]} '
              f'[{r["usb_id"]}] {r["path"]}')
        for k, v in r.items():
            if k in ('product_name', 'path', 'usb_id'):
                continue
            print(f'  {k:26} : {v}')

    if args.json:
        with open(args.json, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        print(f'\nMatrix written to {args.json}')


if __name__ == '__main__':
    main()
