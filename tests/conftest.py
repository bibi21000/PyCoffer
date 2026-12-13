import inspect
import secrets
import types

import pytest
from fido2.cose import ES256
from fido2.webauthn import (
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters,
    PublicKeyCredentialRequestOptions,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialType,
    PublicKeyCredentialUserEntity,
)

ES256 = PublicKeyCredentialParameters(
    type=PublicKeyCredentialType.PUBLIC_KEY, alg=ES256.ALGORITHM
)

@pytest.fixture
def random_path():
    """Create and return temporary directory"""
    import tempfile
    tmpdir = tempfile.TemporaryDirectory()
    yield tmpdir.name
    tmpdir.cleanup()

@pytest.fixture
def random_name():
    """Return a random string that can be used as filename"""
    import random
    import string
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=8))

@pytest.fixture
def chromium_profile_factory():
    """Build a fake Chromium profile directory (Bookmarks, Preferences,
    Web Data, History, Extensions) : the layout shared by chrome, edge,
    brave, vivaldi, chromium and opera"""
    import json
    import os
    import sqlite3

    def factory(profile):
        os.makedirs(profile)
        bookmarks = {
            'roots': {
                'bookmark_bar': {
                    'type': 'folder', 'name': 'Bookmarks bar', 'children': [
                        {'type': 'url', 'name': 'Example', 'url': 'https://www.example.com/',
                         'date_added': '13360000000000000'},
                    ],
                },
                'other': {'type': 'folder', 'name': 'Other', 'children': []},
            },
        }
        with open(os.path.join(profile, 'Bookmarks'), 'wt', encoding='utf-8') as f:
            json.dump(bookmarks, f)

        preferences = {'homepage': 'https://www.example.com/'}
        with open(os.path.join(profile, 'Preferences'), 'wt', encoding='utf-8') as f:
            json.dump(preferences, f)

        conn = sqlite3.connect(os.path.join(profile, 'Web Data'))
        conn.execute('CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, '
            'date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1)')
        conn.execute("INSERT INTO autofill (name, value, value_lower, date_created, count) "
            "VALUES ('email', 'user1@example.com', 'user1@example.com', 13360000000000000, 3)")
        conn.execute('CREATE TABLE keywords (short_name VARCHAR NOT NULL, keyword VARCHAR NOT NULL, '
            'favicon_url VARCHAR, url VARCHAR NOT NULL, safe_for_autoreplace INTEGER)')
        conn.execute("INSERT INTO keywords (short_name, keyword, favicon_url, url, safe_for_autoreplace) "
            "VALUES ('DuckDuckGo', 'duckduckgo.com', '', 'https://duckduckgo.com/?q={searchTerms}', 1)")
        conn.execute('CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, date_modified INTEGER, '
            'use_date INTEGER, use_count INTEGER DEFAULT 0, record_type INTEGER DEFAULT 0)')
        conn.execute('CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR)')
        conn.execute("INSERT INTO addresses (guid, date_modified, use_date, use_count, record_type) "
            "VALUES ('guid1', 1600000000, 1600000001, 2, 0)")
        conn.execute("INSERT INTO address_type_tokens (guid, type, value) VALUES "
            "('guid1', 3, 'John'), ('guid1', 5, 'Doe'), ('guid1', 9, 'john.doe@example.com'), "
            "('guid1', 77, '1 rue du Code')")
        conn.commit()
        conn.close()

        conn = sqlite3.connect(os.path.join(profile, 'History'))
        conn.execute('CREATE TABLE urls (id INTEGER PRIMARY KEY, url VARCHAR NOT NULL, '
            'title VARCHAR, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, '
            'last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)')
        conn.execute("INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) "
            "VALUES ('https://www.example.com/', 'Example', 4, 2, 13360000000000000, 0)")
        conn.commit()
        conn.close()

        manifest = {'name': 'Adblock', 'version': '2.0.0', 'description': 'A blocker'}
        ext_dir = os.path.join(profile, 'Extensions', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '2.0.0')
        os.makedirs(ext_dir)
        with open(os.path.join(ext_dir, 'manifest.json'), 'wt', encoding='utf-8') as f:
            json.dump(manifest, f)
        return profile

    return factory

@pytest.fixture
def coffer_conf():
    """Return a test coffer null in a random place and its configuration file"""
    import os
    import tempfile
    tmpdir = tempfile.TemporaryDirectory()
    import yaml

    from pycoffer.config import Config
    conf = Config.generate('test', type='null', location=os.path.join(tmpdir.name, 'test.coffer'))
    conffile = os.path.join(tmpdir.name, 'test.conf')
    with open(conffile, 'wt') as f:
        yaml.safe_dump(conf, f)
    # The configuration holds the keys : private, as for a real user (S6)
    os.chmod(conffile, 0o600)

    yield conffile

    tmpdir.cleanup()

@pytest.fixture
def fido():
    """Return a random string that can be used as filename"""
    import fido2.client
    import fido2.ctap2

    from . import fido2_emulator

    device = fido2_emulator.VirtualCtapDevice()

    # Create CTAP2 client
    ctap2 = fido2.ctap2.Ctap2(device, strict_cbor=False)

    # ~ oldCtap2 = fido2.ctap2.base.Ctap2
    # ~ fido2.ctap2.base.Ctap2 = MockCtap2
    # ~ fido2.ctap2.Ctap2 = MockCtap2
    # ~ fido2.client.Ctap2 = MockCtap2

    yield device, ctap2

    # ~ fido2.ctap2.base.Ctap2 = oldCtap2
    # ~ fido2.ctap2.Ctap2 = oldCtap2
    # ~ fido2.client.Ctap2 = oldCtap2


def pytest_addoption(parser):
    parser.addoption('--backend', default='soft', choices=['soft', 'device'],
                     help="'soft' = in-process emulator, 'device' = real FIDO keys")
    parser.addoption('--fido-origin', default=None,
                     help='Override rp_id/origin used with real devices')


class SoftBackend:
    name = 'soft'
    is_emulator = True

    def __init__(self):
        from .soft_authenticator import SoftAuthenticator, SoftClient
        self.auth = SoftAuthenticator()
        self.client = SoftClient(self.auth)
        self.rp_id = 'pycoffer-test'

    def devices(self):
        return [types.SimpleNamespace(product_name='SoftFIDO2', serial_number='SOFT-1')]


class DeviceBackend:
    name = 'device'
    is_emulator = False

    def __init__(self, rp_id):
        from fido2.client import Fido2Client
        from fido2.hid import CtapHidDevice
        self._fido2_client = Fido2Client
        self._ctap_hid = CtapHidDevice
        self.rp_id = rp_id or 'pycoffer-test'
        self._clients = {}

    def devices(self):
        return list(self._ctap_hid.list_devices())

    def client_for(self, device):
        from fido2.ctap2.extensions import HmacSecretExtension
        key = id(device)
        if key not in self._clients:
            kwargs = {}
            sig = inspect.signature(self._fido2_client.__init__)
            if 'extension_types' in sig.parameters:
                kwargs['extension_types'] = [HmacSecretExtension]
            self._clients[key] = self._fido2_client(
                device, self.rp_id, user_interaction=PromptInteraction(), **kwargs
            )
        return self._clients[key]

    def ctap2(self, device):
        from fido2.ctap2 import Ctap2
        return Ctap2(device)


class PromptInteraction:
    """Non-interactive UserInteraction : skip tests that need a PIN."""

    def prompt_up(self):
        print('\n>>> Touch your key now...')

    def request_pin(self, permissions, rd_id):
        pytest.skip('Device has a PIN set : set FIDO_PIN env or use interactive mode')

    def request_uv(self, permissions, rd_id):
        return True


def pytest_configure(config):
    config.addinivalue_line('markers', 'emulator_only: run only on the soft backend')
    config.addinivalue_line('markers', 'hardware: needs a real key and user touch')


@pytest.fixture(scope='session')
def backend(request):
    if request.config.getoption('--backend') == 'device':
        bk = DeviceBackend(rp_id=request.config.getoption('--fido-origin'))
        if not bk.devices():
            pytest.skip('No FIDO device detected')
        return bk
    return SoftBackend()


@pytest.fixture()
def enrolled(backend):
    """A credential registered with hmacCreateSecret. Returns (rp_id, cred_id)."""
    rp_id = backend.rp_id
    challenge = secrets.token_bytes(32)
    user = PublicKeyCredentialUserEntity(id=secrets.token_bytes(16), name='testkit')
    options = PublicKeyCredentialCreationOptions(
        rp=PublicKeyCredentialRpEntity(id=rp_id, name='FIDO testkit'),
        user=user,
        challenge=challenge,
        pub_key_cred_params=[ES256],
        extensions={'hmacCreateSecret': True},
    )
    if backend.is_emulator:
        result = backend.client.make_credential(options)
        cred_id = result.attestation_object.auth_data.credential_data.credential_id
    else:
        device = backend.devices()[0]
        client = backend.client_for(device)
        result = client.make_credential(options)
        ext = getattr(result, 'client_extension_results', None) \
            or result.extension_results
        if not ext or not ext.get('hmacCreateSecret'):
            pytest.skip('Key refused hmacCreateSecret registration')
        attobj = getattr(result, 'attestation_object', None) \
            or result.response.attestation_object
        cred_id = attobj.auth_data.credential_data.credential_id
    return rp_id, cred_id


def derive(backend, rp_id, cred_id, salt1, salt2=None):
    """Run a hmacGetSecret assertion (works for both backends)."""
    salts = {'salt1': salt1}
    if salt2 is not None:
        salts['salt2'] = salt2
    options = PublicKeyCredentialRequestOptions(
        rp_id=rp_id,
        challenge=secrets.token_bytes(32),
        allow_credentials=[PublicKeyCredentialDescriptor(
            type=PublicKeyCredentialType.PUBLIC_KEY, id=cred_id)],
        extensions={'hmacGetSecret': salts},
    )
    if backend.is_emulator:
        response = backend.client.get_assertion(options).get_response(0)
    else:
        device = backend.devices()[0]
        client = backend.client_for(device)
        response = client.get_assertion(options=options).get_response(0)
    ext = getattr(response, 'client_extension_results', None) \
        or response.extension_results
    return ext['hmacGetSecret']

