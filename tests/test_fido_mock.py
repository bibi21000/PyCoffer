# -*- encoding: utf-8 -*-
"""Tests of the FIDO plugin which don't need a key : devices are faked,
with the structures really returned by fido2 (dicts indexed by integers)

"""
from types import SimpleNamespace
from unittest import mock

import pytest
from click.testing import CliRunner
from fido2.ctap2 import ClientPin
from fido2.ctap2.credman import CredentialManagement

import pycoffer.plugins.fido_cli
from pycoffer import main_cli
from pycoffer.plugins.fido import Fido

RESULT = CredentialManagement.RESULT


class FakeCredMgmt:
    """What CredentialManagement returns : int keys, creds listed by rp id hash"""
    RESULT = RESULT
    instances = []

    def __init__(self, ctap2, protocol, token):
        self.hash_requests = []
        FakeCredMgmt.instances.append(self)

    def enumerate_rps(self):
        return [
            {RESULT.RP: {'id': 'example.org', 'name': 'Example'}, RESULT.RP_ID_HASH: b'hash-1'},
            {RESULT.RP: {'id': 'other.net'}, RESULT.RP_ID_HASH: b'hash-2'},
        ]

    def enumerate_creds(self, rp_id_hash):
        self.hash_requests.append(rp_id_hash)
        if rp_id_hash == b'hash-2':
            return []
        return [
            {RESULT.CREDENTIAL_ID: {'type': 'public-key', 'id': bytes(range(32))},
             RESULT.USER: {'id': b'user-id-0123456789', 'name': 'alice', 'displayName': 'Alice A.'}},
            {RESULT.CREDENTIAL_ID: {'type': 'public-key', 'id': bytes(range(32, 64))},
             RESULT.USER: {'id': b'user-id-9876543210', 'name': 'bob'}},
        ]


def fake_client(options):
    client = mock.MagicMock()
    client.info.options = options
    return client


class FakeClientPin:
    """What ClientPin looks like for list_rps : a protocol and a token"""
    PERMISSION = ClientPin.PERMISSION

    def __init__(self, ctap2):
        self.protocol = SimpleNamespace(version=1)

    def get_pin_token(self, pin, permissions=None, permissions_rpid=None):
        return b'fake-token'


@pytest.fixture
def fake_fido(mocker):
    FakeCredMgmt.instances.clear()
    mocker.patch.object(Fido, 'get_client', return_value=(fake_client({'credMgmt': True}), None))
    mocker.patch.object(Fido, '_imp_fido2_ctap2', SimpleNamespace(
        Ctap2=lambda device: object(),
        ClientPin=FakeClientPin,
        CredentialManagement=FakeCredMgmt,
    ))
    return Fido


def test_list_rps(fake_fido, capsys):
    fake_fido.list_rps(object(), '1234')
    out = capsys.readouterr().out
    assert '1. RP: Example (example.org)' in out
    assert '2. RP: other.net (other.net)' in out
    assert '1.1. Alice A.' in out
    assert '1.2. bob' in out
    assert 'User: alice' in out
    assert 'Created: Unknown' in out
    assert 'Summary: Found 2 total credentials, 0 with HMAC_SECRET' in out
    # The credentials are asked with the hash of the rp, not with its id
    assert FakeCredMgmt.instances[0].hash_requests == [b'hash-1', b'hash-2']


def test_list_rps_not_supported(mocker):
    mocker.patch.object(Fido, 'get_client', return_value=(fake_client({}), None))
    with pytest.raises(TypeError, match='credentialMgmt'):
        Fido.list_rps('my-device', '1234')


def test_check(mocker):
    mocker.patch.object(Fido, 'derive', return_value=(b'key', None))
    assert Fido.check(object(), b'cred', 'rp') is True
    mocker.patch.object(Fido, 'derive', return_value=(None, None))
    assert Fido.check(object(), [b'cred'], 'rp') is False
    mocker.patch.object(Fido, 'derive', side_effect=ValueError)
    assert Fido.check(object(), b'cred', 'rp') is False


def fake_device(cbor=True):
    return SimpleNamespace(
        product_name='Fake Key', serial_number=None,
        descriptor=SimpleNamespace(vid=0x1ea8, pid=0xfc26, path='/dev/hidraw3'),
        capabilities=0x04 | 0x01 if cbor else 0x08,
    )


def test_get_infos_format():
    infos = Fido.get_infos(fake_device(cbor=False))
    assert infos['usb_id'] == '1ea8:fc26'
    assert infos['path'] == '/dev/hidraw3'
    assert infos['serial_number'] == 'None'
    assert infos['product_name'] == 'Fake Key'
    assert infos['info'] is None


@pytest.mark.parametrize('with_info', [True, False])
def test_cli_check_fido_lists_devices(mocker, with_info):
    """Devices without CTAP2 (no CBOR) have no info : they are listed all the same"""
    info = SimpleNamespace(versions=['U2F_V2', 'FIDO_2_0']) if with_info else None
    infos = {'path': '/dev/hidraw3', 'usb_id': '1ea8:fc26', 'product_name': 'Fake Key', 'info': info}
    mocker.patch.object(Fido, 'get_devices', return_value=[object()])
    mocker.patch.object(Fido, 'get_infos', return_value=infos)
    result = CliRunner().invoke(pycoffer.plugins.fido_cli.fido, ['--all'])
    if result.exception is not None and isinstance(result.exception, SystemExit) is False:
        raise result.exception
    assert result.exit_code == 0
    assert '/dev/hidraw3(1ea8:fc26)' in result.output
    assert 'Fake Key' in result.output
    assert ('U2F_V2 FIDO_2_0' in result.output) is with_info
    details = CliRunner().invoke(pycoffer.plugins.fido_cli.fido, ['--details'])
    assert details.exit_code == 0
    assert 'hidraw3' in details.output


def test_cli_check_group_has_fido_command():
    assert 'fido' in main_cli.check.commands
