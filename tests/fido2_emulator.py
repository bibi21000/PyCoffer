import struct
import hmac
import hashlib
import os
import time
import json
import base64
from enum import IntEnum
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union, Any, Optional, Callable, Iterator
from threading import Event

class STATUS(IntEnum):
    """Status code for CTAP keep-alive message."""

    PROCESSING = 1
    UPNEEDED = 2

# CTAP Command codes
class CtapCommand(IntEnum):
    PING = 0x01
    CBOR = 0x10
    MSG = 0x03
    INIT = 0x06
    WINK = 0x08
    CANCEL = 0x11

# CTAP2 Command codes
class Ctap2Command(IntEnum):
    MAKE_CREDENTIAL = 0x01
    GET_ASSERTION = 0x02
    GET_INFO = 0x04
    CLIENT_PIN = 0x06
    RESET = 0x07
    GET_NEXT_ASSERTION = 0x08
    BIO_ENROLLMENT = 0x09
    CREDENTIAL_MANAGEMENT = 0x0A
    SELECTION = 0x0B
    LARGE_BLOBS = 0x0C
    CONFIG = 0x0D

# CTAP Status codes
class CtapStatus(IntEnum):
    SUCCESS = 0x00
    INVALID_COMMAND = 0x01
    INVALID_PARAMETER = 0x02
    INVALID_LENGTH = 0x03
    INVALID_SEQ = 0x04
    TIMEOUT = 0x05
    CHANNEL_BUSY = 0x06
    LOCK_REQUIRED = 0x0A
    INVALID_CHANNEL = 0x0B
    CBOR_UNEXPECTED_TYPE = 0x11
    INVALID_CBOR = 0x12
    MISSING_PARAMETER = 0x14
    LIMIT_EXCEEDED = 0x15
    UNSUPPORTED_EXTENSION = 0x16
    CREDENTIAL_EXCLUDED = 0x19
    PROCESSING = 0x21
    INVALID_CREDENTIAL = 0x22
    USER_ACTION_PENDING = 0x23
    OPERATION_PENDING = 0x24
    NO_OPERATIONS = 0x25
    UNSUPPORTED_ALGORITHM = 0x26
    OPERATION_DENIED = 0x27
    KEY_STORE_FULL = 0x28
    NOT_BUSY = 0x29
    NO_OPERATION_PENDING = 0x2A
    UNSUPPORTED_OPTION = 0x2B
    INVALID_OPTION = 0x2C
    KEEPALIVE_CANCEL = 0x2D
    NO_CREDENTIALS = 0x2E
    USER_ACTION_TIMEOUT = 0x2F
    NOT_ALLOWED = 0x30
    PIN_INVALID = 0x31
    PIN_BLOCKED = 0x32
    PIN_AUTH_INVALID = 0x33
    PIN_AUTH_BLOCKED = 0x34
    PIN_NOT_SET = 0x35
    PIN_REQUIRED = 0x36
    PIN_POLICY_VIOLATION = 0x37
    PIN_TOKEN_EXPIRED = 0x38
    REQUEST_TOO_LARGE = 0x39
    ACTION_TIMEOUT = 0x3A
    UP_REQUIRED = 0x3B
    UV_BLOCKED = 0x3C
    INTEGRITY_FAILURE = 0x3D
    INVALID_SUBCOMMAND = 0x3E
    UV_INVALID = 0x3F
    UNAUTHORIZED_PERMISSION = 0x40

# COSE Algorithm Identifiers
class CoseAlg(IntEnum):
    ES256 = -7
    EDDSA = -8
    RS256 = -257

@dataclass
class CredentialData:
    id: bytes
    rp_id: str
    user_id: bytes
    user_name: str
    private_key: bytes
    sign_count: int = 0

class VirtualCtapDevice:
    def __init__(self, device_name="Virtual FIDO2 Authenticator", aaguid=None):
        # Device information
        self.device_name = device_name
        self.aaguid = aaguid or os.urandom(16)
        self.version = (2, 0)  # CTAP2 version

        # Credentials storage
        self.credentials: List[CredentialData] = []

        # Capabilities and options
        self.capabilities = 0x01 | 0x10 | 0x03 | 0x06 | 0x08 | 0x11
        self._capabilities = {
            "versions": ["FIDO_2_0", "FIDO_2_1", "U2F_V2"],
            "extensions": ["hmac-secret", "credProtect"],
            "options": {
                "rk": True,  # resident key support
                "up": True,  # user presence
                "uv": True,  # user verification
                "plat": False,  # platform authenticator (set false for virtual security key)
                "clientPin": True,
                "credentialMgmtPreview": True,
                "credentialManagement": True,
                "authnrCfg": True,
                "bioEnroll": False,
                "largeBlobs": True,
                "makeCredUvNotRqd": True,
                "alwaysUv": False,
                "setMinPINLength": True
            }
        }

        # PIN handling
        self._pin = None
        self._pin_retries = 8
        self._pin_token = None

    def call(
        self,
        cmd: int,
        data: bytes = b"",
        event: Optional[Event] = None,
        on_keepalive: Optional[Callable[[STATUS], None]] = None,
    ) -> bytes:

        print(cmd)
        print(cmd)
        if cmd == 0:
            return struct.pack(">B", CtapStatus.INVALID_LENGTH)

        if cmd == CtapCommand.PING:
            return data
        elif cmd == CtapCommand.INIT:
            return self._handle_init(data)
        elif cmd == CtapCommand.CBOR:
            return self._handle_cbor(data)
        elif cmd == CtapCommand.MSG:
            return self._handle_u2f(data)
        elif cmd == CtapCommand.WINK:
            # Simulate a wink (normally would flash an LED)
            print("🔔 WINK - Authenticator is blinking!")
            return struct.pack(">B", CtapStatus.SUCCESS)
        elif cmd == CtapCommand.CANCEL:
            # Cancel any pending operation
            return struct.pack(">B", CtapStatus.SUCCESS)
        else:
            return struct.pack(">B", CtapStatus.INVALID_COMMAND)

    def _handle_init(self, data: bytes) -> bytes:
        """Handle CTAP initialization."""
        if len(data) != 8:
            return struct.pack(">B", CtapStatus.INVALID_LENGTH)

        nonce = data
        channel_id = os.urandom(4)
        protocol_version = 2  # CTAP2

        # Format: status(1) | protocol_version(1) | major_version(1) |
        # minor_version(1) | build_version(1) | capabilities(1) | channel_id(4) | nonce(8)
        response = struct.pack(
            ">BBBBBBIIIIII",
            CtapStatus.SUCCESS,
            protocol_version,
            self.version[0],  # major
            self.version[1],  # minor
            0,  # build
            0x04,  # capabilities (CBOR)
            *struct.unpack(">I", channel_id),
            *struct.unpack(">II", nonce)
        )

        return response

    def _handle_cbor(self, data: bytes) -> bytes:
        """Handle CTAP2 CBOR-encoded commands."""
        import cbor2

        if not data:
            return struct.pack(">B", CtapStatus.INVALID_LENGTH)

        cmd = data[0]
        cbor_data = data[1:]

        try:
            decoded = cbor2.loads(cbor_data) if cbor_data else {}
        except Exception:
            return struct.pack(">B", CtapStatus.INVALID_CBOR)

        if cmd == Ctap2Command.GET_INFO:
            return self._handle_get_info()
        elif cmd == Ctap2Command.MAKE_CREDENTIAL:
            return self._handle_make_credential(decoded)
        elif cmd == Ctap2Command.GET_ASSERTION:
            return self._handle_get_assertion(decoded)
        elif cmd == Ctap2Command.CLIENT_PIN:
            return self._handle_client_pin(decoded)
        elif cmd == Ctap2Command.RESET:
            return self._handle_reset()
        elif cmd == Ctap2Command.CREDENTIAL_MANAGEMENT:
            return self._handle_credential_management(decoded)
        else:
            return struct.pack(">B", CtapStatus.INVALID_COMMAND)

    def _handle_get_info(self) -> bytes:
        """Handle GET_INFO command."""
        import cbor2

        # Prepare the response
        response_data = {
            0x01: self._capabilities["versions"],
            0x02: self.aaguid,
            0x03: self._capabilities["options"],
            0x04: self._capabilities["extensions"],
        }

        # Add optional fields
        if "maxMsgSize" in self._capabilities:
            response_data[0x05] = self._capabilities["maxMsgSize"]
        if "pinUvAuthProtocols" in self._capabilities:
            response_data[0x06] = self._capabilities["pinUvAuthProtocols"]

        # Encode and return
        encoded = cbor2.dumps(response_data)
        return struct.pack(">B", CtapStatus.SUCCESS) + encoded

    def _handle_make_credential(self, data: Dict) -> bytes:
        """Handle MakeCredential command."""
        import cbor2

        # Required parameters
        if 0x01 not in data or 0x02 not in data or 0x03 not in data:
            return struct.pack(">B", CtapStatus.MISSING_PARAMETER)

        client_data_hash = data[0x01]
        rp = data[0x02]
        user = data[0x03]
        pub_key_cred_params = data[0x04]

        # Optional parameters
        exclude_list = data.get(0x05, [])
        extensions = data.get(0x06, {})
        options = data.get(0x07, {})
        pin_auth = data.get(0x08)
        pin_protocol = data.get(0x09)

        # Check if we need to verify PIN
        if self._pin and options.get("uv", True):
            if not pin_auth or not pin_protocol:
                return struct.pack(">B", CtapStatus.PIN_REQUIRED)

            # Verify PIN auth token (simplified for this example)
            if not self._verify_pin_auth(client_data_hash, pin_auth):
                return struct.pack(">B", CtapStatus.PIN_AUTH_INVALID)

        # Check for excluded credentials
        for cred in exclude_list:
            for stored_cred in self.credentials:
                if stored_cred.id == cred["id"]:
                    return struct.pack(">B", CtapStatus.CREDENTIAL_EXCLUDED)

        # Find a supported algorithm
        supported_alg = None
        for param in pub_key_cred_params:
            if param["alg"] == CoseAlg.ES256:
                supported_alg = CoseAlg.ES256
                break

        if not supported_alg:
            return struct.pack(">B", CtapStatus.UNSUPPORTED_ALGORITHM)

        # Generate credential ID and key pair
        cred_id = os.urandom(16)
        private_key = os.urandom(32)  # Simplified, not a real EC key

        # Create attestation statement (simplified)
        attestation_stmt = {
            "alg": supported_alg,
            "sig": os.urandom(64),  # Simplified signature
        }

        # Store the credential
        new_credential = CredentialData(
            id=cred_id,
            rp_id=rp["id"],
            user_id=user["id"],
            user_name=user.get("name", ""),
            private_key=private_key,
            sign_count=0
        )
        self.credentials.append(new_credential)

        # Prepare authenticator data
        rp_id_hash = hashlib.sha256(rp["id"].encode()).digest()
        flags = 0
        flags |= 0x01  # User Present
        if options.get("uv", False):
            flags |= 0x04  # User Verified
        flags |= 0x40  # Attested credential data included
        flags |= 0x80  # Extension data included if we have extensions

        # Counter (4 bytes)
        counter = struct.pack(">I", 0)

        # AAGUID (16 bytes)
        aaguid = self.aaguid

        # Credential ID length (2 bytes)
        cred_id_len = struct.pack(">H", len(cred_id))

        # Credential public key (COSE format, simplified)
        cose_key = cbor2.dumps({
            1: 2,  # kty: EC2
            3: -7,  # alg: ES256
            -1: 1,  # crv: P-256
            -2: os.urandom(32),  # x coordinate
            -3: os.urandom(32),  # y coordinate
        })

        # Build authenticator data
        auth_data = rp_id_hash + bytes([flags]) + counter + aaguid + cred_id_len + cred_id + cose_key

        # Extension data if needed
        ext_data = b""
        if extensions:
            ext_cbor = cbor2.dumps(extensions)
            ext_data = ext_cbor

        # Build attestation object
        attestation_obj = {
            "fmt": "packed",
            "authData": auth_data + ext_data,
            "attStmt": attestation_stmt
        }

        # Encode and return
        encoded = cbor2.dumps(attestation_obj)
        return struct.pack(">B", CtapStatus.SUCCESS) + encoded

    def _handle_get_assertion(self, data: Dict) -> bytes:
        """Handle GetAssertion command."""
        import cbor2

        # Required parameters
        if 0x01 not in data or 0x02 not in data:
            return struct.pack(">B", CtapStatus.MISSING_PARAMETER)

        rp_id = data[0x01]
        client_data_hash = data[0x02]

        # Optional parameters
        allow_list = data.get(0x03, [])
        extensions = data.get(0x04, {})
        options = data.get(0x05, {})
        pin_auth = data.get(0x06)
        pin_protocol = data.get(0x07)

        # Check if we need to verify PIN
        if self._pin and options.get("uv", True):
            if not pin_auth or not pin_protocol:
                return struct.pack(">B", CtapStatus.PIN_REQUIRED)

            # Verify PIN auth token (simplified)
            if not self._verify_pin_auth(client_data_hash, pin_auth):
                return struct.pack(">B", CtapStatus.PIN_AUTH_INVALID)

        # Find matching credentials
        matching_creds = []

        # If allow list is provided, use it to filter credentials
        if allow_list:
            for allow_cred in allow_list:
                for cred in self.credentials:
                    if cred.id == allow_cred["id"] and cred.rp_id == rp_id:
                        matching_creds.append(cred)
        else:
            # Otherwise, find all credentials matching RP ID
            for cred in self.credentials:
                if cred.rp_id == rp_id:
                    matching_creds.append(cred)

        if not matching_creds:
            return struct.pack(">B", CtapStatus.NO_CREDENTIALS)

        # Use the first matching credential
        cred = matching_creds[0]

        # Increment sign count
        cred.sign_count += 1

        # Prepare authenticator data
        rp_id_hash = hashlib.sha256(rp_id.encode()).digest()
        flags = 0
        flags |= 0x01  # User Present
        if options.get("uv", False):
            flags |= 0x04  # User Verified
        if extensions:
            flags |= 0x80  # Extension data included

        # Counter (4 bytes)
        counter = struct.pack(">I", cred.sign_count)

        # Build authenticator data
        auth_data = rp_id_hash + bytes([flags]) + counter

        # Extension data if needed
        ext_data = b""
        if extensions:
            ext_cbor = cbor2.dumps(extensions)
            ext_data = ext_cbor
            auth_data += ext_data

        # Create signature (simplified)
        signature_base = auth_data + client_data_hash
        signature = hmac.new(cred.private_key, signature_base, hashlib.sha256).digest()

        # Prepare assertion response
        assertion = {
            0x01: auth_data,  # authenticator data
            0x02: cred.id,    # credential ID
            0x03: signature,  # signature
            0x04: {           # user entity
                "id": cred.user_id,
                "name": cred.user_name
            }
        }

        # Provide number of credentials if more than one match
        if len(matching_creds) > 1:
            assertion[0x05] = len(matching_creds)

        # Encode and return
        encoded = cbor2.dumps(assertion)
        return struct.pack(">B", CtapStatus.SUCCESS) + encoded

    def _handle_client_pin(self, data: Dict) -> bytes:
        """Handle ClientPIN command."""
        import cbor2

        if 0x01 not in data:  # pinProtocol
            return struct.pack(">B", CtapStatus.MISSING_PARAMETER)

        pin_protocol = data[0x01]
        sub_command = data.get(0x02)

        if sub_command == 0x01:  # getPINRetries
            response = {
                0x03: self._pin_retries
            }
        elif sub_command == 0x02:  # getKeyAgreement
            # Generate key pair (simplified)
            public_key = os.urandom(32)
            response = {
                0x01: {  # COSE_Key
                    1: 2,  # kty: EC2
                    3: -25,  # alg: ECDH-ES+HKDF-256
                    -1: 1,  # crv: P-256
                    -2: public_key,  # x-coordinate
                    -3: os.urandom(32)  # y-coordinate
                }
            }
        elif sub_command == 0x03:  # setPIN
            self._pin = "123456"  # Simplified
            self._pin_retries = 8
            response = {}
        elif sub_command == 0x04:  # changePIN
            self._pin = "654321"  # Simplified
            response = {}
        elif sub_command == 0x05:  # getPINToken
            # Generate PIN token (simplified)
            self._pin_token = os.urandom(16)
            response = {
                0x02: self._pin_token
            }
        else:
            return struct.pack(">B", CtapStatus.INVALID_SUBCOMMAND)

        # Encode and return
        encoded = cbor2.dumps(response)
        return struct.pack(">B", CtapStatus.SUCCESS) + encoded

    def _handle_reset(self) -> bytes:
        """Handle Reset command."""
        # Clear all credentials and reset PIN
        self.credentials = []
        self._pin = None
        self._pin_retries = 8
        self._pin_token = None

        return struct.pack(">B", CtapStatus.SUCCESS)

    def _handle_credential_management(self, data: Dict) -> bytes:
        """Handle CredentialManagement command."""
        import cbor2

        if 0x01 not in data:  # subCommand
            return struct.pack(">B", CtapStatus.MISSING_PARAMETER)

        sub_command = data[0x01]
        pin_protocol = data.get(0x02)
        pin_auth = data.get(0x03)

        # Check PIN authentication
        if not self._pin_token:
            return struct.pack(">B", CtapStatus.PIN_REQUIRED)

        if sub_command == 0x01:  # getCredsMetadata
            response = {
                0x01: len(self.credentials),  # existing cred count
                0x02: 50  # max cred count
            }
        elif sub_command == 0x02:  # enumCreds
            rp_id_hash = data.get(0x04)

            # Filter credentials by RP ID hash if provided
            creds = self.credentials
            if rp_id_hash:
                creds = [c for c in creds if hashlib.sha256(c.rp_id.encode()).digest() == rp_id_hash]

            # Return credential information
            cred_list = []
            for cred in creds:
                cred_info = {
                    0x01: cred.user_id,
                    0x02: {"id": cred.id},
                    0x03: {"id": cred.rp_id, "name": cred.rp_id}
                }
                cred_list.append(cred_info)

            response = {
                0x05: cred_list
            }
        elif sub_command == 0x03:  # deleteCred
            cred_id = data.get(0x04, {}).get("id")

            # Find and delete the credential
            for i, cred in enumerate(self.credentials):
                if cred.id == cred_id:
                    self.credentials.pop(i)
                    break

            response = {}
        else:
            return struct.pack(">B", CtapStatus.INVALID_SUBCOMMAND)

        # Encode and return
        encoded = cbor2.dumps(response)
        return struct.pack(">B", CtapStatus.SUCCESS) + encoded

    def _handle_u2f(self, data: bytes) -> bytes:
        """Handle U2F (CTAP1) messages for backward compatibility."""
        if not data:
            return struct.pack(">B", CtapStatus.INVALID_LENGTH)

        # U2F Register or Authenticate
        return struct.pack(">B", CtapStatus.SUCCESS) + os.urandom(16)

    def _verify_pin_auth(self, client_data_hash: bytes, pin_auth: bytes) -> bool:
        """Verify PIN auth token (simplified)."""
        if not self._pin_token:
            return False

        # In a real implementation, this would use HMAC
        expected_auth = hmac.new(self._pin_token, client_data_hash, hashlib.sha256).digest()[:16]
        return pin_auth == expected_auth

