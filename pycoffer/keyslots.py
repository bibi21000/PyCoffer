"""Key slots : one random master key, wrapped once per hardware key.

Each slot holds an X25519 public key derived from the key's hmac-secret
output, and the master key sealed to it. No secret is stored in clear.
"""
import base64
import hashlib
import hmac
import json

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.utils import random

VERSION = 1
MASTER_SIZE = 64  # coffer_key + secure_key


class KeySlotError(Exception):
    pass


def _kdf(secret: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 (RFC 5869), empty salt, one 32 bytes block"""
    prk = hmac.new(bytes(32), secret, hashlib.sha256).digest()
    return hmac.new(prk, info + b'\x01', hashlib.sha256).digest()


def _private_key(hmac_output: bytes) -> PrivateKey:
    if not isinstance(hmac_output, bytes) or len(hmac_output) != 32:
        raise KeySlotError('hmac-secret output must be 32 bytes')
    return PrivateKey(_kdf(hmac_output, b'pycoffer-slot-v1'))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _mac(master: bytes, slots: list) -> str:
    body = json.dumps([VERSION, slots], sort_keys=True).encode()
    return _b64(hmac.new(_kdf(master, b'pycoffer-header-v1'), body, hashlib.sha256).digest())


def _slot(master: bytes, cred_id: bytes, public: bytes, label: str) -> dict:
    return {'cred_id': _b64(cred_id), 'label': label, 'public': _b64(public),
            'wrapped': _b64(SealedBox(PublicKey(public)).encrypt(master))}


class KeySlots:

    def __init__(self, slots: list, mac: str):
        self.slots = slots
        self.mac = mac

    @classmethod
    def create(cls, hmac_output: bytes, cred_id: bytes, label: str):
        """Return (keyslots, master_key) with a first slot"""
        master = random(MASTER_SIZE)
        public = bytes(_private_key(hmac_output).public_key)
        slots = [_slot(master, cred_id, public, label)]
        return cls(slots, _mac(master, slots)), master

    @property
    def cred_ids(self) -> list:
        return [base64.b64decode(s['cred_id']) for s in self.slots]

    def verify(self, master: bytes):
        if not hmac.compare_digest(_mac(master, self.slots).encode(), self.mac.encode()):
            raise KeySlotError('Header authentication failed')

    def open(self, hmac_output: bytes, cred_id: bytes) -> bytes:
        """Return the master key"""
        private = _private_key(hmac_output)
        for slot in self.slots:
            if slot['cred_id'] == _b64(cred_id):
                try:
                    master = SealedBox(private).decrypt(base64.b64decode(slot['wrapped']))
                except CryptoError:
                    raise KeySlotError('This key cannot open this slot') from None
                self.verify(master)
                return master
        raise KeySlotError('No slot for this credential')

    def add(self, master: bytes, hmac_output: bytes, cred_id: bytes, label: str):
        self.verify(master)
        if cred_id in self.cred_ids:
            raise KeySlotError('Credential already enrolled')
        public = bytes(_private_key(hmac_output).public_key)
        self.slots.append(_slot(master, cred_id, public, label))
        self.mac = _mac(master, self.slots)

    def remove(self, master: bytes, cred_id: bytes) -> bytes:
        """Remove a slot and return a NEW master key : data must be re-encrypted"""
        self.verify(master)
        kept = [s for s in self.slots if s['cred_id'] != _b64(cred_id)]
        if len(kept) == len(self.slots):
            raise KeySlotError('No slot for this credential')
        if not kept:
            raise KeySlotError("Can't remove the last slot")
        new = random(MASTER_SIZE)
        self.slots = [_slot(new, base64.b64decode(s['cred_id']),
                            base64.b64decode(s['public']), s['label']) for s in kept]
        self.mac = _mac(new, self.slots)
        return new

    def to_bytes(self) -> bytes:
        return json.dumps({'version': VERSION, 'slots': self.slots, 'mac': self.mac}).encode()

    @classmethod
    def from_bytes(cls, data: bytes):
        try:
            header = json.loads(data)
            if header['version'] != VERSION:
                raise KeySlotError('Unsupported header version')
            return cls(header['slots'], header['mac'])
        except (ValueError, KeyError, TypeError):
            raise KeySlotError('Invalid header') from None
