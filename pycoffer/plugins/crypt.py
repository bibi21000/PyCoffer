"""Encrypt/Decrypt external files using keys of coffer
"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os
from typing import ClassVar

from cofferfile.decorator import reify

from . import CliInterface, OtherPlugin, ProfileInterface


class Crypt(OtherPlugin, CliInterface, ProfileInterface):
    desc = "Encrypt/decrypt external files with key's coffer"
    profile_mode = 'r'
    profile_params: ClassVar[dict] = {
        'source': 'The file to encrypt (or to decrypt).',
        'target': 'The file to write.',
        'action': "'encrypt' (default) or 'decrypt'.",
    }
    profile_required = ('source', 'target')

    def profile_run(self, dry=False, source=None, target=None, action='encrypt'):
        """Encrypt or decrypt a file (step of a profile)"""
        if action not in ('encrypt', 'decrypt'):
            raise ValueError(f"crypt action should be 'encrypt' or 'decrypt', not {action!r}")
        if dry is True:
            return [f'would {action} {source} in {target}']
        getattr(self, action)(source, target)
        return [f'{action}ed {source} in {target}']

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.crypt_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    def encrypt(self, source, target):
        """Encrypt source in target"""
        with open(source, "rb") as src, self.crypt_open(target, 'wb') as tgt:
            tgt.write(src.read())

    def decrypt(self, source, target):
        """Decrypt source in target"""
        # The decrypted file is private (0600), whatever the umask
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        if hasattr(os, 'fchmod'):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as tgt, self.crypt_open(source, 'rb') as src:
            tgt.write(src.read())

