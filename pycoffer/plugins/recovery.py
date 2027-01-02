"""Store the 2FA recovery codes (and TOTP secrets) in coffer

One plain text member per service, ``recovery/<service>.txt`` : readable
after extraction with the survival extractor alone.
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os
import re
from typing import ClassVar

from cofferfile.decorator import reify

from . import CliInterface, CofferPlugin, ProfileInterface

PREFIX = 'recovery/'


def arcname_of(service):
    """The member of a service."""
    if not re.fullmatch(r'\w[\w .@+-]{0,99}', service or ''):
        raise ValueError(f'invalid service name : {service!r}')
    return f'{PREFIX}{service}.txt'


class Recovery(CofferPlugin, CliInterface, ProfileInterface):
    desc = "Store 2FA recovery codes in coffer"
    profile_params: ClassVar[dict] = {
        'service': 'The name of the service (google, apple, bank, ...).',
        'file': 'The text file holding its recovery codes.',
    }
    profile_required = ('service', 'file')

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.recovery_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    def profile_run(self, dry=False, service=None, file=None):
        """Import the codes of a service (step of a profile)"""
        arcname_of(service)
        with open(os.path.expanduser(file), encoding='utf-8-sig') as f:
            codes = f.read()
        if dry is True:
            return [f'would store the recovery codes of {service}']
        self.add(service, codes)
        return [f'stored the recovery codes of {service}']

    def add(self, service, codes):
        """Add or replace the codes of a service."""
        arcname = arcname_of(service)
        if not codes.strip():
            raise ValueError(f'no recovery code for {service}')
        self.coffer_file.write(codes.encode('utf-8'), arcname)
        self._modified = True

    def services(self):
        """The services stored in the coffer."""
        return [m.name[len(PREFIX):-4] for m in self.coffer_file.getmembers()
            if m.name.startswith(PREFIX) and m.name.endswith('.txt')]

    def get(self, service):
        """The codes of a service."""
        return self.coffer_file.read(arcname_of(service)).decode('utf-8')
