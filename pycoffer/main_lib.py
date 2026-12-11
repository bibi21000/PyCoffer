"""PyCoffer main script.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os

import click

from .config import Config


def open_coffer(conf, store, mode, allow_legacy=None):
    """Open the coffer `store` of the configuration `conf`.

    :param allow_legacy: Accept a coffer in the legacy format. By default,
        what the configuration says (False if nothing)."""
    from .config import Config
    confcoff = Config(conf, chkmode=True)
    coffer = confcoff.coffer(store)
    if allow_legacy is None:
        allow_legacy = coffer.get('allow_legacy', False)
    coffer_args = {}
    if 'coffer_key' in coffer:
        coffer_args['coffer_key'] = coffer['coffer_key']
    if 'secure_key' in coffer:
        coffer_args['secure_key'] = coffer['secure_key']
    return coffer['class'](coffer['location'], mode=mode,
        backup=coffer['backup'], allow_legacy=allow_legacy, **coffer_args)

defconffile = os.path.join(os.path.expanduser("~"), ".pycofferrc")
opt_configuration = click.option('-c', "--conf",
    # ~ type=click.File("rb"),
    help="The pycoffer configuration file.",
    show_default=True,
    default=defconffile
)

defprofilesfile = os.path.join(os.path.expanduser("~"), ".pycoffer-profiles.yml")
opt_profiles = click.option('-P', "--profiles",
    help="The profiles file.",
    show_default=True,
    default=defprofilesfile
)

defaults = Config.Defaults(defconffile)

opt_coffer = click.option('-f', "--coffer",
    help='The coffer name.',
    show_default=True,
    default=defaults.get('coffer')
)

