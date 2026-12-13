"""Survival plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'


import os

import click

from pycoffer import main_lib
from pycoffer.runtime import RUNTIMES, RuntimeError_, make_pyz, make_runtime
from pycoffer.shamir import ShamirError, decode_share, encode_share
from pycoffer.shamir import join as shamir_join
from pycoffer.shamir import split as shamir_split

from .survival import Survival, SurvivalError


@click.group()
def cli():
    pass # pragma: no cover

@cli.command(help='Build the survival USB key.')
@main_lib.opt_configuration
@click.option('-t', '--target', required=True,
    help='The directory of the survival key to build : a directory, a '
         'device (/dev/sdb1), a volume label or "usb" to pick the USB '
         'media automatically (a compatible FAT/exFAT one is chosen, you '
         'are asked when several are mounted).')
@click.option('--coffers', default=None,
    help='Comma separated list of the survival coffers to copy (default : all).')
@click.option('-P', '--profiles', default=None,
    help='The profiles file to copy on the key.')
@click.option('-E', '--extractor', default=None,
    help='The directory of the layer 3 extractor sources '
         '(default : the extractor/ directory of the sources tree).')
@click.option('-R', '--runtimes', default=None,
    type=click.Path(file_okay=False, dir_okay=True),
    help='A directory holding the portable runtimes (runtime-<os> dirs, '
         'built with pycoffer runtime).')
@click.option('-B', '--binaries', default=None,
    type=click.Path(file_okay=False, dir_okay=True),
    help='A directory holding the prebuilt static extractor binaries '
         'from the release (convenience only).')
@click.option('-F', '--files', default=None,
    help='Comma separated list of extra files/directories to copy on the '
         'key, in files/.')
@click.option('--build-binaries', is_flag=True, default=False,
    help='Build the extractor binaries the host can and put them on the '
         'key (needs a C compiler).')
@click.option('--allow-any-fs', is_flag=True, default=False,
    help='Build even when the target filesystem is not FAT/exFAT.')
@click.option('--no-drill', is_flag=True, default=False,
    help="Don't drill the key after the build.")
def build(conf, target, coffers, profiles, extractor, runtimes, binaries,
        files, build_binaries, allow_any_fs, no_drill):
    plg = Survival()
    try:
        lines = plg.build(target, conf=conf,
            coffers=[name.strip() for name in coffers.split(',')] if coffers else None,
            profiles=profiles, extractor=extractor, runtimes=runtimes,
            binaries=binaries,
            files=[item.strip() for item in files.split(',')] if files else None,
            build_binaries=build_binaries, allow_fs=allow_any_fs,
            drill=not no_drill)
    except SurvivalError as exc:
        raise click.ClickException(str(exc)) from None
    for line in lines:
        click.echo(line)

@cli.command(help='Update an existing survival USB key (coffers, recipes, '
    'binaries, manifest, paper sheet).')
@main_lib.opt_configuration
@click.argument('target')
@click.option('--coffers', default=None,
    help='Comma separated list of the survival coffers to update (default : all).')
@click.option('-P', '--profiles', default=None,
    help='The profiles file to copy on the key.')
@click.option('-E', '--extractor', default=None,
    help='The directory of the layer 3 extractor sources '
         '(default : the extractor/ directory of the sources tree).')
@click.option('-R', '--runtimes', default=None,
    type=click.Path(file_okay=False, dir_okay=True),
    help='A directory holding the portable runtimes (runtime-<os> dirs, '
         'built with pycoffer runtime).')
@click.option('-B', '--binaries', default=None,
    type=click.Path(file_okay=False, dir_okay=True),
    help='A directory holding the prebuilt static extractor binaries '
         'from the release (convenience only).')
@click.option('-F', '--files', default=None,
    help='Comma separated list of extra files/directories to copy on the '
         'key, in files/.')
@click.option('--build-binaries', is_flag=True, default=False,
    help='Rebuild the extractor binaries the host can (needs a C compiler).')
@click.option('--allow-any-fs', is_flag=True, default=False,
    help='Update even when the target filesystem is not FAT/exFAT.')
@click.option('--no-drill', is_flag=True, default=False,
    help="Don't drill the key after the update.")
@click.option('--no-layer3', is_flag=True, default=False,
    help='Skip the layer 3 proof of the drill.')
@click.option('--report', default=None,
    help='Write the dated drill report to this file (kept with the keys).')
def update(conf, target, coffers, profiles, extractor, runtimes, binaries,
        files, build_binaries, allow_any_fs, no_drill, no_layer3, report):
    plg = Survival()
    try:
        lines = plg.update(target, conf=conf,
            coffers=[name.strip() for name in coffers.split(',')] if coffers else None,
            profiles=profiles, extractor=extractor, runtimes=runtimes,
            binaries=binaries,
            files=[item.strip() for item in files.split(',')] if files else None,
            build_binaries=build_binaries, allow_fs=allow_any_fs,
            drill=not no_drill, layer3=not no_layer3, report=report)
    except SurvivalError as exc:
        if report is not None:
            click.echo(f'report written to {report}')
        raise click.ClickException(str(exc)) from None
    for line in lines:
        click.echo(line)

@cli.command(help='Build the thin pycoffer.pyz zipapp (layer 2, see SURVIVAL_KEY.md D1).')
@click.argument('dest', required=False, default=None,
    type=click.Path(file_okay=False, dir_okay=True))
def pyz(dest):
    click.echo(f'pyz written to {make_pyz(dest)}')

@cli.command(help='Download and prepare a portable CPython runtime (layer 2, needs a network).')
@click.option('-p', '--platform', 'platform_', default='linux',
    type=click.Choice(sorted(RUNTIMES)), show_default=True,
    help='The target platform of the runtime.')
@click.option('-m', '--machine', default=None,
    help='The target machine of the runtime (default : the machine of '
         'this host). Available : x86_64 and aarch64 for every platform '
         '(see RUNTIMES in pycoffer/runtime.py). The default machine of '
         'the platform goes to runtime-<platform>, the others to '
         'runtime-<platform>-<machine>.')
@click.option('-d', '--dest', required=True,
    type=click.Path(file_okay=False, dir_okay=True),
    help='The directory which receives runtime-<platform>.')
@click.option('--release', default=None,
    help='The python-build-standalone release (default : the pinned one).')
@click.option('--python-version', default='3.12', show_default=True,
    help='The CPython minor version of the runtime.')
def runtime(platform_, machine, dest, release, python_version):
    try:
        path = make_runtime(platform_, dest, release=release,
            python_version=python_version, machine=machine)
    except RuntimeError_ as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(f'runtime {platform_} prepared in {path}')

@cli.command(help='Write the paper sheet (key C) of a built key, see SURVIVAL_KEY.md D7.')
@click.argument('target')
@main_lib.opt_configuration
@click.option('--out', default=None,
    help='Where to write the sheet (default : a sibling of the key, '
         '<target>.paper.txt).')
def paper(conf, target, out):
    plg = Survival()
    try:
        path = plg.paper(target, conf=conf, out=out)
    except SurvivalError as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(f'paper sheet written to {path}')

@cli.command(help='Split a decryption key into Shamir shares (key B, see SURVIVAL_KEY.md D9).')
@click.argument('key')
@click.option('-n', '--shares', default=3, show_default=True, type=click.IntRange(2, 255),
    help='The number of shares (each kept in a separate place).')
@click.option('-t', '--threshold', default=2, show_default=True, type=click.IntRange(2, 255),
    help='The shares needed to rebuild the key.')
@click.option('-d', '--dest', required=True,
    type=click.Path(file_okay=False, dir_okay=True),
    help='The directory which receives the share-<i>-of-<n>.txt files '
         '(print them, never store them on the key).')
def split(key, shares, threshold, dest):
    try:
        if threshold > shares:
            raise ShamirError(
                f'invalid split : need 2 <= threshold ({threshold}) <= shares ({shares})')
        secret = _load_key(key)
        parts = shamir_split(secret, shares, threshold)
    except (ShamirError, SurvivalError) as exc:
        raise click.ClickException(str(exc)) from None
    os.makedirs(dest, exist_ok=True)
    paths = []
    for part in parts:
        path = os.path.join(dest, f'share-{part[0]}-of-{shares}.txt')
        with open(path, 'wt', encoding='utf-8') as f:
            f.write(encode_share(part, shares, threshold))
        paths.append(path)
    click.echo(f'{shares} shares ({threshold} needed to rebuild) written to {dest}')
    click.echo('print each share on paper and keep them in separate places')

@cli.command(help='Rebuild a decryption key from its Shamir shares.')
@click.argument('share_files', nargs=-1, required=True,
    type=click.Path(exists=True, dir_okay=False))
@click.option('-o', '--out', required=True,
    type=click.Path(file_okay=True, dir_okay=False),
    help='Where to write the rebuilt key (64 hex chars, mode 600).')
def join(share_files, out):
    try:
        parts = []
        for path in share_files:
            with open(path, 'rt', encoding='utf-8') as f:
                parts.append(decode_share(f.read()))
        secret = shamir_join(parts)
    except (OSError, ShamirError) as exc:
        raise click.ClickException(str(exc)) from None
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wt', encoding='utf-8') as f:
        f.write(secret.hex() + '\n')
    click.echo(f'key rebuilt from {len(parts)} shares, written to {out}')
    click.echo('wipe it as soon as it has been used (it is the key)')

def _load_key(key):
    """A key from the command line : 64 hex chars or @keyfile"""
    if key.startswith('@'):
        try:
            with open(key[1:], 'rt', encoding='utf-8') as f:
                key = f.read().strip()
        except OSError as exc:
            raise SurvivalError(f'key file not found : {exc}') from None
    try:
        secret = bytes.fromhex(key)
    except ValueError:
        raise ShamirError('not a hex key : pass 64 hex chars or @keyfile') from None
    if not secret:
        raise ShamirError('empty key : pass 64 hex chars or @keyfile')
    return secret

@cli.command(help='Drill the survival USB key.')
@click.argument('target')
@main_lib.opt_configuration
@click.option('--report', default=None,
    help='Write the dated drill report to this file (kept with the keys).')
@click.option('--no-layer3', is_flag=True, default=False,
    help="Skip the layer 3 proof (compile + selftest + extraction).")
def drill(conf, target, report, no_layer3):
    plg = Survival()
    try:
        lines = plg.drill(target, conf=conf, layer3=not no_layer3,
            report=report)
    except SurvivalError as exc:
        if report is not None:
            click.echo(f'report written to {report}')
        raise click.ClickException(str(exc)) from None
    for line in lines:
        click.echo(line)
