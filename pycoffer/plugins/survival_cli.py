"""Survival plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'


import click

from pycoffer import main_lib
from pycoffer.runtime import RUNTIMES, RuntimeError_, make_pyz, make_runtime

from .survival import Survival, SurvivalError


@click.group()
def cli():
    pass # pragma: no cover

@cli.command(help='Build the survival USB key.')
@main_lib.opt_configuration
@click.option('-t', '--target', required=True,
    help='The directory of the survival key to build.')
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
@click.option('--no-drill', is_flag=True, default=False,
    help="Don't drill the key after the build.")
def build(conf, target, coffers, profiles, extractor, runtimes, no_drill):
    plg = Survival()
    try:
        lines = plg.build(target, conf=conf,
            coffers=[name.strip() for name in coffers.split(',')] if coffers else None,
            profiles=profiles, extractor=extractor, runtimes=runtimes,
            drill=not no_drill)
    except SurvivalError as exc:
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
@click.option('-d', '--dest', required=True,
    type=click.Path(file_okay=False, dir_okay=True),
    help='The directory which receives runtime-<platform>.')
@click.option('--release', default=None,
    help='The python-build-standalone release (default : the pinned one).')
@click.option('--python-version', default='3.12', show_default=True,
    help='The CPython minor version of the runtime.')
def runtime(platform_, dest, release, python_version):
    try:
        path = make_runtime(platform_, dest, release=release,
            python_version=python_version)
    except RuntimeError_ as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(f'runtime {platform_} prepared in {path}')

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
