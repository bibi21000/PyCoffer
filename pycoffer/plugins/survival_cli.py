"""Survival plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import click

from pycoffer import main_lib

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
@click.option('--no-drill', is_flag=True, default=False,
    help="Don't drill the key after the build.")
def build(conf, target, coffers, profiles, extractor, no_drill):
    plg = Survival()
    try:
        lines = plg.build(target, conf=conf,
            coffers=[name.strip() for name in coffers.split(',')] if coffers else None,
            profiles=profiles, extractor=extractor, drill=not no_drill)
    except SurvivalError as exc:
        raise click.ClickException(str(exc)) from None
    for line in lines:
        click.echo(line)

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
