"""Recovery plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import click

from pycoffer import main_lib


@click.group()
def cli():
    pass # pragma: no cover

@cli.group(help='Manage 2FA recovery codes in coffer.')
def recovery():
    pass # pragma: no cover

@recovery.command(help='Add the codes of a service, from a file or typed.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option('--service', required=True, help='google, apple, bank, ...')
@click.option('-i', '--file', type=click.File(encoding='utf-8-sig'),
    help='A text file with the codes. Without it, they are asked (hidden).')
def add(conf, coffer, service, file):
    codes = file.read() if file else click.prompt('Codes', hide_input=True)
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('recovery') as plg:
        try:
            plg.add(service, codes)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from None

@recovery.command(help='List the services.')
@main_lib.opt_configuration
@main_lib.opt_coffer
def ls(conf, coffer):
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('recovery') as plg:
        for service in plg.services():
            click.echo(service)

@recovery.command(help='Show the codes of a service.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option('--service', required=True)
def show(conf, coffer, service):
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('recovery') as plg:
        click.echo(plg.get(service))
