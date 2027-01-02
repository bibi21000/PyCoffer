"""Takeout plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import click

from pycoffer import main_lib

from .takeout import CATEGORIES, PROVIDERS


@click.group()
def cli():
    pass # pragma: no cover

@cli.group(help='Import a Google Takeout or an Apple data copy in coffer.')
def takeout():
    pass # pragma: no cover

@takeout.command(name='import', help='Import an export (zip, tar.gz or directory).')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option('-s', '--source', 'sources', required=True, multiple=True,
    type=click.Path(exists=True), help='The export. Repeat it for a split export.')
@click.option('-p', '--provider', required=True, type=click.Choice(PROVIDERS))
@click.option('--category', 'categories', multiple=True, type=click.Choice(CATEGORIES),
    help='Only these categories (default : all but other).')
@click.option('--dry', is_flag=True, default=False, help='Only tell what would be done.')
def import_(conf, coffer, sources, provider, categories, dry):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('takeout') as plg:
        for source in sources:
            try:
                lines = plg.import_export(source, provider, categories=categories, dry=dry)
            except ValueError as exc:
                raise click.ClickException(str(exc)) from None
            for line in lines:
                click.echo(line)
