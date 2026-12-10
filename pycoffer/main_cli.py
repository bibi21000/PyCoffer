"""PyCoffer main script.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import logging

import click

from . import main_lib

log = logging.getLogger(__name__)


@click.group()
@click.version_option()
def cli():
    pass


@cli.command(help='Generate configuration for a new coffer. The configuration holds the keys: '
    'use --output to write it in a private (600) file instead of printing it.')
@click.option('-f', "--coffer",
    help='The coffer name.',
    show_default=True, required=True)
@click.option("--type", help='Type of coffer to use.',
    default=main_lib.defaults.get('type', 'bank'),
    show_default=True)
@click.option("--location", help='Location of the store.',
    default=main_lib.defaults.get('location'),
    show_default=True)
@click.option("--backup", help='Backup extension for files. None to disable.',
    default=main_lib.defaults.get('backup'),
    show_default=True)
@click.option('-o', "--output", type=click.Path(dir_okay=False),
    help='Write the configuration in this file (created with the rights 600, never overwritten) '
    'instead of printing the keys on the terminal.')
@click.option("--append", is_flag=True, default=False,
    help='With --output : add the coffer at the end of an existing configuration (which must be 600).')
def generate(coffer, type, location, backup, output, append):
    import os
    import sys

    import yaml

    from .config import Config, write_private
    if location is None:
        location = os.getcwd()
    text = yaml.dump(Config.generate(coffer, type=type, location=location, backup=backup))
    if output is None:
        if append is True:
            raise click.UsageError('--append needs --output')
        if sys.stdout.isatty():
            click.echo('The keys are printed on the terminal (and its history) : prefer --output.', err=True)
        print(text)
        return
    if append is True and os.path.isfile(output):
        with open(output, 'r') as f:
            existing = yaml.safe_load(f)
        if isinstance(existing, dict) and coffer in existing:
            raise click.ClickException(f'{coffer!r} is already in {output} : nothing written.')
    try:
        write_private(output, text, append=append)
    except FileExistsError:
        raise click.ClickException(
            f'{output} already exists : it is never overwritten (use --append to add the coffer to it).') from None
    except PermissionError as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(f'Coffer {coffer!r} written in {output} (rights 600).', err=True)

@cli.command(help='List files in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
def ls(conf, coffer):
    with main_lib.open_coffer(conf, coffer, 'r') as ff:
        for member in ff.getmembers():
            print(member.name, member.filesize)

@cli.command(help='Add file/directory in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option('-s', "--source", help='The file/directory to add to coffer.')
@click.option('-t', "--target", help='The target in coffer. if None, the basename is used.')
@click.option("--replace", is_flag=True, show_default=True, default=False, help="Replace file in coffer if already exists.")
def add(conf, coffer, source, target, replace):
    with main_lib.open_coffer(conf, coffer, 'a') as ff:
        ff.add(source, arcname=target, replace=replace)

@cli.command(help='Delete file in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option('-i', "--file", help='The file to delete in coffer.')
@click.option("--force", is_flag=True, show_default=True, default=False, help="Delete file without confirmation.")
def delete(conf, coffer, file, force):
    if force is False:
        raise RuntimeError('Not Implemented')
    with main_lib.open_coffer(conf, coffer, 'a') as ff:
        ff.delete(file)

@cli.command(help='Extract files from coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option('-p', "--path", help='The path to extract files.')
@click.option('-i', "--file", help='The file to extract from coffer.')
@click.option("--all", is_flag=True, show_default=True, default=False, help="Extract all file.")
def extract(conf, coffer, path, file, all):
    if file is None and all is False:
        raise RuntimeError('Use one --file or --all options')
    if file is not None:
        with main_lib.open_coffer(conf, coffer, 'r') as ff:
            ff.extract(file, path=path)
    else:
        with main_lib.open_coffer(conf, coffer, 'r') as ff:
            ff.extractall(path=path)

@cli.command(help='Rewrite a coffer in the current format. A coffer written by an old version '
    'has no protection against a removed or reordered chunk and is refused (unless allow_legacy is set in the configuration).')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--check", is_flag=True, default=False,
    help='Only tell if the coffer must be upgraded (exit code 1 if so). Nothing is written.')
def upgrade(conf, coffer, check):
    with main_lib.open_coffer(conf, coffer, 'r' if check else 'a', allow_legacy=True) as ff:
        report = ff.upgrade(dry_run=check)
    todo = report.container_was_legacy is True or report.members_rewritten > 0
    if check:
        if todo:
            click.echo(f'The coffer is in the legacy format ({report.members_rewritten} file(s) of '
                f'{report.members} to encrypt again): run "upgrade" to rewrite it.')
            raise click.exceptions.Exit(1)
        click.echo('The coffer is in the current format.')
        return
    if todo:
        click.echo(f'The coffer has been rewritten in the current format ({report.members_rewritten} '
            f'file(s) of {report.members} encrypted again).')
    else:
        click.echo('The coffer was already in the current format (rewritten anyway).')


@cli.group(help='Check tools.')
def check():
    pass

@check.command(help='Print system informations.')
def system():
    import platform
    from importlib import metadata

    from .plugins import Plugin
    print('Version : {}'.format(metadata.version('pycoffer')))
    cryptors = [c.__name__ for c in Plugin.collect(group='cofferfile.cryptor')]
    print(f'Cryptors : {cryptors}')
    coffers = [c.__name__ for c in Plugin.collect(group='cofferfile.coffer')]
    print(f'Coffers : {coffers}')
    plugins = [c.__name__ for c in Plugin.collect(group='cofferfile.plugin')]
    print(f'Plugins : {plugins}')
    print(f'Python : {platform.python_version()} ({platform.python_implementation()})')
    print(f'Architecture : {platform.system()} ({platform.release()}) / {platform.machine()}')
    print(f'System : {platform.version()}')
    try:
        with open('/etc/issue', 'r') as f:
            os = f.read().split('\n')[0]
        print(f'Os : {os}')
    except Exception:
        log.debug('Information not available', exc_info=True)
    try:
        print(f'Specific : {platform.libc_ver()}')
    except Exception:
        log.debug('Information not available', exc_info=True)
    try:
        import subprocess
        ret = subprocess.run(["ldd", 'pycoffer_static.bin'], capture_output=True, text=True, check=False)
        ret = [r.strip() for r in ret.stdout.split('\n') if r.strip() != '']
        print(f'Ldd : {ret}')
    except Exception:
        log.debug('Information not available', exc_info=True)
