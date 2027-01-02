"""Password plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import time

import click
from click.core import ParameterSource

from pycoffer import main_lib


@click.group()
def cli():
    pass # pragma: no cover

@cli.group(help='Manage passwords in coffer.')
def password():
    pass # pragma: no cover

@password.command(help='List passwords in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
def ls(conf, coffer):
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('password') as plg:
        print('Name', "Username", "Url", "Owner")
        for member in plg.getmembers():
            print(member.name, member.username, member.url, member.owner)

@password.command(help='Delete password in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--name", help='Name of the password to delete.')
@click.option("--owner", help='Owner of the password to delete.')
def delete(conf, coffer, name, owner):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('password') as plg:
        pwd = plg.get((owner,name)).to_public()
        plg.delete(pwd)

@password.command(help='Import passwords from chrome.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option( "-i","--file", help='Csv file exported by chrome.')
def import_chrome(conf, coffer, file):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('password') as plg:
        plg.import_chrome(file)

@password.command(help='Import a CSV of Chrome, Google, Apple Passwords or Firefox.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("-i", "--file", required=True, type=click.Path(exists=True, dir_okay=False))
def import_csv(conf, coffer, file):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('password') as plg:
        plg.import_csv(file)

@password.command(help='Add password in coffer. The password is asked (hidden) if not given.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--name", help='Name of the password.')
@click.option("--username", help='Username to login.')
@click.option("--url", help='Url linked to password.')
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True,
    help='The password. Prefer to omit it : given here, it is visible in the process list and in the shell history.')
@click.option("--note", help='A note.')
@click.option("--owner", help="Owner of the password.")
@click.pass_context
def add(ctx, conf, coffer, name, username, url, password, note, owner):
    if ctx.get_parameter_source('password') == ParameterSource.COMMANDLINE:
        click.echo('Warning: a password given on the command line is visible in the process list '
            'and in the shell history. Omit --password to be asked for it.', err=True)
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('password') as plg:
        dpass = plg.Info(name=name, username=username, url=url,
            password=password, note=note, owner=owner)
        plg.add(dpass)

@password.command(help='Show password in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--name", help='Name of the password to delete.')
@click.option("--owner", help='Owner of the password to delete.')
def show(conf, coffer, name, owner):
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('password') as plg:
        print('Owner', "Name", "Username", "Url", "Password")
        pwd = plg.get((owner,name))
        print(pwd.owner, pwd.name, pwd.username, pwd.url, pwd.password)

@password.command(help='Copy password in coffer to clipboard, and clear the clipboard after a delay.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--name", help='Name of the password to delete.')
@click.option("--owner", help='Owner of the password to delete.')
@click.option("--clear-after", type=click.IntRange(min=0), default=30, show_default=True,
    help='Seconds before the clipboard is cleared (if it still holds the password). 0 to keep it.')
def clip(conf, coffer, name, owner, clear_after):
    # The coffer is closed (and its lock released) before waiting
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('password') as plg:
        secret = plg.get((owner,name)).password
    import pyperclip
    pyperclip.copy(secret)
    if clear_after == 0:
        return
    click.echo(f'Copied. The clipboard will be cleared in {clear_after}s (Ctrl+C to clear it now).', err=True)
    try:
        time.sleep(clear_after)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            current = pyperclip.paste()
        except Exception:  # noqa: BLE001
            # Can't know what it holds : the password is more important than the content
            current = secret
        if current == secret:
            pyperclip.copy('')
