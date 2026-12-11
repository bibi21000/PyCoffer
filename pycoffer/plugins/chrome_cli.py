"""Chrome plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import click

from pycoffer import main_lib
from pycoffer.plugins.chrome import Chrome


@click.group()
def cli():
    pass # pragma: no cover

@cli.group(help='Manage Google Chrome data in coffer.')
def chrome():
    pass # pragma: no cover

@chrome.command(help='List the chrome categories supported by this plugin.')
def categories():
    details = {
        'bookmarks': 'The Bookmarks JSON file of the profile.',
        'passwords': 'A CSV file exported by Chrome (menu, passwords, export). '
            'Chrome encrypts them in its database : only the export can be imported.',
        'autofill': 'Pre-filled forms entries (Web Data database).',
        'history': 'Visited urls (History database).',
        'search': 'Search engines (Web Data database).',
        'preferences': 'The Preferences JSON file (profile settings).',
        'extensions': 'The list of installed extensions (Extensions directory).',
    }
    for category in Chrome.categories:
        print(category, '-', details.get(category, ''))

@chrome.command(help='List chrome data in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--category", type=click.Choice(Chrome.categories),
    help='Only list this category.')
def ls(conf, coffer, category):
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('chrome') as plg:
        print('Category', "Name", "Owner")
        for member in sorted(plg.getmembers(category=category), key=lambda m: (m.category, m.name)):
            print(member.category, member.name, member.owner)

@chrome.command(help='Show an entry in coffer. Careful : passwords are printed.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--category", type=click.Choice(Chrome.categories), required=True,
    help='Category of the entry.')
@click.option("--name", required=True, help='Name of the entry to show.')
def show(conf, coffer, category, name):
    with main_lib.open_coffer(conf, coffer, 'r') as ff, ff.plugin('chrome') as plg:
        entry = plg.get((category, name))
        print('Category', "Name", "Owner")
        print(entry.category, entry.name, entry.owner)
        for key, value in entry.data.items():
            print(f'{key}: {value}')

@chrome.command(help='Delete an entry in coffer.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--category", type=click.Choice(Chrome.categories), required=True,
    help='Category of the entry.')
@click.option("--name", required=True, help='Name of the entry to delete.')
def delete(conf, coffer, category, name):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('chrome') as plg:
        entry = plg.get((category, name)).to_public()
        plg.delete(entry)

@chrome.command(name='import', help='Import one chrome category from a file '
    '(exported by Chrome or copied from the profile).')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--category", type=click.Choice(Chrome.categories), required=True,
    help='The category to import.')
@click.option("-i", "--file", 'file_', required=True, type=click.Path(exists=True),
    help='The file matching the category (see chrome categories).')
@click.option("--replace/--no-replace", default=True, show_default=True,
    help='Replace entries with the same (category, name).')
def import_(conf, coffer, category, file_, replace):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('chrome') as plg:
        count = plg.import_file(category, file_, replace=replace)
        print(f'Imported {count} {category} entries')

@chrome.command(help='Import chrome data directly from a profile directory. '
    'The databases are copied first : Chrome can stay open. '
    'Passwords can\'t be imported this way : export them in CSV and use chrome import.')
@main_lib.opt_configuration
@main_lib.opt_coffer
@click.option("--profile", type=click.Path(exists=True, file_okay=False),
    help='The Chrome profile directory (Default, Profile 1, ...). '
        'Default : the default profile of this platform.')
@click.option("--category", "categories", type=click.Choice(Chrome.categories), multiple=True,
    help='Import only these categories (repeat the option). Default : every category found.')
@click.option("--list-only", is_flag=True, default=False,
    help='Only show what would be imported.')
@click.option("--replace/--no-replace", default=True, show_default=True,
    help='Replace entries with the same (category, name).')
def scan(conf, coffer, profile, categories, list_only, replace):
    with main_lib.open_coffer(conf, coffer, 'a') as ff, ff.plugin('chrome') as plg:
        found = plg.discover(profile)
        for category, path in sorted(found.items()):
            if path is None:
                if category == 'passwords':
                    print(f'{category}: not available (export a CSV in Chrome and use chrome import)')
                else:
                    print(f'{category}: not found in the profile')
                continue
            if categories and category not in categories:
                continue
            if list_only is True:
                print(f'{category}: would import {path}')
                continue
            count = plg.import_file(category, path, replace=replace)
            print(f'{category}: imported {count} entries from {path}')
