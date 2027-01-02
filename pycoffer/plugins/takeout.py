"""Store a Google Takeout or an Apple data copy in coffer

The members are the exported files themselves (mbox, eml, vcf, ics,
documents) : no pickle, so that the survival extractor alone gives back
readable files. Categories :
- mail : .mbox and .eml files
- contacts : .vcf files
- calendar : .ics files
- documents : the files of the Drive / iCloud Drive folders
- other : everything else (only when asked)
"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import os
import posixpath
import shutil
import tarfile
import tempfile
import zipfile
from typing import ClassVar

from cofferfile.decorator import reify

from . import CliInterface, CofferPlugin, ProfileInterface, safe_join

PROVIDERS = ('google', 'apple')
CATEGORIES = ('mail', 'contacts', 'calendar', 'documents', 'other')
DEFAULT_CATEGORIES = CATEGORIES[:-1]
EXTENSIONS = {'.mbox': 'mail', '.eml': 'mail', '.vcf': 'contacts', '.ics': 'calendar'}
DOCUMENT_DIRS = ('drive', 'icloud drive')
MAX_COFFER_SIZE = 900 * 1024 * 1024
"""The survival extractor refuses a coffer whose inner tar exceeds 1 GiB :
stay below, whatever the compression ratio."""


def category_of(name):
    """The category of an exported file, from its path."""
    ext = posixpath.splitext(name)[1].lower()
    if any(part.lower() in DOCUMENT_DIRS for part in name.split('/')[:-1]):
        return 'documents'
    return EXTENSIONS.get(ext, 'other')


def walk_source(source):
    """Yield (name, size, opener) for every file of a zip, tar or directory.

    The zip archives found inside (the Apple data copy has some) are read too.
    """
    if os.path.isdir(source):
        for root, dirs, files in os.walk(source):
            dirs.sort()
            for fname in sorted(files):
                path = os.path.join(root, fname)
                if os.path.islink(path):
                    continue
                name = os.path.relpath(path, source).replace(os.sep, '/')
                if fname.lower().endswith('.zip'):
                    yield from _walk_zip(path, name[:-4])
                else:
                    yield name, os.path.getsize(path), lambda p=path: open(p, 'rb')  # noqa: SIM115
    elif zipfile.is_zipfile(source) and source.lower().endswith('.zip'):
        yield from _walk_zip(source, '')
    elif tarfile.is_tarfile(source):
        with tarfile.open(source) as tf:
            for member in tf:
                if member.isfile():
                    yield member.name, member.size, lambda m=member: tf.extractfile(m)
    else:
        raise ValueError(f'not a directory, a zip or a tar archive : {source}')


def _walk_zip(source, prefix, depth=0):
    with zipfile.ZipFile(source) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = posixpath.join(prefix, info.filename)
            if name.lower().endswith('.zip') and depth == 0:
                with tempfile.TemporaryFile() as tmp:
                    with zf.open(info) as src:
                        shutil.copyfileobj(src, tmp)
                    if zipfile.is_zipfile(tmp):
                        yield from _walk_zip(tmp, name[:-4], depth=1)
                        continue
            yield name, info.file_size, lambda i=info: zf.open(i)


class Takeout(CofferPlugin, CliInterface, ProfileInterface):
    desc = "Store a Google Takeout or an Apple data copy in coffer"
    profile_params: ClassVar[dict] = {
        'source': 'The export : a zip, a tar.gz or a directory.',
        'provider': 'google or apple.',
        'categories': 'A list among mail, contacts, calendar, documents, other '
                      '(default : all but other).',
    }
    profile_required = ('source', 'provider')

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.takeout_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    def profile_run(self, dry=False, source=None, provider=None, categories=None):
        """Import an export (step of a profile)"""
        return self.import_export(source, provider, categories=categories, dry=dry)

    def import_export(self, source, provider, categories=None, dry=False,
            max_size=MAX_COFFER_SIZE):
        """Import the files of an export, all or nothing for the size.

        :returns: the report lines."""
        if provider not in PROVIDERS:
            raise ValueError(f'unknown provider {provider!r} : {PROVIDERS}')
        categories = tuple(categories or DEFAULT_CATEGORIES)
        unknown = set(categories) - set(CATEGORIES)
        if unknown:
            raise ValueError(f'unknown categories : {sorted(unknown)}')
        source = os.path.expanduser(source)
        if not os.path.exists(source):
            raise FileNotFoundError(f'export not found : {source}')
        sizes = {m.name: os.path.getsize(m.path) for m in self.coffer_file.getmembers()}
        found = dict.fromkeys(categories, 0)
        skipped = 0
        for name, size, _ in walk_source(source):
            category = category_of(name)
            if category not in categories:
                skipped += 1
                continue
            if name.startswith('/') or '..' in name.split('/'):
                raise ValueError(f'hostile name in the export : {name!r}')
            arcname = f'{provider}/{category}/{name}'
            safe_join('export', arcname)  # refuse a hostile name
            sizes[arcname] = size
            found[category] += 1
        total = sum(sizes.values())
        if total > max_size:
            raise ValueError(f'the coffer would hold {total // 2**20} MiB, more than '
                f'{max_size // 2**20} MiB : the survival extractor could not read it. '
                'Use several coffers (select categories).')
        if dry is False and any(found.values()):
            for name, _, opener in walk_source(source):
                category = category_of(name)
                if category not in categories:
                    continue
                with opener() as src, self.coffer_file.file(
                        arcname=f'{provider}/{category}/{name}', mode='wb') as dst:
                    shutil.copyfileobj(src, dst)
                self._modified = True
        verb = 'would import' if dry else 'imported'
        lines = [f'{verb} {count} {category} file(s)' for category, count in found.items()]
        lines.append(f'skipped {skipped} file(s) of other categories')
        return lines
