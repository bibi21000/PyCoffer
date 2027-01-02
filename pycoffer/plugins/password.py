"""Store passswords in coffer

"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import datetime
import os
from typing import ClassVar

from cofferfile.decorator import reify

from . import CliInterface, FilePlugin, PluginInfo, ProfileInterface, classproperty


class PasswordInfoPublic(PluginInfo):

    def __init__(self, name=None, username=None, password=None, url=None, note=None, owner=None, otp=None, **kwargs):
        """Helper for passowrd public info"""
        super().__init__(name=name, **kwargs)
        self.username = username
        self.url = url
        self.note = note
        self.owner = owner


class PasswordInfo(PasswordInfoPublic):

    def __init__(self, name=None, username=None, password=None, url=None, note=None, owner=None, otp=None, **kwargs):
        """Helper for passowrd info"""
        super().__init__(name=name, username=username, url=url, note=note, owner=owner, **kwargs)
        self.password = password
        self.otp = otp

    def to_public(self):
        """Remove sensible data"""
        return PasswordInfoPublic(name=self.name, username=self.username, url=self.url, note=self.note, owner=self.owner)


class Password(FilePlugin, CliInterface, ProfileInterface):
    desc = "Manage password in coffer"
    profile_params: ClassVar[dict] = {
        'file': 'A CSV file exported by Chrome, Google, Apple Passwords or Firefox.',
        'replace': 'Replace the passwords which already exist (default : true).',
    }
    profile_required = ('file',)

    def profile_run(self, dry=False, file=None, replace=True):
        """Import a CSV file of passwords (step of a profile)"""
        if not os.path.exists(file):
            raise FileNotFoundError(f"passwords file not found : {file}")
        if dry is True:
            return [f'would import passwords from {file}']
        before = len(self.store)
        self.import_csv(file, replace=replace)
        return [f'imported passwords from {file} ({len(self.store) - before} new)']
    arcname = '.plugins/passwd'
    store_classes = (PasswordInfo, PasswordInfoPublic)
    manifest = True
    """The passwords are also written in .plugins/passwd.json : the survival
    extractor gives back a readable file, not only a pickle."""

    def __init__(self):
        super().__init__()
        self.store = {
        }

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.password_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    @reify
    def _imp_lib_csv(cls):
        """Lazy loader for lib csv"""
        import importlib
        return importlib.import_module('csv')

    @classproperty
    def Info(cls):
        """Factory for Info"""
        return PasswordInfo

    def store_load(self, data):
        """Load data from store in coffer.

        The data come from the coffer file : they are checked, even if the
        loading of the pickle is restricted."""
        if data is not None:
            if not isinstance(data, dict):
                raise ValueError(f"Invalid password store : {type(data).__name__}")
            for key, value in data.items():
                if not (isinstance(key, tuple) and len(key) == 2):
                    raise ValueError("Invalid password store : bad key")
                if not isinstance(value, PasswordInfo):
                    raise ValueError("Invalid password store : bad value")  # noqa: TRY004
            self.store = data
        self._modified = False

    def store_dump(self):
        """Dump data in store in coffer"""
        self._modified = False
        return self.store

    def manifest_data(self):
        """Every entry, secrets included : the member is encrypted like the
        pickle store, which already holds them."""
        fields = ('owner', 'name', 'url', 'username', 'password', 'otp', 'note')
        return [{field: getattr(info, field, None) for field in fields}
            for info in self.store.values()]

    def getmembers(self):
        """List public data about passwords in coffer"""
        ret = []
        for k in self.store:
            ret.append(PasswordInfoPublic(**self.store[k].to_dict()))
        return ret

    def add(self, datainfo=None, replace=True):
        """Add or replace info in store"""
        if isinstance(datainfo, PasswordInfo) is False:
            raise ValueError("Need a PasswordInfo")
        if replace is False and (datainfo.owner, datainfo.name) in self.store:
            raise IndexError(f"Data already exist {datainfo.owner},{datainfo.name}")
        self.store[datainfo.owner, datainfo.name] = datainfo
        self._modified = True

    def delete(self, datainfo=None):
        """"Delete data at key"""
        if isinstance(datainfo, PasswordInfoPublic) is False:
            raise ValueError("Need a PasswordInfoPublic")
        del self.store[datainfo.owner, datainfo.name]
        self._modified = True

    def get(self, key):
        """Get data for key"""
        if isinstance(key, PasswordInfo) is True:
            key = key.owner, key.name
        return self.store[key]

    CSV_FORMATS: ClassVar[dict] = {
        # owner : (the columns which identify it, name column)
        'apple': (('title', 'url', 'username', 'password', 'notes', 'otpauth'), 'title'),
        'chrome': (('name', 'url', 'username', 'password', 'note'), 'name'),
        'firefox': (('url', 'username', 'password', 'httprealm'), 'url'),
    }
    """The CSV exports known (Google Password Manager writes the chrome one)."""

    def import_csv(self, filename, replace=True):
        """Import a CSV export, its format is found from its header.

        Two accounts with the same name are both kept : the second one is
        named "name (username)"."""
        with open(filename, encoding='utf-8-sig', newline='') as csv_file:
            reader = self._imp_lib_csv.DictReader(csv_file)
            columns = [c.lower() for c in reader.fieldnames or []]
            for owner, (wanted, name_column) in self.CSV_FORMATS.items():
                if set(wanted) <= set(columns):
                    break
            else:
                raise ValueError(f'Unknown CSV format, columns : {columns}')
            reader.fieldnames = columns
            for row in reader:
                name = row[name_column] or row['url']
                other = self.store.get((owner, name))
                if other is not None and (other.username, other.url) != (row['username'], row['url']):
                    name = f"{name} ({row['username'] or row['url']})"
                self.add(PasswordInfo(name=name, username=row['username'],
                    url=row['url'], password=row['password'],
                    note=row.get('note', row.get('notes')), otp=row.get('otpauth'),
                    owner=owner, mtime=datetime.datetime.now()), replace=replace)

    def import_chrome(self, filename, replace=True):
        """Import chrome passwords from filename"""
        self.import_csv(filename, replace=replace)
