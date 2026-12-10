"""Synchronise files
"""

__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import logging
import os
import time

from cofferfile.decorator import reify

from . import CliInterface, CofferPlugin

log = logging.getLogger( __name__ )

class Rsync(CofferPlugin, CliInterface):
    desc = "Rsync"

    @reify
    def _imp_lib_cli(cls):
        """Lazy loader for lib cli"""
        import importlib
        return importlib.import_module('pycoffer.plugins.rsync_cli')

    @classmethod
    def cli(cls):
        """Lazy loader for click"""
        return cls._imp_lib_cli.cli

    def rsync(self, source, target, dry=False):
        """Synchronize source in coffer target"""
        infos = []
        dry_ret = []
        if os.path.isdir(source):
            if target is None:
                target = os.path.basename(os.path.normpath(source))
            for root, dirs, files in os.walk(source):
                rel = os.path.relpath(root, source)
                for fname in files:
                    if rel == '.':
                        aname = os.path.join(target, fname)
                    else:
                        aname = os.path.join(target, rel, fname)
                    sname = os.path.join(root, fname)
                    infos.append((sname, self.coffer_file._info(aname)))
        else:
            if target is None:
                target = os.path.basename(source)
            infos.append((source, self.coffer_file._info(target)))

        # Never log the names
        log.debug("Add file(s) to coffer : %d", len(infos))

        for fname, finfo in infos:

            file_exists = self.coffer_file._exists(finfo)

            if file_exists is True:
                if os.path.getmtime(fname) <= finfo.mtime:
                    if dry is True:
                        dry_ret.append(f"pass {finfo.name}")
                    continue
                else:
                    if dry is True:
                        dry_ret.append(f"found {finfo.name}")
                    else:
                        self.coffer_file.delete_raw(arcinfo=finfo)

            if dry is False:
                self.coffer_file._copy_in(fname, finfo)

                self._modified = True

            dry_ret.append(f"update {finfo.name}")

        if self._modified is True:
            self.coffer_file.dirmtime = time.time_ns()

        return dry_ret
