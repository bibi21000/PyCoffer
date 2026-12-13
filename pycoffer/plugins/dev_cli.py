"""Dev plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.dev import Dev

cli, dev = build_cli(Dev, 'dev')

categories = dev.categories
ls = dev.ls
show = dev.show
delete = dev.delete
import_ = dev.import_
scan = dev.scan
restore = dev.restore
profiles = dev.profiles
