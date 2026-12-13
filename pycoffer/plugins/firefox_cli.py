"""Firefox plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.firefox import Firefox

cli, firefox = build_cli(Firefox, 'firefox')

categories = firefox.categories
ls = firefox.ls
show = firefox.show
delete = firefox.delete
import_ = firefox.import_
scan = firefox.scan
restore = firefox.restore
profiles = firefox.profiles
