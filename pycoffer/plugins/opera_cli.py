"""Opera plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.opera import Opera

cli, opera = build_cli(Opera, 'opera')

categories = opera.categories
ls = opera.ls
show = opera.show
delete = opera.delete
import_ = opera.import_
scan = opera.scan
restore = opera.restore
profiles = opera.profiles
