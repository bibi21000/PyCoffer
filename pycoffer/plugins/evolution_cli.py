"""Evolution plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.evolution import Evolution

cli, evolution = build_cli(Evolution, 'evolution')

categories = evolution.categories
ls = evolution.ls
show = evolution.show
delete = evolution.delete
import_ = evolution.import_
scan = evolution.scan
restore = evolution.restore
profiles = evolution.profiles
