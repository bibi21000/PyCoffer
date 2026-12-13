"""Vivaldi plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.vivaldi import Vivaldi

cli, vivaldi = build_cli(Vivaldi, 'vivaldi')

categories = vivaldi.categories
ls = vivaldi.ls
show = vivaldi.show
delete = vivaldi.delete
import_ = vivaldi.import_
scan = vivaldi.scan
restore = vivaldi.restore
profiles = vivaldi.profiles
