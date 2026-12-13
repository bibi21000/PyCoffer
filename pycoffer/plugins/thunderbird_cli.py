"""Thunderbird plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.thunderbird import Thunderbird

cli, thunderbird = build_cli(Thunderbird, 'thunderbird')

categories = thunderbird.categories
ls = thunderbird.ls
show = thunderbird.show
delete = thunderbird.delete
import_ = thunderbird.import_
scan = thunderbird.scan
restore = thunderbird.restore
profiles = thunderbird.profiles
