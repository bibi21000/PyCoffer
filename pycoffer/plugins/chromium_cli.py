"""Chromium plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.chromium import Chromium

cli, chromium = build_cli(Chromium, 'chromium')

categories = chromium.categories
ls = chromium.ls
show = chromium.show
delete = chromium.delete
import_ = chromium.import_
scan = chromium.scan
restore = chromium.restore
profiles = chromium.profiles
