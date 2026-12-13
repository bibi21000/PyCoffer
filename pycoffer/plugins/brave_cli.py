"""Brave plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.brave import Brave
from pycoffer.plugins.browser import build_cli

cli, brave = build_cli(Brave, 'brave')

categories = brave.categories
ls = brave.ls
show = brave.show
delete = brave.delete
import_ = brave.import_
scan = brave.scan
restore = brave.restore
profiles = brave.profiles
