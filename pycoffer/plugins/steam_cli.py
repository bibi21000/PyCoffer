"""Steam plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.steam import Steam

cli, steam = build_cli(Steam, 'steam')

categories = steam.categories
ls = steam.ls
show = steam.show
delete = steam.delete
import_ = steam.import_
scan = steam.scan
restore = steam.restore
profiles = steam.profiles
