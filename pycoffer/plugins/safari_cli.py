"""Safari plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.safari import Safari

cli, safari = build_cli(Safari, 'safari')

categories = safari.categories
ls = safari.ls
show = safari.show
delete = safari.delete
import_ = safari.import_
scan = safari.scan
restore = safari.restore
profiles = safari.profiles
