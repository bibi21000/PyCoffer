"""Chrome plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.chrome import Chrome

cli, chrome = build_cli(Chrome, 'chrome')

categories = chrome.categories
ls = chrome.ls
show = chrome.show
delete = chrome.delete
import_ = chrome.import_
scan = chrome.scan
restore = chrome.restore
profiles = chrome.profiles
