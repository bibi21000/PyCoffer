"""AppleMail plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.applemail import AppleMail
from pycoffer.plugins.browser import build_cli

cli, applemail = build_cli(AppleMail, 'applemail')

categories = applemail.categories
ls = applemail.ls
show = applemail.show
delete = applemail.delete
import_ = applemail.import_
scan = applemail.scan
restore = applemail.restore
profiles = applemail.profiles
