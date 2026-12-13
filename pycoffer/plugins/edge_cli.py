"""Edge plugin Click interface

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from pycoffer.plugins.browser import build_cli
from pycoffer.plugins.edge import Edge

cli, edge = build_cli(Edge, 'edge')

categories = edge.categories
ls = edge.ls
show = edge.show
delete = edge.delete
import_ = edge.import_
scan = edge.scan
restore = edge.restore
profiles = edge.profiles
