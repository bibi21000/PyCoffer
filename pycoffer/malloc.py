"""Malloc

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import sys

if sys.version_info < (3, 10):  # pragma: no cover
    from importlib_metadata import entry_points
else:
    from importlib.metadata import entry_points

import linecache
import os
import tracemalloc


def display_top(snapshot, key_type='lineno', limit=3):
    snapshot = snapshot.filter_traces((
        tracemalloc.Filter(False, "<frozen importlib._bootstrap>"),
        tracemalloc.Filter(False, "<unknown>"),
    ))
    top_stats = snapshot.statistics(key_type)

    print(f"Top {limit} lines")
    for index, stat in enumerate(top_stats[:limit], 1):
        frame = stat.traceback[0]
        # replace "/path/to/module/file.py" with "module/file.py"
        filename = os.sep.join(frame.filename.split(os.sep)[-2:])
        print(f"#{index}: {filename}:{frame.lineno}: {stat.size / 1024:.1f} KiB")
        line = linecache.getline(frame.filename, frame.lineno).strip()
        if line:
            print(f'    {line}')

    other = top_stats[limit:]
    if other:
        size = sum(stat.size for stat in other)
        print(f"{len(other)} other: {size / 1024:.1f} KiB")
    total = sum(stat.size for stat in top_stats)
    print("Total allocated size: %.1f KiB" % (total / 1024))


def main():  # pragma: no cover
    """Debug helper: memory used when loading a coffer class"""
    tracemalloc.start()
    # ~ from tinkfile import TinkCryptor
    crpt = entry_points(group='cofferfile.coffer')
    print(crpt)
    print(dir())
    # ~ from io import BufferedIOBase
    tuple(crpt)[1].load()
    # ~ cls2 = tuple(crpt)[0].load()
    # ~ print(dir(cls))

    snapshot = tracemalloc.take_snapshot()
    display_top(snapshot)



if __name__ == '__main__':  # pragma: no cover
    main()
