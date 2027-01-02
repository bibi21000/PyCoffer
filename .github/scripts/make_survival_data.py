"""Gather real files (various formats and sizes) for the survival test."""
import shutil
import sqlite3
import sys
import zipfile
from pathlib import Path

repo = Path.cwd()
data = Path(sys.argv[1])

# Real text, Markdown, C and Python files of the repository
for name in ('pycoffer', 'docs', 'extractor'):
    shutil.copytree(repo / name, data / 'projects' / name,
        ignore=shutil.ignore_patterns('__pycache__', 'fuzz'))

# Accents and spaces in the names, empty file
docs = data / 'Mes documents' / 'été 2026'
docs.mkdir(parents=True)
shutil.copy(repo / 'README.md', docs / 'notes à garder.md')
(docs / 'vide.txt').touch()

# Real binaries of several MB (many chunks)
(data / 'bin').mkdir()
for path in ('/bin/bash', '/usr/bin/git', sys.executable):
    src = Path(path).resolve()
    shutil.copy(src, data / 'bin' / src.name)

# Real SQLite database and zip archive
db = sqlite3.connect(data / 'contacts.sqlite')
db.execute('CREATE TABLE contacts (id INTEGER PRIMARY KEY, name TEXT)')
db.executemany('INSERT INTO contacts (name) VALUES (?)',
    ((f'Contact n°{i}',) for i in range(5000)))
db.commit()
db.close()
with zipfile.ZipFile(data / 'licence.zip', 'w', zipfile.ZIP_DEFLATED) as zf:
    zf.write(repo / 'LICENSE', 'LICENSE')
