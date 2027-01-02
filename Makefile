#!/usr/bin/make -f
-include Makefile.local

ifndef PYTHON
PYTHON:=python3
endif
VERSION := $(shell grep -m 1 version pyproject.toml | tr -s ' ' | tr -d '"' | tr -d "'" | cut -d' ' -f3)

.PHONY: venv tests extractor

clean:
	rm -rf build extract_tar extract_tar_
	rm -rf .pytest_cache .ruff_cache
	rm -f pycoffer_static.bin
	rm -f extractor/extractor extractor/extractor.exe extractor/extractor_selftest.tmp extractor/*.o

venv:
	${PYTHON} -m venv venv
	./venv/bin/pip install -e .
	./venv/bin/pip install .[test]
	./venv/bin/pip install .[cli]
	./venv/bin/pip install .[fido]
	./venv/bin/pip install .[build]
	./venv/bin/pip install .[doc]
	./venv/bin/pip install -e ../CofferFile
	./venv/bin/pip install -e ../CofferFile/cofferfile-tests
	./venv/bin/pip install -e ../FernetFile
	./venv/bin/pip install -e ../TinkFile
	./venv/bin/pip install -e ../NaclFile
	./venv/bin/pip install -e ../AesFile

venv_nuitka:
	python3 -m venv venv_nuitka
	./venv_nuitka/bin/pip install --upgrade pip
	./venv_nuitka/bin/pip install -e .
	./venv_nuitka/bin/pip install -e .[cli]
	./venv_nuitka/bin/pip install -e .[binaries]
	./venv_nuitka/bin/pip install -e ../CofferFile
	./venv/bin/pip install -e ../CofferFile/cofferfile-tests
	./venv_nuitka/bin/pip install -e ../FernetFile
	./venv_nuitka/bin/pip install -e ../TinkFile
	./venv_nuitka/bin/pip install -e ../AesFile
	./venv_nuitka/bin/pip install -e ../NaclFile

pycoffer_static.bin: venv_nuitka
#~ 	./venv_nuitka/bin/nuitka --show-progress --remove-output --include-package=pycoffer --include-package=cofferfile --include-package=fernetfile --include-package=tinkfile --include-package=naclfile --onefile ./venv_nuitka/bin/pycoffer --output-dir=
	./venv_nuitka/bin/nuitka --include-distribution-metadata=pycoffer --include-distribution-metadata=cofferfile --include-distribution-metadata=aesfile --include-distribution-metadata=naclfile --remove-output --onefile ./venv_nuitka/bin/pycoffer_static --output-dir=

# Set the minimum version of cofferfile in pyproject.toml from PyPI:
#   make pin-cofferfile                              latest release
#   make pin-cofferfile COFFERFILE_VERSION=2.0.2     given release
pin-cofferfile:
	${PYTHON} scripts/pin_cofferfile.py ${COFFERFILE_VERSION}

# Source archive: `make src.zip`
COMMONSFILES = AUDITS.md CHANGELOG.md pyproject.toml README.md SECURITY.md tests UPGRADING.md LICENSE

src.zip:
	rm -f $@
	zip -r $@ pycoffer ${COMMONSFILES} -x '*__pycache__*'

build:
	rm -rf dist
	./venv/bin/python3 -m build

testpypi:
	./venv/bin/python3 -m twine upload --repository testpypi --verbose dist/*

apidoc:
	./venv/bin/sphinx-apidoc --output-dir docs/api --force pycoffer
	git checkout docs/api/modules.rst

doc:
	cd docs && make html

pypi:
	./venv/bin/python3 -m twine upload --repository pypi --verbose dist/*

ruff:
	./venv/bin/ruff check pycoffer/

bandit:
	./venv/bin/bandit -r pycoffer

tests:
	./venv/bin/pytest  --random-order -n auto --ignore=tests/test_benchmark.py tests/

benchmark:
	./venv/bin/pip install .[benchmark]
	./venv/bin/pytest tests/test_benchmark.py

release:
	-git push
	gh release create v${VERSION}

extractor:
	${CC} -std=c99 -pedantic -Wall -Wextra -Werror -O1 -c extractor/extractor.c -o extractor/extractor.o
	${CC} -O2 -c extractor/tweetnacl.c -o extractor/tweetnacl.o
	${CC} -O2 -c extractor/zstddeclib.c -o extractor/zstddeclib.o
	${CC} extractor/extractor.o extractor/tweetnacl.o extractor/zstddeclib.o -o extractor/extractor
	./extractor/extractor --selftest extractor/vectors
	rm -f extractor/*.o

adaptaters:
	cd docs && rm dev/adaptaters.rst
	cd docs && make dev/adaptaters.rst
