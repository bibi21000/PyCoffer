#!/bin/sh
# PyCoffer installer for Linux.
#
# Installs PyCoffer in a virtual environment owned by the user
# (~/.local/share/pycoffer/venv), exposes the pycoffer commands in
# ~/.local/bin and makes sure ~/.local/bin is in the PATH.
#
# Usage:
#   ./install-linux.sh                # install from the GitHub sources
#                                     # (the PyPI release 0.1.4 ships older
#                                     #  metadata and plugins)
#   ./install-linux.sh <pip-spec>     # any pip specification, e.g. 'pycoffer'
#                                     # for the latest PyPI release
#
# See QUICKGUIDE.md for the first steps after the installation.
set -e

PYCOFFER_HOME="$HOME/.local/share/pycoffer"
VENV="$PYCOFFER_HOME/venv"
BIN_DIR="$HOME/.local/bin"
PIP_SPEC="${1:-git+https://github.com/bibi21000/PyCoffer.git}"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

command -v python3 >/dev/null 2>&1 || \
    fail "python3 not found : install python3 (3.9 or later) with your package manager"

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || \
    fail "python3 is too old : PyCoffer needs python 3.9 or later"

if [ -d "$VENV" ]; then
    echo "==> Reusing the existing virtual environment in $VENV"
else
    echo "==> Creating the virtual environment in $VENV"
    python3 -m venv "$VENV"
fi

echo "==> Installing $PIP_SPEC from pip (this may take a minute)"
"$VENV/bin/pip" install --upgrade pip
"$VENV/bin/pip" install "$PIP_SPEC"

mkdir -p "$BIN_DIR"
ln -sf "$VENV/bin/pycoffer" "$BIN_DIR/pycoffer"
ln -sf "$VENV/bin/pycoffer_static" "$BIN_DIR/pycoffer_static"

for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    [ -f "$rc" ] || continue
    if ! grep -qs "\.local/bin" "$rc"; then
        printf '\n# PyCoffer (added by the PyCoffer installer)\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc"
        echo "==> PATH updated in $rc (open a new shell, or run: source $rc)"
    fi
done

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) export PATH="$BIN_DIR:$PATH" ;;
esac

echo ""
echo "PyCoffer is installed."
echo "  Command : $(command -v pycoffer || echo "$BIN_DIR/pycoffer")"
"$BIN_DIR/pycoffer" version || true
echo ""
echo "Next steps (see QUICKGUIDE.md) :"
echo "  pycoffer generate -f secret -o \$HOME/.pycofferrc"
echo "  cp profiles/survival-linux.yml \$HOME/.pycoffer-profiles.yml"
