#!/bin/sh
# PyCoffer installer for macOS.
#
# Installs PyCoffer in a virtual environment owned by the user
# (~/.local/share/pycoffer/venv), exposes the pycoffer commands in
# ~/.local/bin and makes sure ~/.local/bin is in the PATH.
#
# Usage:
#   ./install-macos.sh                # install from the GitHub sources
#                                     # (the PyPI release 0.1.4 ships older
#                                     #  metadata and plugins)
#   ./install-macos.sh <pip-spec>     # any pip specification, e.g. 'pycoffer'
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

command -v python3 >/dev/null 2>&1 || {
    echo "ERROR: python3 not found. Install it with one of :" >&2
    echo "  xcode-select --install   (the system python3)" >&2
    echo "  brew install python3     (Homebrew)" >&2
    exit 1
}

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || \
    fail "python3 is too old : PyCoffer needs python 3.9 or later (brew install python3)"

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

# The default shell is zsh : update .zprofile (login shells), fall back
# to .bash_profile when it exists.
for rc in "$HOME/.zprofile" "$HOME/.bash_profile"; do
    [ -f "$rc" ] || continue
    if ! grep -qs "\.local/bin" "$rc"; then
        printf '\n# PyCoffer (added by the PyCoffer installer)\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc"
        echo "==> PATH updated in $rc (open a new terminal, or run: source $rc)"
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
echo "  cp profiles/survival-macos.yml \$HOME/.pycoffer-profiles.yml"
