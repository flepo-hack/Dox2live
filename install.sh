#!/usr/bin/env sh
# TDOX installer for Termux (Android), Linux and macOS.
# Usage:
#   sh install.sh                 install or update
#   sh install.sh --uninstall     remove the launcher and the venv
#
# The script installs git and python with the system package manager, clones
# the repository when needed, makes a private venv and adds a `tdox` command.

set -eu

REPO_URL="https://github.com/flepo-hack/Dox2live.git"
INSTALL_DIR="${TDOX_DIR:-$HOME/dox2live}"
GIT_BRANCH="${TDOX_BRANCH:-main}"

say() { printf '  %s\n' "$*"; }
warn() { printf '  warn: %s\n' "$*" >&2; }
die() { printf '  error: %s\n' "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

# sudo only when it exists and we are not root
SUDO=""
if have sudo && [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
fi

is_termux() {
    if [ -n "${TERMUX_VERSION:-}" ]; then
        return 0
    fi
    case "${PREFIX:-}" in
        *com.termux*) return 0 ;;
    esac
    return 1
}

launcher_path() {
    if is_termux; then
        printf '%s' "${PREFIX}/bin/tdox"
    elif [ -d "$HOME/.local/bin" ] || mkdir -p "$HOME/.local/bin" 2>/dev/null; then
        printf '%s' "$HOME/.local/bin/tdox"
    else
        mkdir -p "$HOME/bin"
        printf '%s' "$HOME/bin/tdox"
    fi
}

install_system_packages() {
    if is_termux; then
        say "Termux detected"
        pkg update -y >/dev/null 2>&1 || warn "pkg update failed; continuing"
        pkg install -y python git >/dev/null
        if pkg list-installed 2>/dev/null | grep -q '^python-aiohttp/'; then
            say "aiohttp already installed by Termux"
        else
            pkg install -y python-aiohttp >/dev/null 2>&1 || \
                warn "python-aiohttp not available; pip will build it"
        fi
        return
    fi
    if have apt-get; then
        say "apt detected"
        $SUDO apt-get update -qq >/dev/null 2>&1 || warn "apt update failed"
        $SUDO apt-get install -y -qq python3 python3-venv python3-pip git >/dev/null
    elif have dnf; then
        say "dnf detected"
        $SUDO dnf install -y -q python3 python3-pip git >/dev/null
    elif have yum; then
        say "yum detected"
        $SUDO yum install -y -q python3 python3-pip git >/dev/null
    elif have pacman; then
        say "pacman detected"
        $SUDO pacman -S --needed --noconfirm python python-pip git >/dev/null
    elif have zypper; then
        say "zypper detected"
        $SUDO zypper --non-interactive install python3 python3-pip git >/dev/null
    elif have apk; then
        say "apk detected"
        $SUDO apk add --no-cache python3 py3-pip git >/dev/null
    elif have brew; then
        say "homebrew detected"
        brew install python git >/dev/null
    else
        warn "no known package manager; install python3 and git yourself"
    fi
}

check_python() {
    if have python3; then
        PY=python3
    elif have python; then
        PY=python
    else
        die "python is missing; install python3 and run this script again"
    fi
    "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
        || die "python 3.9 or newer is required"
    say "python $("$PY" -c 'import platform; print(platform.python_version())')"
}

clone_or_update() {
    if [ -f "$INSTALL_DIR/Tdox.py" ]; then
        say "using existing checkout: $INSTALL_DIR"
        if [ -d "$INSTALL_DIR/.git" ] && have git; then
            git -C "$INSTALL_DIR" fetch --quiet origin "$GIT_BRANCH" || \
                warn "fetch failed; keeping the local files"
            git -C "$INSTALL_DIR" merge --ff-only --quiet \
                "origin/$GIT_BRANCH" 2>/dev/null || \
                warn "not a fast-forward; keeping the local files"
        fi
        return
    fi
    have git || die "git is missing; install git and run this script again"
    say "cloning into $INSTALL_DIR"
    git clone --depth 1 --branch "$GIT_BRANCH" "$REPO_URL" "$INSTALL_DIR" \
        || die "git clone failed; check the network"
}

make_venv() {
    VENV="$INSTALL_DIR/.venv"
    if [ -x "$VENV/bin/python" ]; then
        PYTHON_BIN="$VENV/bin/python"
        say "reusing venv: $VENV"
    else
        say "creating venv: $VENV"
        if ! "$PY" -m venv "$VENV" >/dev/null 2>&1; then
            warn "venv failed; falling back to a user install"
            PYTHON_BIN="$PY"
            return
        fi
        PYTHON_BIN="$VENV/bin/python"
    fi
    "$PYTHON_BIN" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || \
        warn "pip upgrade skipped"
    say "installing aiohttp"
    if ! "$PYTHON_BIN" -m pip install --quiet -r "$INSTALL_DIR/requirements.txt"; then
        if is_termux; then
            "$PYTHON_BIN" -m pip install --quiet aiohttp || \
                die "aiohttp install failed; run: pkg install python-aiohttp"
        else
            "$PYTHON_BIN" -m pip install --user --quiet -r \
                "$INSTALL_DIR/requirements.txt" || die "aiohttp install failed"
        fi
    fi
    # Optional: offline phone parsing, carrier, line type and timezones.
    "$PYTHON_BIN" -m pip install --quiet phonenumbers >/dev/null 2>&1 || \
        warn "phonenumbers not installed; phone checks stay basic"
}

write_launcher() {
    TARGET="$(launcher_path)"
    printf '#!/usr/bin/env sh\nexec "%s" "%s" "$@"\n' \
        "$PYTHON_BIN" "$INSTALL_DIR/Tdox.py" > "$TARGET"
    chmod 755 "$TARGET" 2>/dev/null || warn "could not chmod $TARGET"
    say "command installed: $TARGET"
    case ":$PATH:" in
        *":$(dirname "$TARGET"):"*) : ;;
        *) warn "add $(dirname "$TARGET") to PATH to run 'tdox'" ;;
    esac
}

uninstall() {
    TARGET="$(launcher_path)"
    if [ -f "$TARGET" ]; then
        rm -f "$TARGET" && say "removed $TARGET"
    fi
    if [ -d "$INSTALL_DIR/.venv" ]; then
        rm -rf "$INSTALL_DIR/.venv" && say "removed $INSTALL_DIR/.venv"
    fi
    say "cases stay in ${TDOX_DATA_DIR:-$HOME/.tdox}"
    say "remove $INSTALL_DIR by hand to delete the code"
}

main() {
    printf '\n  TDOX installer\n\n'
    if [ "${1:-}" = "--uninstall" ]; then
        uninstall
        exit 0
    fi
    if [ "${TDOX_SKIP_PACKAGES:-0}" != "1" ]; then
        install_system_packages
    fi
    check_python
    clone_or_update
    make_venv
    write_launcher
    printf '\n'
    "$PYTHON_BIN" "$INSTALL_DIR/Tdox.py" --version
    say "try: tdox octocat --top 20"
    say "menu: tdox"
    say "tools: tdox --list-tools"
    printf '\n'
}

main "$@"
