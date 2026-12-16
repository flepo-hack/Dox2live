#!/usr/bin/env sh
# TDOX installer for Termux (Android), Linux and macOS.
#
# Copy-paste one block (no download needed):
#
#   pkg install -y git python && git clone https://github.com/flepo-hack/Dox2live.git ~/dox2live && cd ~/dox2live && python3 Tdox.py
#
# With this file:
#   sh install.sh                 install or update
#   sh install.sh --uninstall     remove the launcher and the venv
#
# The script installs git and python with the system package manager, clones
# the repository, makes a private venv and adds a `tdox` command.

set -eu

REPO_URL="https://github.com/flepo-hack/Dox2live.git"
INSTALL_DIR="${TDOX_DIR:-$HOME/dox2live}"
GIT_BRANCH="${TDOX_BRANCH:-main}"
# main can lag behind the working branch. If it has no code, use this one.
FALLBACK_BRANCH="${TDOX_FALLBACK_BRANCH:-freebuff/89d77560c9cd43d16a96f459}"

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

has_code() {
    [ -f "$INSTALL_DIR/Tdox.py" ] && [ -f "$INSTALL_DIR/requirements.txt" ] \
        && grep -q 'TOOLKIT' "$INSTALL_DIR/Tdox.py" 2>/dev/null
}

switch_branch() {
    branch="$1"
    say "switching to branch $branch"
    git -C "$INSTALL_DIR" fetch --depth 1 origin "$branch" >/dev/null 2>&1 \
        || die "git fetch failed for $branch; check the network"
    verify_ref "$INSTALL_DIR" FETCH_HEAD \
        || die "signature verification failed for branch $branch"
    git -C "$INSTALL_DIR" checkout -B "$branch" FETCH_HEAD >/dev/null 2>&1 \
        || die "git checkout failed for $branch"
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
        $SUDO apt-get install -y -qq python3 python3-venv python3-pip git \
            >/dev/null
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

verify_files() {
    "$PY" - "$1" "$2" <<'PYVERIFY'
import base64
import hashlib
import sys

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)
PUBKEY = "8da37224c0ff09aee6eb14a1b70ba34d899a46e435c9b8aede39537f18fa3c64"
KEYID = "tdox-release-1"


def xrecover(y):
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


BY = 4 * pow(5, P - 2, P) % P
B = (xrecover(BY), BY)


def add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P
    return x3, y3


def mul(pt, e):
    q = (0, 1)
    while e:
        if e & 1:
            q = add(q, pt)
        pt = add(pt, pt)
        e >>= 1
    return q


def enc(pt):
    x, y = pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def dec(raw):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= P:
        return None
    x = xrecover(y)
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = P - x
    if (-x * x + y * y - 1 - D * x * x * y * y) % P != 0:
        return None
    return x, y


def verify(sig, msg, pub):
    r = dec(sig[:32])
    a = dec(pub)
    if r is None or a is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    identity = enc((0, 1))
    if enc(mul(a, 8)) == identity or enc(mul(r, 8)) == identity:
        return False
    h = int.from_bytes(
        hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    return enc(mul(B, s)) == enc(add(r, mul(a, h)))


try:
    raw = open(sys.argv[1], "rb").read()
    text = open(sys.argv[2], "r", encoding="utf-8").read()
    text = text.lstrip("\ufeff").strip()
except OSError as exc:
    raise SystemExit("cannot read release files: %s" % exc)
lines = [line.strip() for line in text.splitlines() if line.strip()]
if not lines:
    raise SystemExit("missing Tdox.py.sig")
parts = lines[0].split(":")
if len(parts) != 3 or parts[0] != "ed25519" or parts[1] != KEYID:
    raise SystemExit("unexpected signature format or key id")
try:
    sig = base64.b64decode(parts[2], validate=True)
except ValueError:
    raise SystemExit("invalid signature encoding")
if not verify(sig, raw, bytes.fromhex(PUBKEY)):
    raise SystemExit("signature does not match the pinned release key")
print("  signature ok: Tdox.py.sig (tdox-release-1)")
PYVERIFY
}

verify_checkout() {
    dir="$1"
    if [ ! -f "$dir/Tdox.py" ] || [ ! -f "$dir/Tdox.py.sig" ]; then
        return 1
    fi
    rc=0
    verify_files "$dir/Tdox.py" "$dir/Tdox.py.sig" || rc=$?
    return "$rc"
}

verify_ref() {
    repo="$1"
    ref="$2"
    tmp="$(mktemp -d 2>/dev/null || echo "${TMPDIR:-/tmp}/tdox-verify-$$") "
    tmp="${tmp% }"
    mkdir -p "$tmp" 2>/dev/null || return 1
    if ! git -C "$repo" show "$ref:Tdox.py" > "$tmp/Tdox.py" 2>/dev/null; then
        rm -rf "$tmp"
        return 1
    fi
    if ! git -C "$repo" show "$ref:Tdox.py.sig" > "$tmp/Tdox.py.sig" 2>/dev/null; then
        rm -rf "$tmp"
        return 1
    fi
    rc=0
    verify_files "$tmp/Tdox.py" "$tmp/Tdox.py.sig" || rc=$?
    rm -rf "$tmp"
    return "$rc"
}

clone_or_update() {
    if [ -f "$INSTALL_DIR/Tdox.py" ]; then
        say "using existing checkout: $INSTALL_DIR"
        if [ -d "$INSTALL_DIR/.git" ] && have git; then
            git -C "$INSTALL_DIR" fetch --quiet origin "$GIT_BRANCH" || \
                warn "fetch failed; keeping the local files"
            if verify_ref "$INSTALL_DIR" "origin/$GIT_BRANCH"; then
                git -C "$INSTALL_DIR" merge --ff-only --quiet \
                    "origin/$GIT_BRANCH" 2>/dev/null || \
                    warn "not a fast-forward; keeping the local files"
            else
                warn "update signature verification failed; keeping the local files"
            fi
            if ! has_code; then
                switch_branch "$FALLBACK_BRANCH"
            fi
        fi
        return
    fi

    [ -e "$INSTALL_DIR" ] && die "$INSTALL_DIR exists and is not a TDOX \
checkout; remove it or set TDOX_DIR to another path"

    have git || die "git is missing; install git and run this script again"
    say "cloning into $INSTALL_DIR"
    git clone --depth 1 --branch "$GIT_BRANCH" "$REPO_URL" "$INSTALL_DIR" \
        || die "git clone failed; check the network"
    if ! verify_checkout "$INSTALL_DIR"; then
        rm -rf "$INSTALL_DIR"
        die "cloned code failed signature verification"
    fi
    if ! has_code && [ "$GIT_BRANCH" != "$FALLBACK_BRANCH" ]; then
        warn "branch $GIT_BRANCH has no runnable code"
        switch_branch "$FALLBACK_BRANCH"
    fi
    has_code || die "$INSTALL_DIR has no Tdox.py after clone"
}

make_venv() {
    VENV="$INSTALL_DIR/.venv"
    PYTHON_BIN="$PY"
    IN_VENV=0
    if [ -x "$VENV/bin/python" ]; then
        PYTHON_BIN="$VENV/bin/python"
        IN_VENV=1
        say "reusing venv: $VENV"
    elif "$PY" -m venv "$VENV" >/dev/null 2>&1; then
        PYTHON_BIN="$VENV/bin/python"
        IN_VENV=1
        say "created venv: $VENV"
    else
        warn "venv failed; installing for the current user"
    fi

    if [ "$IN_VENV" = "1" ]; then
        "$PYTHON_BIN" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || \
            warn "pip upgrade skipped"
    fi
    say "installing aiohttp"
    if ! "$PYTHON_BIN" -m pip install --quiet -r \
            "$INSTALL_DIR/requirements.txt"; then
        if is_termux; then
            "$PYTHON_BIN" -m pip install --quiet aiohttp || \
                die "aiohttp install failed; run: pkg install python-aiohttp"
        elif [ "$IN_VENV" = "1" ]; then
            "$PYTHON_BIN" -m pip install --quiet aiohttp || \
                die "aiohttp install failed"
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
    say "discord: tdox --save-token"
    say "tools: tdox --list-tools"
    printf '\n'
}

main "$@"
