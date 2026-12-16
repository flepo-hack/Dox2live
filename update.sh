#!/usr/bin/env sh
# TDOX updater: gets the newest code from main and keeps your cases.
#
# Copy one line (Linux, macOS, Termux):
#   curl -fsSL https://raw.githubusercontent.com/flepo-hack/Dox2live/main/update.sh | sh
#
# Without curl:
#   wget -qO- https://raw.githubusercontent.com/flepo-hack/Dox2live/main/update.sh | sh
#
# Check only, change nothing:
#   sh update.sh --check
#
# Settings, all optional:
#   TDOX_DIR=~/dox2live      where the code lives
#   TDOX_BRANCH=main         branch to follow
#   TDOX_SKIP_PACKAGES=1     do not call the system package manager
#   TDOX_SKIP_DEPS=1         do not install Python packages
#   TDOX_NO_DOCTOR=1         skip the live --doctor check
#
# The updater backs up local edits, moves that checkout to the newest main,
# refreshes the launcher and runs --doctor. Cases and tokens live in ~/.tdox
# and stay.

set -eu

REPO_URL="${TDOX_REPO:-https://github.com/flepo-hack/Dox2live.git}"
BRANCH="${TDOX_BRANCH:-main}"
# main can lag behind the working branch. If it has no code, use this one.
FALLBACK_BRANCH="${TDOX_FALLBACK_BRANCH:-freebuff/89d77560c9cd43d16a96f459}"
INSTALL_DIR="${TDOX_DIR:-$HOME/dox2live}"
DATA_DIR="${TDOX_DATA_DIR:-$HOME/.tdox}"
MODE="update"
GIT_TERMINAL_PROMPT=0
export GIT_TERMINAL_PROMPT

say() { printf '  %s\n' "$*"; }
warn() { printf '  warn: %s\n' "$*" >&2; }
die() { printf '  error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    sed -n '2,28p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
}

case "${1:-}" in
    --check) MODE="check" ;;
    -h|--help) usage; exit 0 ;;
    "") : ;;
    *) die "unknown option: $1 (use --check or --help)" ;;
esac

is_termux() {
    if [ -n "${TERMUX_VERSION:-}" ]; then
        return 0
    fi
    case "${PREFIX:-}" in
        *com.termux*) return 0 ;;
    esac
    return 1
}

install_git() {
    [ "${TDOX_SKIP_PACKAGES:-0}" = "1" ] && return 0
    if is_termux; then
        pkg install -y git >/dev/null 2>&1 || true
    elif have apt-get; then
        if have sudo && [ "$(id -u)" -ne 0 ]; then
            sudo apt-get install -y -qq git >/dev/null 2>&1 || true
        else
            apt-get install -y -qq git >/dev/null 2>&1 || true
        fi
    elif have dnf; then
        dnf install -y -q git >/dev/null 2>&1 || true
    elif have pacman; then
        pacman -S --needed --noconfirm git >/dev/null 2>&1 || true
    elif have apk; then
        apk add --no-cache git >/dev/null 2>&1 || true
    elif have brew; then
        brew install git >/dev/null 2>&1 || true
    fi
}

py_ok() {
    "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
        >/dev/null 2>&1
}

prepare_python() {
    if have python3; then
        PY=python3
    elif have python; then
        PY=python
    else
        die "python is missing; install python3 and run this again"
    fi
    py_ok "$PY" || die "python 3.9 or newer is required"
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

backup_edits() {
    [ -z "$(git -C "$INSTALL_DIR" status --porcelain 2>/dev/null)" ] && return 0
    mkdir -p "$DATA_DIR/backups" 2>/dev/null || true
    stamp="$(date +%Y%m%d-%H%M%S 2>/dev/null || echo manual)"
    patch="$DATA_DIR/backups/local-edits-$stamp.patch"
    if git -C "$INSTALL_DIR" diff --binary > "$patch" 2>/dev/null; then
        warn "local edits saved to $patch"
    else
        warn "local edits could not be saved; they will be replaced"
    fi
}

fetch_branch() {
    branch="$1"
    git -C "$INSTALL_DIR" fetch --depth 1 origin "$branch" >/dev/null 2>&1 \
        || return 1
    return 0
}

has_code() {
    [ -f "$INSTALL_DIR/Tdox.py" ] && [ -f "$INSTALL_DIR/requirements.txt" ]
}

get_code() {
    if [ -d "$INSTALL_DIR/.git" ]; then
        say "checking $INSTALL_DIR"
        old="$(git -C "$INSTALL_DIR" rev-parse --short HEAD 2>/dev/null || echo '?')"
        fetch_branch "$BRANCH" || die "git fetch failed for $BRANCH; check the network"
        new="$(git -C "$INSTALL_DIR" rev-parse --short FETCH_HEAD 2>/dev/null || echo '?')"
        if [ "$MODE" = "check" ]; then
            if [ "$old" = "$new" ]; then
                say "up to date: $old"
            else
                say "update available: $old -> $new"
                git -C "$INSTALL_DIR" log --oneline "HEAD..FETCH_HEAD" 2>/dev/null \
                    | head -n 5 || true
            fi
            return
        fi
        verify_ref "$INSTALL_DIR" FETCH_HEAD \
            || die "signature verification failed for $BRANCH; nothing was changed"
        backup_edits
        git -C "$INSTALL_DIR" reset --hard FETCH_HEAD >/dev/null 2>&1 \
            || die "git reset failed in $INSTALL_DIR"
        if ! has_code; then
            warn "branch $BRANCH has no runnable code"
            fetch_branch "$FALLBACK_BRANCH" \
                || die "git fetch failed for $FALLBACK_BRANCH"
            verify_ref "$INSTALL_DIR" FETCH_HEAD \
                || die "signature verification failed for $FALLBACK_BRANCH"
            git -C "$INSTALL_DIR" reset --hard FETCH_HEAD >/dev/null 2>&1 \
                || die "git reset failed for $FALLBACK_BRANCH"
            say "switched to $FALLBACK_BRANCH"
        fi
        new="$(git -C "$INSTALL_DIR" rev-parse --short HEAD 2>/dev/null || echo '?')"
        if [ "$old" = "$new" ]; then
            say "already newest: $new"
        else
            say "updated: $old -> $new"
            git -C "$INSTALL_DIR" log --oneline "$old..$new" 2>/dev/null \
                | head -n 5 || true
        fi
        return
    fi
    if [ -e "$INSTALL_DIR" ]; then
        die "$INSTALL_DIR exists and is not a git checkout; set TDOX_DIR"
    fi
    [ "$MODE" = "check" ] && die "no checkout in $INSTALL_DIR yet; run without --check"
    say "cloning into $INSTALL_DIR"
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR" \
        >/dev/null 2>&1 || die "git clone failed; check the network"
    if ! verify_checkout "$INSTALL_DIR"; then
        rm -rf "$INSTALL_DIR"
        die "cloned code failed signature verification"
    fi
    if ! has_code; then
        warn "branch $BRANCH has no runnable code"
        fetch_branch "$FALLBACK_BRANCH" \
            || die "git fetch failed for $FALLBACK_BRANCH"
        verify_ref "$INSTALL_DIR" FETCH_HEAD \
            || die "signature verification failed for $FALLBACK_BRANCH"
        git -C "$INSTALL_DIR" reset --hard FETCH_HEAD >/dev/null 2>&1 \
            || die "git reset failed for $FALLBACK_BRANCH"
    fi
}

install_deps() {
    VENV="$INSTALL_DIR/.venv"
    PYTHON_BIN="$PY"
    if [ -x "$VENV/bin/python" ]; then
        PYTHON_BIN="$VENV/bin/python"
        say "reusing venv"
    elif "$PY" -m venv "$VENV" >/dev/null 2>&1; then
        PYTHON_BIN="$VENV/bin/python"
        say "created venv"
    else
        warn "venv failed; using the system python"
    fi
    if [ "${TDOX_SKIP_DEPS:-0}" = "1" ]; then
        say "python packages skipped"
        return
    fi
    say "installing python packages"
    "$PYTHON_BIN" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || true
    "$PYTHON_BIN" -m pip install --quiet -r \
        "$INSTALL_DIR/requirements.txt" \
        || "$PYTHON_BIN" -m pip install --quiet aiohttp \
        || die "aiohttp install failed"
    "$PYTHON_BIN" -m pip install --quiet phonenumbers >/dev/null 2>&1 \
        || warn "phonenumbers not installed; phone checks stay basic"
}

write_launcher() {
    TARGET="$(launcher_path)"
    printf '#!/usr/bin/env sh\nexec "%s" "%s" "$@"\n' \
        "$PYTHON_BIN" "$INSTALL_DIR/Tdox.py" > "$TARGET"
    chmod 755 "$TARGET" 2>/dev/null || warn "could not chmod $TARGET"
    say "command installed: $TARGET"
    case ":${PATH}:" in
        *":$(dirname "$TARGET"):"*) : ;;
        *) warn "add $(dirname "$TARGET") to PATH to run 'tdox'" ;;
    esac
}

run_doctor() {
    [ "${TDOX_NO_DOCTOR:-0}" = "1" ] && return 0
    say "checking the install"
    "$PYTHON_BIN" "$INSTALL_DIR/Tdox.py" --doctor || \
        warn "doctor found a problem; check the rows above"
}

main() {
    printf '\n  TDOX updater\n\n'
    if [ "$MODE" = "check" ] && [ ! -d "$INSTALL_DIR/.git" ]; then
        die "no checkout in $INSTALL_DIR yet; run without --check"
    fi
    if ! have git; then
        install_git
    fi
    have git || die "git is missing; install git and run this again"
    prepare_python
    get_code
    [ "$MODE" = "check" ] && return 0
    [ -f "$INSTALL_DIR/Tdox.py" ] || die "no Tdox.py in $INSTALL_DIR"
    install_deps
    write_launcher
    run_doctor
    printf '\n'
    "$PYTHON_BIN" "$INSTALL_DIR/Tdox.py" --version
    say "cases stay in $DATA_DIR"
    say "try: tdox alice --trace --deep"
    printf '\n'
}

main "$@"
