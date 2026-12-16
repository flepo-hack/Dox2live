#!/usr/bin/env python3
"""Sign or verify a Tdox.py release with the pinned Ed25519 release key.

The private seed never belongs in the repository. Keep it in a 0600 file
(default: .tdox-signing/release.key, gitignored), in the repository secret
TDOX_RELEASE_SEED_HEX for GitHub Actions, or pass a path with --key.

Examples:
  python3 tools/sign_update.py                 # sign Tdox.py -> Tdox.py.sig
  python3 tools/sign_update.py --verify        # check the signature only
  python3 tools/sign_update.py --print-pubkey  # show the public key
  python3 tools/sign_update.py --generate      # create a new local seed
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KEY_PATH = ROOT / ".tdox-signing" / "release.key"
DEFAULT_KEY_ID = "tdox-release-1"
# Keep in sync with UPDATE_PUBKEYS in Tdox.py.
PUBKEYS = {
    "tdox-release-1":
        "8da37224c0ff09aee6eb14a1b70ba34d899a46e435c9b8aede39537f18fa3c64",
}

# --- Ed25519 (RFC 8032), pure Python, no dependency -----------------------
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_B = (_xrecover(_BY), _BY)


def _add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P) % _P
    return x3, y3


def _mul(point, scalar: int):
    result = (0, 1)
    current = point
    while scalar:
        if scalar & 1:
            result = _add(result, current)
        current = _add(current, current)
        scalar >>= 1
    return result


def _encode(point) -> bytes:
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(raw: bytes):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _P:
        return None
    x = _xrecover(y)
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return x, y


def _secret_scalar(seed: bytes) -> tuple:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def public_key(seed: bytes) -> bytes:
    scalar, _prefix = _secret_scalar(seed)
    return _encode(_mul(_B, scalar))


def sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = _secret_scalar(seed)
    nonce = int.from_bytes(
        hashlib.sha512(prefix + message).digest(), "little") % _L
    point = _encode(_mul(_B, nonce))
    public = _encode(_mul(_B, scalar))
    challenge = int.from_bytes(
        hashlib.sha512(point + public + message).digest(),
        "little") % _L
    value = (nonce + challenge * scalar) % _L
    return point + value.to_bytes(32, "little")


def verify_signature(signature: bytes, message: bytes,
                     public: bytes) -> bool:
    if len(signature) != 64 or len(public) != 32:
        return False
    r_point = _decode(signature[:32])
    a_point = _decode(public)
    if r_point is None or a_point is None:
        return False
    s_value = int.from_bytes(signature[32:], "little")
    if s_value >= _L:
        return False
    identity = _encode((0, 1))
    if _encode(_mul(a_point, 8)) == identity:
        return False
    if _encode(_mul(r_point, 8)) == identity:
        return False
    digest = hashlib.sha512(signature[:32] + public + message).digest()
    h_value = int.from_bytes(digest, "little") % _L
    left = _mul(_B, s_value)
    right = _add(r_point, _mul(a_point, h_value))
    return _encode(left) == _encode(right)


def _fail(message: str) -> None:
    sys.stderr.write(f"error: {message}\n")
    raise SystemExit(1)


def _seed_from_hex(text: str, source: str) -> bytes:
    value = str(text or "").strip().lower()
    if value.startswith("0x"):
        value = value[2:]
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        _fail(f"{source} must be a 32-byte hex seed")
    return bytes.fromhex(value)


def _read_key(path: Path) -> bytes:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot read signing key {path}: {exc}")
    return _seed_from_hex(text, str(path))


def _signature_text(key_id: str, signature: bytes) -> str:
    return f"ed25519:{key_id}:{base64.b64encode(signature).decode('ascii')}\n"


def _parse_signature(text: str):
    lines = [line.strip() for line in str(text or "").lstrip("\ufeff")
             .splitlines() if line.strip()]
    if not lines:
        _fail("signature file is empty")
    line = lines[0]
    match = re.fullmatch(r"ed25519:([A-Za-z0-9._-]+):([A-Za-z0-9+/=]+)", line)
    if not match:
        _fail("signature must use ed25519:<keyid>:<base64>")
    key_id, payload = match.group(1), match.group(2)
    try:
        raw = base64.b64decode(payload, validate=True)
    except ValueError:
        _fail("signature is not valid base64")
    if len(raw) != 64:
        _fail("signature must be 64 bytes")
    return key_id, raw


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Sign or verify Tdox.py with the pinned release key.")
    parser.add_argument("--key", metavar="PATH",
                        help="seed file (default .tdox-signing/release.key)")
    parser.add_argument("--seed-env", metavar="NAME",
                        help="read the hex seed from this environment variable")
    parser.add_argument("--key-id", default=DEFAULT_KEY_ID,
                        help=f"key id to sign with (default {DEFAULT_KEY_ID})")
    parser.add_argument("--target", default=str(ROOT / "Tdox.py"),
                        help="file to sign (default Tdox.py)")
    parser.add_argument("--sig", default=str(ROOT / "Tdox.py.sig"),
                        help="signature file (default Tdox.py.sig)")
    parser.add_argument("--verify", action="store_true",
                        help="verify the existing signature, write nothing")
    parser.add_argument("--generate", action="store_true",
                        help="create a new random seed file")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing seed with --generate")
    parser.add_argument("--allow-new-key", action="store_true",
                        help="allow signing with a key id not yet pinned")
    parser.add_argument("--print-pubkey", action="store_true",
                        help="print the public key for the seed and exit")
    args = parser.parse_args(argv)

    key_path = Path(args.key).expanduser() if args.key else DEFAULT_KEY_PATH
    target = Path(args.target).expanduser()
    sig_path = Path(args.sig).expanduser()

    if args.generate:
        if key_path.exists() and not args.force:
            _fail(f"{key_path} already exists; use --force to replace it")
        seed = secrets.token_bytes(32)
        _write_private(key_path, seed.hex() + "\n")
        public = public_key(seed).hex()
        pinned = PUBKEYS.get(args.key_id)
        print(f"wrote {key_path} (mode 600, gitignored) for key id "
              f"{args.key_id}")
        print(f"public key: {public}")
        if pinned and pinned != public:
            print("note: this key id is pinned to a different public key; "
                  "choose a new key id and add this public key to "
                  "UPDATE_PUBKEYS in Tdox.py before signing releases.")
        return 0

    seed = None
    if args.seed_env:
        seed = _seed_from_hex(os.environ.get(args.seed_env, ""),
                              f"${args.seed_env}")
    elif args.key or key_path.exists():
        if args.verify and not args.key and not args.seed_env:
            seed = None
        else:
            seed = _read_key(key_path)

    if args.print_pubkey:
        if seed is None:
            seed = _read_key(key_path)
        public = public_key(seed).hex()
        pinned = PUBKEYS.get(args.key_id)
        print(f"{args.key_id}: {public}")
        if pinned and pinned != public:
            _fail("the seed does not match the pinned public key for "
                  f"{args.key_id}")
        return 0

    if args.verify:
        try:
            raw = target.read_bytes()
            sig_text = sig_path.read_text(encoding="utf-8")
        except OSError as exc:
            _fail(f"cannot read update or signature: {exc}")
        sig_key_id, signature = _parse_signature(sig_text)
        if seed is not None:
            public = public_key(seed)
            if sig_key_id != args.key_id:
                _fail(f"signature key id {sig_key_id} does not match "
                      f"{args.key_id}")
        else:
            pinned_hex = PUBKEYS.get(sig_key_id)
            if not pinned_hex:
                _fail(f"unknown update signing key: {sig_key_id}")
            public = bytes.fromhex(pinned_hex)
        if not verify_signature(signature, raw, public):
            _fail("signature does not match the file")
        print(f"ok: {target.name} ({len(raw)} bytes) is signed by "
              f"{sig_key_id}")
        return 0

    if seed is None:
        _fail(f"no signing key at {key_path}; pass --key or --seed-env")
    public = public_key(seed)
    pinned = PUBKEYS.get(args.key_id)
    if pinned is None and not args.allow_new_key:
        _fail(f"key id {args.key_id} is not pinned in tools/sign_update.py; "
              "use --allow-new-key for key rotation")
    if pinned is not None and pinned != public.hex():
        _fail(f"the seed does not match the pinned public key for "
              f"{args.key_id}")
    try:
        raw = target.read_bytes()
    except OSError as exc:
        _fail(f"cannot read {target}: {exc}")
    if not raw:
        _fail(f"{target} is empty")
    signature = sign(seed, raw)
    if not verify_signature(signature, raw, public):
        _fail("internal error: generated signature did not verify")
    try:
        sig_path.write_text(_signature_text(args.key_id, signature),
                            encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot write {sig_path}: {exc}")
    digest = hashlib.sha256(raw).hexdigest()[:16]
    print(f"signed {target.name} ({len(raw)} bytes) with {args.key_id} "
          f"sha256={digest} -> {sig_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
