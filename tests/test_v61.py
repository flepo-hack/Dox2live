"""Release update path, signer tool and the v61 reliability audit fixes."""

import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


def update_source(version="44.0"):
    filler = "# " + ("x" * 70) + "\n"
    return ((filler * 30)
            + f'VERSION = "{version}"\n'
            + 'BUILD = "2030-01-01T00:00:00Z"\n'
            + "def main(argv=None):\n    return 0\n")


def ed_public(seed: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return Tdox._ed_encode(Tdox._ed_mul(Tdox._ED_B, scalar))


def ed_sign(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    nonce = int.from_bytes(
        hashlib.sha512(prefix + message).digest(), "little") % Tdox._ED_L
    point = Tdox._ed_encode(Tdox._ed_mul(Tdox._ED_B, nonce))
    public = ed_public(seed)
    challenge = int.from_bytes(
        hashlib.sha512(point + public + message).digest(),
        "little") % Tdox._ED_L
    value = (nonce + challenge * scalar) % Tdox._ED_L
    return point + value.to_bytes(32, "little")


def signature_text(seed: bytes, source: str, key_id="tdox-release-1") -> str:
    raw = ed_sign(seed, source.encode("utf-8"))
    return f"ed25519:{key_id}:{base64.b64encode(raw).decode('ascii')}\n"


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            return self.body
        return self.body[:size]


class LocalReleaseServer:
    """A tiny local HTTP server standing in for the GitHub release API."""

    def __init__(self, routes):
        self.routes = dict(routes)
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(self.path)
                status, ctype, body = outer.routes.get(
                    self.path,
                    (404, "application/json", b'{"message":"Not Found"}'))
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    @property
    def base(self):
        return f"http://127.0.0.1:{self.httpd.server_port}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        return False


def release_json(base, tag="v44.0", published="2020-01-01T00:00:00Z",
                 draft=False, prerelease=False, assets=None):
    if assets is None:
        assets = [
            {"name": "Tdox.py",
             "browser_download_url": base + "/assets/Tdox.py"},
            {"name": "Tdox.py.sig",
             "browser_download_url": base + "/assets/Tdox.py.sig"},
        ]
    return json.dumps({
        "tag_name": tag, "name": "TDOX " + tag, "draft": draft,
        "prerelease": prerelease, "published_at": published,
        "html_url": "https://example.test/release", "assets": assets,
    })


class ReleaseUpdatePathTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_self = Tdox.SELF_PATH
        self.old_out = Tdox.OUTDIR
        self.old_cfg = Tdox.CFG
        self.target = Path(self.tmp.name) / "Tdox.py"
        self.target.write_text("old code\n", encoding="utf-8")
        Tdox.SELF_PATH = self.target
        Tdox.OUTDIR = Path(self.tmp.name) / "data"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.SELF_PATH = self.old_self
        Tdox.OUTDIR = self.old_out
        Tdox.CFG = self.old_cfg
        self.tmp.cleanup()

    def _run(self, base, pub, check_only=False):
        env = {
            "TDOX_UPDATE_RELEASE_API": base + "/releases/latest",
            "TDOX_UPDATE_API": base + "/commit",
            "TDOX_UPDATE_PUBKEY": "tdox-release-1:" + pub.hex(),
        }
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = Tdox.self_update_command(check_only=check_only)
        return rc, out.getvalue(), err.getvalue()

    def _release_routes(self, base, source, sig_text):
        return {
            "/releases/latest": (200, "application/json",
                                 release_json(base)),
            "/assets/Tdox.py": (200, "text/x-python", source),
            "/assets/Tdox.py.sig": (200, "text/plain", sig_text),
        }

    def test_release_check_then_install_end_to_end(self):
        seed = hashlib.sha256(b"tdox-release-path-test").digest()
        pub = ed_public(seed)
        source = update_source("44.0")
        sig = signature_text(seed, source)
        with LocalReleaseServer({}) as server:
            server.routes.update(self._release_routes(server.base, source, sig))
            rc, out, err = self._run(server.base, pub, check_only=True)
            self.assertEqual(rc, 0, err)
            self.assertIn("update available: 44.0", out)
            self.assertEqual(self.target.read_text(encoding="utf-8"),
                             "old code\n")
            state = Tdox.read_updater_state()
            self.assertEqual(state["last_error"], "")
            self.assertGreater(state["last_check"], 0)
            self.assertIn("/releases/latest", server.requests)
            self.assertIn("/assets/Tdox.py", server.requests)
            self.assertIn("/assets/Tdox.py.sig", server.requests)
            self.assertNotIn("/commit", server.requests)

            rc, out, err = self._run(server.base, pub, check_only=False)
            self.assertEqual(rc, 0, err)
            self.assertIn("updated tdox 43.0 → 44.0", out)
            self.assertEqual(self.target.read_text(encoding="utf-8"), source)
            state = Tdox.read_updater_state()
            self.assertEqual(state["last_sha"], "v44.0")
            self.assertEqual(state["last_error"], "")
            backup = Path(state["backup"])
            self.assertTrue(backup.exists())
            self.assertEqual(backup.read_text(encoding="utf-8"), "old code\n")
            self.assertNotIn("/commit", server.requests)
            self.assertFalse((self.target.parent /
                              "Tdox.py.update.tmp").exists())

            rc, out, err = self._run(server.base, pub, check_only=False)
            self.assertEqual(rc, 0, err)
            self.assertIn("up to date", out)
            self.assertEqual(self.target.read_text(encoding="utf-8"), source)
            backups = list((Tdox.OUTDIR / "backups").iterdir())
            self.assertEqual(len(backups), 1)

    def test_tampered_signature_is_rejected_and_target_unchanged(self):
        seed = hashlib.sha256(b"tdox-release-path-test").digest()
        pub = ed_public(seed)
        source = update_source("44.0")
        bad_sig = signature_text(seed, source + "\n# other\n")
        with LocalReleaseServer({}) as server:
            server.routes.update(
                self._release_routes(server.base, source, bad_sig))
            rc, out, err = self._run(server.base, pub, check_only=False)
        self.assertEqual(rc, 1)
        self.assertIn("update failed", err)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        state = Tdox.read_updater_state()
        self.assertIn("signature", state["last_error"].lower())
        self.assertFalse((Tdox.OUTDIR / "backups").exists())
        self.assertFalse((self.target.parent /
                          "Tdox.py.update.tmp").exists())

    def test_tampered_source_is_rejected(self):
        seed = hashlib.sha256(b"tdox-release-path-test").digest()
        pub = ed_public(seed)
        source = update_source("44.0")
        sig = signature_text(seed, source)
        tampered = source + "\n# injected\n"
        with LocalReleaseServer({}) as server:
            server.routes.update(
                self._release_routes(server.base, tampered, sig))
            rc, out, err = self._run(server.base, pub, check_only=False)
        self.assertEqual(rc, 1)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        self.assertIn("signature", Tdox.read_updater_state()["last_error"].lower())

    def test_missing_signature_asset_falls_back_and_fails_safely(self):
        seed = hashlib.sha256(b"tdox-release-path-test").digest()
        pub = ed_public(seed)
        source = update_source("44.0")
        assets = [{"name": "Tdox.py",
                   "browser_download_url": "PLACEHOLDER/assets/Tdox.py"}]
        with LocalReleaseServer({}) as server:
            assets[0]["browser_download_url"] = server.base + "/assets/Tdox.py"
            server.routes.update({
                "/releases/latest": (
                    200, "application/json",
                    release_json(server.base, assets=assets)),
                "/assets/Tdox.py": (200, "text/x-python", source),
            })
            rc, out, err = self._run(server.base, pub, check_only=False)
            self.assertIn("/releases/latest", server.requests)
            self.assertIn("/commit", server.requests)
        self.assertEqual(rc, 1)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        self.assertTrue(Tdox.read_updater_state()["last_error"])

    def test_older_release_version_is_rejected(self):
        seed = hashlib.sha256(b"tdox-release-path-test").digest()
        pub = ed_public(seed)
        source = update_source("42.0")
        sig = signature_text(seed, source)
        with LocalReleaseServer({}) as server:
            server.routes.update(self._release_routes(server.base, source, sig))
            rc, out, err = self._run(server.base, pub, check_only=False)
        self.assertEqual(rc, 1)
        self.assertIn("older", Tdox.read_updater_state()["last_error"])
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")

    def test_same_version_with_older_date_is_not_installed(self):
        seed = hashlib.sha256(b"tdox-release-path-test").digest()
        pub = ed_public(seed)
        source = update_source("43.0")
        sig = signature_text(seed, source)
        with LocalReleaseServer({}) as server:
            server.routes.update(self._release_routes(server.base, source, sig))
            server.routes["/releases/latest"] = (
                200, "application/json",
                release_json(server.base, tag="v43.0",
                             published="2020-01-01T00:00:00Z"))
            rc, out, err = self._run(server.base, pub, check_only=False)
        self.assertEqual(rc, 0, err)
        self.assertIn("local build is newer", out)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "v43.0")

    def test_release_metadata_rejects_draft_prerelease_and_bad_assets(self):
        base = "https://api.test/releases/latest"
        valid = json.loads(release_json("https://cdn.test"))
        cases = []
        draft = dict(valid, draft=True)
        cases.append(draft)
        cases.append(dict(valid, prerelease=True))
        cases.append(dict(valid, assets=[
            {"name": "Tdox.py",
             "browser_download_url": "https://cdn.test/Tdox.py"}]))
        cases.append(dict(valid, assets=[
            {"name": "Tdox.py",
             "browser_download_url": "file:///tmp/Tdox.py"},
            {"name": "Tdox.py.sig",
             "browser_download_url": "https://cdn.test/Tdox.py.sig"}]))
        with mock.patch.dict(os.environ,
                             {"TDOX_UPDATE_RELEASE_API": base}, clear=True):
            for payload in cases:
                with mock.patch.object(
                        Tdox, "_update_open",
                        return_value=FakeResponse(json.dumps(payload).encode())):
                    self.assertIsNone(Tdox.fetch_latest_release())
            with mock.patch.object(
                    Tdox, "_update_open",
                    return_value=FakeResponse(json.dumps(valid).encode())):
                release = Tdox.fetch_latest_release()
        self.assertTrue(release["release"])
        self.assertEqual(release["sha"], "v44.0")
        self.assertEqual(release["source_url"],
                         "https://cdn.test/assets/Tdox.py")
        self.assertEqual(release["signature_url"],
                         "https://cdn.test/assets/Tdox.py.sig")

    def test_fetch_latest_commit_prefers_release_then_falls_back(self):
        release = {"sha": "v44.0", "release": True}
        with mock.patch.object(Tdox, "fetch_latest_release",
                               return_value=release), \
                mock.patch.object(Tdox, "_update_open",
                                  side_effect=AssertionError("no commit call")):
            self.assertEqual(Tdox.fetch_latest_commit(), release)
        commit = {"sha": "ABCDEF1234567",
                  "html_url": "https://example.test/commit",
                  "commit": {"message": "fix\nbody",
                             "committer": {"date": "2026-01-01T00:00:00Z"}}}
        with mock.patch.object(Tdox, "fetch_latest_release",
                               return_value=None), \
                mock.patch.object(
                    Tdox, "_update_open",
                    return_value=FakeResponse(json.dumps(commit).encode())):
            got = Tdox.fetch_latest_commit()
        self.assertFalse(got["release"])
        self.assertEqual(got["sha"], "abcdef1234567")
        self.assertEqual(got["message"], "fix")
        bad = {"sha": "not-a-sha"}
        with mock.patch.object(Tdox, "fetch_latest_release",
                               return_value=None), \
                mock.patch.object(
                    Tdox, "_update_open",
                    return_value=FakeResponse(json.dumps(bad).encode())):
            with self.assertRaises(ValueError):
                Tdox.fetch_latest_commit()

    def test_signature_parsing_json_bom_and_low_order_rejection(self):
        seed = hashlib.sha256(b"tdox-signature-test").digest()
        pub = ed_public(seed)
        source = update_source("44.0")
        raw_sig = ed_sign(seed, source.encode("utf-8"))
        b64 = base64.b64encode(raw_sig).decode("ascii")
        text = "\ufeff\n ed25519:tdox-release-1:" + b64 + "\n\n"
        self.assertEqual(Tdox.parse_update_signature(text),
                         ("tdox-release-1", raw_sig))
        json_text = "\ufeff\n" + json.dumps(
            {"keyid": "tdox-release-1", "signature": b64}, indent=2)
        self.assertEqual(Tdox.parse_update_signature(json_text),
                         ("tdox-release-1", raw_sig))
        self.assertEqual(
            Tdox.verify_update_signature(
                source.encode("utf-8"), text, {"tdox-release-1": pub}),
            "tdox-release-1")
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(
                source.encode("utf-8"), text, {"other": pub})
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(
                (source + "x").encode("utf-8"), text,
                {"tdox-release-1": pub})
        with self.assertRaises(ValueError):
            Tdox.parse_update_signature("ed25519:tdox-release-1:!!!")
        with self.assertRaises(ValueError):
            Tdox.parse_update_signature(
                "ed25519:tdox-release-1:" + base64.b64encode(b"x").decode())
        identity = Tdox._ed_encode((0, 1))
        low_sig = identity + b"\x00" * 32
        self.assertFalse(Tdox.ed25519_verify(low_sig, b"msg", pub))
        self.assertFalse(Tdox.ed25519_verify(raw_sig, b"msg", identity))

    def test_update_size_limits(self):
        big = b"x" * (Tdox.MAX_UPDATE_BYTES + 1)
        with mock.patch.object(Tdox, "_update_open",
                               return_value=FakeResponse(big)), \
                mock.patch.object(Tdox, "fetch_update_signature",
                                  side_effect=AssertionError("must not fetch")):
            with self.assertRaises(ValueError) as ctx:
                Tdox.download_update("abc1234")
        self.assertIn("too large", str(ctx.exception))
        with mock.patch.object(
                Tdox, "_update_open",
                return_value=FakeResponse(b"x" * 4097)):
            with self.assertRaises(ValueError) as ctx:
                Tdox.fetch_update_signature("abc1234")
        self.assertIn("too large", str(ctx.exception))

    def test_update_is_newer_rules(self):
        self.assertTrue(Tdox._update_is_newer("44.0", "2020-01-01T00:00:00Z"))
        self.assertFalse(Tdox._update_is_newer("42.0", "2099-01-01T00:00:00Z"))
        self.assertFalse(Tdox._update_is_newer("43.0", "2020-01-01T00:00:00Z"))
        self.assertTrue(Tdox._update_is_newer("43.0", "2099-01-01T00:00:00Z"))

    def test_update_open_honours_proxy(self):
        old_proxy = Tdox.CFG.proxy
        Tdox.CFG.proxy = "http://127.0.0.1:8888"
        opener = mock.Mock()
        opener.open.return_value = "response"
        try:
            with mock.patch.object(Tdox.urllib.request, "build_opener",
                                   return_value=opener) as builder:
                got = Tdox._update_open("request", 3.0)
            self.assertEqual(got, "response")
            builder.assert_called_once()
            self.assertIsInstance(builder.call_args.args[0],
                                  Tdox.urllib.request.ProxyHandler)
            opener.open.assert_called_once_with("request", timeout=3.0)
        finally:
            Tdox.CFG.proxy = old_proxy


class SignerToolTests(unittest.TestCase):

    def test_repo_signature_verifies_with_pinned_key(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "sign_update.py"),
             "--verify"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ok:", result.stdout)
        self.assertIn("tdox-release-1", result.stdout)

    def test_signer_generates_signs_and_verifies_temp_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            seed = hashlib.sha256(b"temp-signer-key").digest()
            key = folder / "seed.key"
            key.write_text(seed.hex() + "\n", encoding="utf-8")
            target = folder / "Tdox.py"
            target.write_text(update_source("44.0"), encoding="utf-8")
            sig = folder / "Tdox.py.sig"
            tool = str(ROOT / "tools" / "sign_update.py")

            def run(*args):
                return subprocess.run(
                    [sys.executable, tool, *args], cwd=str(ROOT),
                    capture_output=True, text=True, timeout=60)

            result = run("--key", str(key), "--key-id", "test-key",
                         "--allow-new-key", "--target", str(target),
                         "--sig", str(sig))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(sig.read_text(encoding="utf-8")
                            .startswith("ed25519:test-key:"))
            result = run("--key", str(key), "--key-id", "test-key",
                         "--verify", "--target", str(target),
                         "--sig", str(sig))
            self.assertEqual(result.returncode, 0, result.stderr)
            result = run("--verify", "--target", str(target),
                         "--sig", str(sig))
            self.assertNotEqual(result.returncode, 0)
            target.write_text(update_source("44.0") + "# tamper\n",
                              encoding="utf-8")
            result = run("--key", str(key), "--key-id", "test-key",
                         "--verify", "--target", str(target),
                         "--sig", str(sig))
            self.assertNotEqual(result.returncode, 0)
            result = run("--key", str(key), "--key-id", "tdox-release-1",
                         "--target", str(target), "--sig", str(sig))
            self.assertNotEqual(result.returncode, 0)
            result = run("--key", str(key), "--key-id", "test-key",
                         "--print-pubkey")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(ed_public(seed).hex(), result.stdout)

    def test_shell_verifiers_accept_good_and_reject_tampered(self):
        for name in ("update.sh", "install.sh"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn(Tdox.UPDATE_PUBKEYS["tdox-release-1"], text)
            match = re.search(r"verify_files\(\) \{.*?\nPYVERIFY\n\}",
                              text, re.S)
            self.assertIsNotNone(match, name)
            script = ("PY=python3\n" + match.group(0)
                      + '\nverify_files "$1" "$2"\n')
            good = subprocess.run(
                ["sh", "-c", script, "sh", str(ROOT / "Tdox.py"),
                 str(ROOT / "Tdox.py.sig")],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn("signature ok", good.stdout)
            with tempfile.TemporaryDirectory() as tmp:
                bad = Path(tmp) / "Tdox.py"
                bad.write_text((ROOT / "Tdox.py").read_text(
                    encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
                result = subprocess.run(
                    ["sh", "-c", script, "sh", str(bad),
                     str(ROOT / "Tdox.py.sig")],
                    capture_output=True, text=True, timeout=60)
                self.assertNotEqual(result.returncode, 0)
        update = (ROOT / "update.sh").read_text(encoding="utf-8")
        self.assertLess(update.index("verify_ref \"$INSTALL_DIR\" FETCH_HEAD"),
                        update.index("reset --hard FETCH_HEAD"))
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertLess(install.index("verify_ref \"$INSTALL_DIR\" FETCH_HEAD"),
                        install.index("checkout -B \"$branch\" FETCH_HEAD"))
        self.assertLess(install.index("verify_checkout \"$INSTALL_DIR\""),
                        install.index("if ! has_code &&"))

    def test_workflow_and_gitignore(self):
        workflow = (ROOT / ".github" / "workflows" /
                    "release-sign.yml").read_text(encoding="utf-8")
        self.assertIn("types: [published]", workflow)
        self.assertIn("TDOX_RELEASE_SEED_HEX", workflow)
        self.assertIn("tools/sign_update.py --seed-env TDOX_RELEASE_SEED_HEX",
                      workflow)
        self.assertIn("tools/sign_update.py --verify", workflow)
        self.assertIn("gh release upload", workflow)
        self.assertIn("Tdox.py.sig", workflow)
        self.assertIn("contents: write", workflow)
        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn(".tdox-signing/", ignore)


class SiteReliabilityTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, timeout=5, retries=0, cache_ttl=0)
        Tdox._CANARY.clear()

    def tearDown(self):
        Tdox.CFG = self.old_cfg
        Tdox._CANARY.clear()

    def test_json_error_false_and_zero_are_not_errors(self):
        self.assertFalse(Tdox._json_error('{"error": false}'))
        self.assertFalse(Tdox._json_error('{"error": 0}'))
        self.assertFalse(Tdox._json_error('{"error": "false"}'))
        self.assertFalse(Tdox._json_error('{"data": [1]}'))
        self.assertTrue(Tdox._json_error('{"error": true}'))
        self.assertTrue(Tdox._json_error('{"error": "not found"}'))
        self.assertTrue(Tdox._json_error('{"message": "User not found"}'))
        self.assertTrue(Tdox._json_error('[]'))
        self.assertTrue(Tdox._json_error('{"data": []}'))

    def test_trust_404_json_echo_needs_value_not_key(self):
        self.assertFalse(Tdox._json_echoes_handle('{"alice": 1}', "alice"))
        self.assertFalse(Tdox._json_echoes_handle('{"user": "bob"}', "alice"))
        self.assertTrue(Tdox._json_echoes_handle('{"user": "alice"}', "alice"))
        self.assertFalse(Tdox._json_echoes_handle("not json", "alice"))
        url = "https://reddit.com/user/alice"
        ok, reason, conf, _ = Tdox.verify_profile_signals(
            '{"alice": 1}', "alice", url, url, "reddit", "application/json")
        self.assertFalse(ok)
        self.assertEqual(reason, "no-echo")
        ok, reason, conf, _ = Tdox.verify_profile_signals(
            '{"user": "alice"}', "alice", url, url, "reddit",
            "application/json")
        self.assertTrue(ok)
        self.assertEqual(reason, "trust-404")
        self.assertEqual(conf, 88)

    def test_wmn_short_marker_requires_identity_proof(self):
        site = {"name": "wmn", "e_code": 200, "m_code": 404,
                "e_string": '"id":'}
        page = Tdox.Page(200, '{"id": 1, "name": "bob"}',
                         "https://wmn.test/alice", "application/json")
        ok, reason, conf = Tdox.wmn_verdict(page, site, "alice")
        self.assertFalse(ok)
        self.assertEqual(reason, "wmn-weak-marker")
        self.assertEqual(conf, 0)
        page = Tdox.Page(200, '<title>alice profile</title> {"id": 1}',
                         "https://wmn.test/alice", "text/html")
        ok, reason, conf = Tdox.wmn_verdict(page, site, "alice")
        self.assertTrue(ok)
        self.assertEqual(reason, "wmn-weak-marker")
        self.assertEqual(conf, 45)
        page = Tdox.Page(200, '{"id": 1, "username": "alice"}',
                         "https://wmn.test/alice", "application/json")
        self.assertTrue(Tdox.wmn_verdict(page, site, "alice")[0])

    async def test_tryhackme_requires_matching_handle(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(
                {"data": {"username": "bob", "bio": "other"}}),
                url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            self.assertIsNone(await Tdox.tryhackme_check(None, "alice"))

        async def fake_match(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(
                {"data": {"username": "Alice", "bio": "hello"}}),
                url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_match):
            hit = await Tdox.tryhackme_check(None, "alice")
        self.assertIsNotNone(hit)
        self.assertEqual(hit.confidence, 85)
        self.assertEqual(hit.detail, "hello")

        async def fake_error(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps({"error": True}),
                             url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_error):
            self.assertIsNone(await Tdox.tryhackme_check(None, "alice"))

    def test_tiktok_stats_do_not_come_from_another_user(self):
        payload = {"a": {"user": {"uniqueId": "other"},
                         "stats": {"followerCount": 999}},
                   "b": {"user": {"uniqueId": "alice",
                                  "nickname": "Alice"}}}
        body = ('<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" '
                'type="application/json">' + json.dumps(payload)
                + "</script>")
        info = Tdox.parse_tiktok(body, "alice")
        self.assertEqual(info["username"], "alice")
        self.assertIsNone(info["followers"])
        payload["b"]["stats"] = {"followerCount": 120}
        body = ('<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" '
                'type="application/json">' + json.dumps(payload)
                + "</script>")
        self.assertEqual(Tdox.parse_tiktok(body, "alice")["followers"], 120)

    async def test_youtube_about_rejects_soft404_wrong_channel_and_body_invite(self):
        def body(title, canonical, about, extra=""):
            data = {"contents": {"aboutChannelViewModel": about}}
            return ("<html><head><title>" + title + "</title>"
                    '<link rel="canonical" href="' + canonical + '">'
                    "</head><body>" + extra
                    + "<script>var ytInitialData = "
                    + json.dumps(data) + ";</script></body></html>")

        about = {"description": "bio discord.gg/abc12345",
                 "subscriberCountText": "10 subscribers"}
        pages = [
            body("This channel does not exist - YouTube",
                 "https://www.youtube.com/@alice", about),
            body("Bob - YouTube", "https://www.youtube.com/@bob", about),
            body("Alice - YouTube", "https://www.youtube.com/@alice", about,
                 extra="<p>discord.gg/outside99</p>"),
        ]

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, pages.pop(0), url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            self.assertEqual(
                await Tdox.youtube_about(None, "alice", Tdox.Stream()), [])
            self.assertEqual(
                await Tdox.youtube_about(None, "alice", Tdox.Stream()), [])
            hits = await Tdox.youtube_about(None, "alice", Tdox.Stream())
        sources = [hit.source for hit in hits]
        self.assertEqual(sources.count("youtube-about"), 2)
        invites = [hit.title for hit in hits if hit.kind == "discord-invite"]
        self.assertEqual(invites, ["discord.gg/abc12345"])
        self.assertEqual(Tdox.parse_youtube_about("<html></html>"), {})

    def test_duolingo_rejects_wrong_single_row(self):
        data = {"users": [{"username": "bob", "name": "Bob"}]}
        self.assertEqual(Tdox.parse_duolingo(data, "alice"), {})
        self.assertEqual(Tdox.parse_duolingo(data, "")["username"], "bob")
        data = {"users": [{"username": "alice", "name": "Alice"}]}
        self.assertEqual(Tdox.parse_duolingo(data, "alice")["name"], "Alice")

    def test_steam_comments_both_orders_and_bad_players(self):
        body = (
            '<div class="commentthread_comment ">'
            '<a class="commentthread_author_link x" '
            'href="https://steamcommunity.com/id/one"><bdi>One</bdi></a>'
            '<div class="commentthread_comment_text">hi</div></div>'
            '<div class="commentthread_comment ">'
            '<a href="https://steamcommunity.com/profiles/'
            '76561198000000000" class="commentthread_author_link">'
            '<bdi>Two</bdi></a>'
            '<div class="commentthread_comment_text">yo</div></div>')
        rows = Tdox.parse_steam_comments(body)
        self.assertEqual([row["name"] for row in rows], ["One", "Two"])
        self.assertEqual(rows[0]["vanity"], "one")
        self.assertEqual(rows[1]["steam_id"], "76561198000000000")
        self.assertEqual(Tdox.parse_steam_players(None), [])
        self.assertEqual(Tdox.parse_steam_players(
            {"response": {"players": [None, "x", {"steamid": "1"}]}})[0]
            ["steam_id"], "1")

    def test_kick_xposed_leakcheck_robustness(self):
        info = Tdox.parse_kick({"slug": "x", "recent_categories": [
            None, "bad", {"name": "Just Chatting"}]})
        self.assertEqual(info["categories"], ["Just Chatting"])
        xposed = Tdox.parse_xposed({"ExposedBreaches": {
            "breaches_details": [None, "bad", {"breach": "B"}]}})
        self.assertEqual([row["name"] for row in xposed["breaches"]], ["B"])
        self.assertEqual(Tdox.parse_leakcheck(
            {"found": -1, "sources": ["A"]}),
            {"found": 0, "fields": [], "sources": []})
        parsed = Tdox.parse_leakcheck({
            "found": 2, "fields": ["email", "email"],
            "sources": [{"name": "A", "date": "2020-01-01"},
                        {"name": "a", "date": "2021-01-01"}, "B"]})
        self.assertEqual([row["name"] for row in parsed["sources"]],
                         ["A", "B"])
        self.assertEqual(parsed["fields"], ["email"])

    def test_gravatar_v3_empty_avatar_and_accounts(self):
        self.assertEqual(Tdox.parse_gravatar_v3({}), {})
        info = Tdox.parse_gravatar_v3({
            "display_name": "", "avatar_url": "https://x.test/a.png",
            "verified_accounts": [None, {
                "service_label": "GitHub", "username": "alice",
                "url": "https://github.com/alice"}],
            "links": [None, "https://alice.test"]})
        self.assertEqual(info["avatar"], "https://x.test/a.png")
        self.assertEqual(info["accounts"][0]["site"], "GitHub")
        self.assertEqual(info["links"], ["https://github.com/alice",
                                         "https://alice.test"])

    def test_rdap_events_and_ip_org_priority(self):
        rdap = Tdox.parse_rdap({"events": [
            {"eventAction": "last changed", "eventDate": "2020-01-01"},
            {"eventAction": "rdap-db-event", "eventDate": "2024-01-01"}]})
        self.assertEqual(rdap["updated"], "2020-01-01")

        def entity(name, roles):
            return {"roles": roles, "vcardArray": [
                "vcard", [["fn", {}, "text", name]]]}

        data = {"entities": [
            entity("Abuse Desk", ["abuse"]),
            entity("Tech Contact", ["technical"]),
            entity("Owner Org", ["registrant"])]}
        self.assertEqual(Tdox.parse_ip_rdap(data)["org"], "Owner Org")
        data = {"entities": [entity("Tech Contact", ["technical"])]}
        self.assertEqual(Tdox.parse_ip_rdap(data)["org"], "Tech Contact")
        data = {"entities": [entity("Abuse Desk", ["abuse"])]}
        self.assertEqual(Tdox.parse_ip_rdap(data)["org"], "")

    def test_urlscan_filters_domain(self):
        data = {"results": [
            {"page": {"domain": "example.dev", "ip": "1.1.1.1"},
             "task": {"url": "https://example.dev/"}},
            {"page": {"domain": "other.dev", "ip": "2.2.2.2"},
             "task": {"url": "https://other.dev/"}},
            {"page": {"domain": "", "ip": "3.3.3.3"},
             "task": {"url": "https://sub.example.dev/x"}},
            {"page": {"domain": "", "ip": "4.4.4.4"},
             "task": {"url": "https://evil.dev/"}},
        ]}
        parsed = Tdox.parse_urlscan(data, "example.dev")
        self.assertEqual(parsed["scans"], 2)
        self.assertEqual(parsed["ips"], ["1.1.1.1", "3.3.3.3"])
        self.assertEqual(Tdox.parse_urlscan(data)["scans"], 4)

    def test_geo_consensus_rules(self):
        rows = [
            {"city": "Helsinki", "country": "Finland", "country_code": "FI"},
            {"country": "Finland", "country_code": "FI"},
            {"country": "Finland", "country_code": "FI"},
        ]
        geo = Tdox.geo_consensus(rows)
        self.assertEqual(geo["city"], "")
        self.assertEqual(geo["country"], "Finland")
        self.assertFalse(geo["city_uncertain"])
        split_city = Tdox.geo_consensus([
            {"city": "Helsinki", "country": "Finland",
             "country_code": "FI"},
            {"city": "Turku", "country": "Finland",
             "country_code": "FI"}])
        self.assertEqual(split_city["city"], "")
        self.assertTrue(split_city["city_uncertain"])
        single = Tdox.geo_consensus([
            {"city": "Helsinki", "country": "Finland",
             "country_code": "FI"}])
        self.assertEqual(single["city"], "Helsinki")
        self.assertEqual(single["confidence"], 60)
        tie = Tdox.geo_consensus([
            {"country": "United States", "country_code": "US"},
            {"country": "Germany", "country_code": "DE"}])
        self.assertEqual(tie["country"], "")
        self.assertEqual(tie["country_code"], "")
        self.assertTrue(tie["country_uncertain"])
        agreed = Tdox.geo_consensus([
            {"country": "United States", "country_code": "US"},
            {"country": "United States", "country_code": "US"},
            {"country": "United States", "country_code": "US"}])
        split = Tdox.geo_consensus([
            {"country": "United States", "country_code": "US"},
            {"country": "United States", "country_code": "US"},
            {"country": "Germany", "country_code": "DE"}])
        self.assertEqual(split["country"], "United States")
        self.assertLess(split["confidence"], agreed["confidence"])
        code_only = Tdox.geo_consensus([
            {"country_code": "US"}, {"country_code": "US"}])
        self.assertEqual(code_only["country"], "United States")
        self.assertEqual(code_only["location"], "United States")
        self.assertEqual(Tdox.parse_ipinfo_geo(
            {"city": "", "country": "US"})["country_code"], "US")
        self.assertEqual(Tdox.parse_ipapi_co_geo(
            {"country_name": "United States", "country_code": "US"})
            ["country"], "United States")
        self.assertEqual(Tdox.parse_ipapi_co_geo(
            {"country": "US"})["country_code"], "US")

    def test_profile_parts_str_field_and_iter_dicts(self):
        self.assertEqual(
            Tdox._profile_parts(
                {"a": 0, "b": False, "c": "", "d": None, "e": []},
                [("A", "a"), ("B", "b"), ("C", "c"), ("D", "d"),
                 ("E", "e")]),
            ["A=0", "B=False"])
        self.assertEqual(Tdox._str_field(
            {"x": {"runs": [{"text": "Hel"}, {"text": "lo"}]}}, "x"),
            "Hello")
        self.assertEqual(Tdox._str_field(
            {"x": {"simpleText": "simple"}}, "x"), "simple")
        self.assertEqual(Tdox._str_field(
            {"x": {"content": "content"}}, "x"), "content")
        deep = {"leaf": "no"}
        for _ in range(16):
            deep = {"next": deep}
        found = list(Tdox.iter_dicts(deep))
        self.assertEqual(len(found), 15)
        self.assertNotIn({"leaf": "no"}, found)
        many = [{"i": i} for i in range(205)]
        self.assertEqual(len(list(Tdox.iter_dicts(many))), 200)

    def test_lyzem_boundaries(self):
        def page(text, link="https://t.me/channel"):
            return ('<li class="search-result"><div class="search-result-title">'
                    f'<a href="{link}">Title</a></div><p>{text}</p></li>')

        self.assertEqual(Tdox.parse_lyzem(
            page("contact joann@x.fi"), "ann@x.fi"), [])
        self.assertEqual(len(Tdox.parse_lyzem(
            page("contact ann@x.fi."), "ann@x.fi")), 1)
        self.assertEqual(Tdox.parse_lyzem(
            page("contact ann@x.fi.evil"), "ann@x.fi"), [])
        self.assertEqual(len(Tdox.parse_lyzem(
            page("call +358 40 1234567"), "+358401234567")), 1)
        self.assertEqual(Tdox.parse_lyzem(
            page("call +3584012345678"), "+358401234567"), [])
        self.assertEqual(len(Tdox.parse_lyzem(
            page("@alice here", "https://t.me/alice"), "@alice")), 1)

    async def test_codeberg_url_uses_info_username_and_bio_spec(self):
        async def fake_json(session, url, **kwargs):
            return {"login": "Alice", "full_name": "Alice A",
                    "description": "bio", "email": "alice@noreply.codeberg.org",
                    "created": "2020-01-02T03:04:05Z"}

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.codeberg_full(None, "alice", Tdox.Stream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].url, "https://codeberg.org/Alice")
        self.assertIn("name=Alice A", hits[0].detail)
        self.assertIn("bio=bio", hits[0].detail)
        self.assertIsNone(hits[0].extra["email"])
        self.assertEqual(Tdox.parse_gitea(
            {"login": "bob"}, "alice"), {})

    def test_exposure_summary_weak_fields_and_render(self):
        case = Tdox.Case("c", "alice", "username", "2026-01-01")
        case.hits = [
            Tdox.Hit("leakcheck", "breach", "Strong", extra={
                "fields": ["password"], "records": 3, "sources": ["S1"]}),
            Tdox.Hit("leakcheck", "breach", "Weak", extra={
                "same_handle": True, "fields": ["email"],
                "records": 9, "sources": ["W1"]}),
            Tdox.Hit("hudson", "infostealer", "WeakStealer", extra={
                "same_handle": True}),
        ]
        summary = Tdox.exposure_summary(case)
        self.assertEqual(summary["fields"], ["password"])
        self.assertEqual(summary["weak_fields"], ["email"])
        self.assertEqual(summary["records"], 3)
        self.assertEqual(summary["weak_records"], 9)
        self.assertEqual(summary["stealers"], 0)
        self.assertEqual(summary["weak_stealers"], 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            Tdox.render_exposure(case)
        self.assertIn("weak data classes: email", out.getvalue())

    def test_cache_key_auth_and_plain(self):
        plain = Tdox.http_cache_key("GET", "https://x.test/a")
        self.assertEqual(plain, "GET https://x.test/a")
        self.assertEqual(
            Tdox.http_cache_key("GET", "https://x.test/a",
                                headers={"User-Agent": "x"}), plain)
        key1 = Tdox.http_cache_key(
            "GET", "https://x.test/a",
            headers={"Authorization": "Bearer secret-one"})
        key2 = Tdox.http_cache_key(
            "GET", "https://x.test/a",
            headers={"authorization": "Bearer secret-two"})
        self.assertNotEqual(key1, plain)
        self.assertNotEqual(key1, key2)
        self.assertNotIn("secret", key1)
        self.assertIn(" h=", key1)
        self.assertEqual(
            Tdox.http_cache_key("get", "https://x.test/a",
                                params={"b": 2, "a": 1}),
            Tdox.http_cache_key("GET", "https://x.test/a",
                                params={"a": 1, "b": 2}))

    def test_token_storage_fail_backend_and_file_mode(self):
        class FailKeyring:
            pass

        module = SimpleNamespace(get_keyring=lambda: FailKeyring())
        with mock.patch.object(Tdox, "_keyring_module", return_value=module):
            self.assertEqual(Tdox.discord_token_storage(), "file")
        with tempfile.TemporaryDirectory() as tmp:
            old_token, old_out = Tdox.TOKEN_FILE, Tdox.OUTDIR
            Tdox.TOKEN_FILE = Path(tmp) / "discord_token"
            Tdox.OUTDIR = Path(tmp)
            try:
                with mock.patch.object(Tdox, "_keyring_module",
                                       return_value=None):
                    Tdox.save_discord_token("MTIz.abc.def")
                    mode = Tdox.TOKEN_FILE.stat().st_mode & 0o777
                    self.assertEqual(mode, 0o600)
                    self.assertEqual(Tdox.discord_token(), "MTIz.abc.def")
                    self.assertEqual(Tdox.discord_token_storage(), "file")
            finally:
                Tdox.TOKEN_FILE, Tdox.OUTDIR = old_token, old_out

    def test_sql_dossier_exposure_trace_roundtrip_and_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cases.db"
            import sqlite3
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE cases (case_id TEXT PRIMARY KEY, target TEXT, "
                "target_type TEXT, created TEXT, notes TEXT, pins TEXT, "
                "entities TEXT, graph TEXT)")
            conn.execute(
                "CREATE TABLE hits (case_id TEXT, source TEXT, kind TEXT, "
                "title TEXT, detail TEXT, url TEXT, confidence INTEGER, "
                "extra TEXT)")
            conn.commit()
            conn.close()
            conn = Tdox.db_init(db_path)
            try:
                case = Tdox.Case("cid", "alice", "username",
                                 "2026-01-01 00:00:00")
                case.dossier = {"found": True, "names": [
                    {"value": "Alice", "tier": "target"}]}
                case.exposure = {"found": True, "records": 2,
                                 "weak_fields": ["email"]}
                case.trace = [{"kind": "email", "value": "a@site.dev",
                               "lead": False}]
                case.hits = [Tdox.Hit(
                    "github", "profile", "alice", detail="d", url="u",
                    confidence=91, extra={"a": 1}, via="username alice",
                    scope="target")]
                Tdox.save_case(conn, case)
                loaded = Tdox.load_cases(conn)
                self.assertEqual(len(loaded), 1)
                got = loaded[0]
                self.assertEqual(got.dossier, case.dossier)
                self.assertEqual(got.exposure, case.exposure)
                self.assertEqual(got.trace, case.trace)
                self.assertEqual(got.hits[0].via, "username alice")
                self.assertEqual(got.hits[0].scope, "target")
                case2 = Tdox.Case("cid2", "bob", "username",
                                  "2026-01-02 00:00:00")
                case2.dossier = {"when": Path("/tmp/x")}
                Tdox.save_case(conn, case2)
                loaded = Tdox.load_cases(conn)
                self.assertEqual(loaded[0].dossier["when"], "/tmp/x")
            finally:
                conn.close()


class TraceAndPivotReliabilityTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_trace_email_and_ip_source_filters(self):
        hits = [
            Tdox.Hit("rdap", "domain", "x",
                     detail="owner@example.org 8.8.8.8",
                     extra={"emails": ["abuse@example.org"]}),
            Tdox.Hit("dns", "domain", "x",
                     detail="admin@example.org 1.2.3.4"),
            Tdox.Hit("security-txt", "domain", "x",
                     extra={"emails": ["security@cashnode.dev"]}),
            Tdox.Hit("github", "profile", "alice", extra={
                "emails": ["bad@2x.png", "noreply@github.com",
                           "security@site.dev", "ok@site.dev"]}),
            Tdox.Hit("github", "profile", "alice",
                     detail="phone +1 (415) 555-0100 wallet "
                            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),
        ]
        found = Tdox.trace_candidates(hits)
        emails = {row["value"] for row in found["email"]}
        self.assertNotIn("owner@example.org", emails)
        self.assertNotIn("abuse@example.org", emails)
        self.assertNotIn("admin@example.org", emails)
        self.assertNotIn("bad@2x.png", emails)
        self.assertNotIn("noreply@github.com", emails)
        self.assertNotIn("security@site.dev", emails)
        self.assertIn("ok@site.dev", emails)
        self.assertIn("security@cashnode.dev", emails)
        security_row = next(row for row in found["email"]
                            if row["value"] == "security@cashnode.dev")
        self.assertFalse(security_row["lead"])
        ips = {row["value"] for row in found["ip"]}
        self.assertNotIn("8.8.8.8", ips)
        self.assertIn("1.2.3.4", ips)
        ip_row = next(row for row in found["ip"]
                      if row["value"] == "1.2.3.4")
        self.assertFalse(ip_row["lead"])
        self.assertIn("+14155550100",
                      [row["value"] for row in found["phone"]])
        self.assertIn("1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                      [row["value"] for row in found["wallet"]])

    def test_trace_key_and_handle_from_url_reserved(self):
        self.assertEqual(Tdox._trace_key("phone", "+1 (415) 555-0100"),
                         "+14155550100")
        self.assertEqual(
            Tdox._trace_key("wallet",
                            "0x742D35CC6634C0532925A3B844BC454E4438F44E"),
            "0x742d35cc6634c0532925a3b844bc454e4438f44e")
        self.assertEqual(
            Tdox._trace_key("wallet", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
        self.assertEqual(Tdox._trace_key("url", "https://x.test/a/"),
                         "https://x.test/a")
        self.assertEqual(Tdox._handle_from_url(
            "https://www.instagram.com/reel/abc/"), "")
        self.assertEqual(Tdox._handle_from_url(
            "https://twitch.tv/videos/123"), "")
        self.assertEqual(Tdox._handle_from_url("https://t.me/c/123"), "")
        self.assertEqual(Tdox._handle_from_url(
            "https://threads.net/t/C123"), "")
        self.assertEqual(Tdox._handle_from_url(
            "https://soundcloud.com/discover"), "")
        self.assertEqual(Tdox._handle_from_url(
            "https://kick.com/video/abc"), "")
        self.assertEqual(Tdox._handle_from_url(
            "https://youtube.com/channel/UC12345678901234567890"), "")
        self.assertEqual(Tdox._handle_from_url(
            "https://music.youtube.com/@alice"), "alice")
        self.assertEqual(Tdox._handle_from_url(
            "https://old.reddit.com/user/alice"), "alice")
        self.assertEqual(Tdox._handle_from_url(
            "https://raw.githubusercontent.com/alice/repo/main/x"), "alice")
        self.assertEqual(Tdox._handle_from_url("https://t.me/s/alice"),
                         "alice")

    async def test_bio_follow_allowed_and_follow_bio_links_weak_and_self(self):
        self.assertTrue(Tdox._bio_follow_allowed("https://netflix.com/alice"))
        self.assertTrue(Tdox._bio_follow_allowed(
            "https://notgithub.com/alice"))
        self.assertTrue(Tdox._bio_follow_allowed("https://guns.lol/alice"))
        self.assertFalse(Tdox._bio_follow_allowed(
            "https://github.com/alice"))
        self.assertFalse(Tdox._bio_follow_allowed(
            "https://old.reddit.com/user/alice"))
        self.assertFalse(Tdox._bio_follow_allowed(
            "https://stackoverflow.com/users/1/alice"))
        self.assertFalse(Tdox._bio_follow_allowed("javascript:alert(1)"))

        calls = []

        async def fake_lookup(session, link, stream, limiter=None):
            calls.append(link)
            return [Tdox.Hit("bio-link", "profile", "Alice",
                             confidence=90)]

        weak = Tdox.Hit("web-profile", "profile", "alice",
                        url="https://guns.lol/alice", confidence=50,
                        extra={"links": [
                            "https://guns.lol/alice",
                            "https://guns.lol/alice/",
                            "https://netflix.com/alice",
                            "https://github.com/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_lookup):
            hits = await Tdox.follow_bio_links(
                None, [weak], Tdox.Stream(), target="alice",
                target_type="username")
        self.assertEqual(calls, ["https://netflix.com/alice"])
        self.assertEqual(hits[0].scope, "handle")
        calls.clear()
        strong = Tdox.Hit("github", "profile", "alice", confidence=95,
                          extra={"links": ["https://netflix.com/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_lookup):
            hits = await Tdox.follow_bio_links(
                None, [strong], Tdox.Stream(), target="a@site.dev",
                target_type="email")
        self.assertEqual(hits[0].scope, "linked")

    async def test_auto_pivot_derived_email_cap_and_crawl_summary(self):
        calls = []

        async def fake_email(session, email, stream, limiter=None):
            calls.append(("email", email))
            return []

        async def fake_name(session, name, stream, limiter=None):
            calls.append(("name", name))
            return []

        async def fake_dns(session, domain, stream, limiter=None):
            calls.append(("dns", domain))
            return []

        async def fake_security(session, domain, stream, limiter=None):
            calls.append(("security", domain))
            return []

        hit = Tdox.Hit("telegram", "channel", "Ops",
                       detail="mail ops@site.dev", confidence=90)
        with mock.patch.object(Tdox, "identity_pass_email",
                               side_effect=fake_email), \
                mock.patch.object(Tdox, "identity_pass",
                                  side_effect=fake_name), \
                mock.patch.object(Tdox, "dns_full", side_effect=fake_dns), \
                mock.patch.object(Tdox, "security_txt",
                                  side_effect=fake_security):
            await Tdox.auto_pivot(None, [hit], Tdox.Stream(), cap=5)
        self.assertIn(("email", "ops@site.dev"), calls)
        self.assertIn(("name", "ops"), calls)
        self.assertIn(("dns", "site.dev"), calls)
        self.assertIn(("security", "site.dev"), calls)

        calls.clear()
        many = Tdox.Hit("telegram", "channel", "Ops",
                        detail=" ".join(f"u{i}@site{i}.dev"
                                        for i in range(6)),
                        confidence=90)
        with mock.patch.object(Tdox, "identity_pass_email",
                               side_effect=fake_email), \
                mock.patch.object(Tdox, "identity_pass",
                                  side_effect=fake_name), \
                mock.patch.object(Tdox, "dns_full", side_effect=fake_dns), \
                mock.patch.object(Tdox, "security_txt",
                                  side_effect=fake_security):
            await Tdox.auto_pivot(None, [many], Tdox.Stream(), cap=2)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(kind == "email" for kind, _ in calls))

        async def fake_bio(session, link, stream, limiter=None):
            return [Tdox.Hit("bio-link", "profile", "Alice",
                             confidence=90)]

        crawl_hit = Tdox.Hit("github", "profile", "alice", confidence=95,
                             extra={"links": ["https://guns.lol/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_bio):
            result = await Tdox.auto_pivot(
                None, [crawl_hit], Tdox.Stream(), crawl=1)
        self.assertTrue(any(hit.source == "bio-link"
                            and hit.extra.get("pivot") for hit in result))
        summary = next(hit for hit in result if hit.source == "auto-pivot")
        self.assertIn("crawled 1 link(s)", summary.detail)
        self.assertNotIn("searched", summary.detail)

    async def test_dossier_lookup_domain_includes_wayback(self):
        calls = []

        async def fake_domain(session, domain, stream, limiter=None):
            calls.append(("domain", domain))
            return [Tdox.Hit("dns", "domain", domain)]

        async def fake_wayback(session, domain, stream, limiter=None):
            calls.append(("wayback", domain))
            return [Tdox.Hit("wayback", "archive", domain)]

        async def fake_follow(*args, **kwargs):
            return []

        with mock.patch.object(Tdox, "domain_full", side_effect=fake_domain), \
                mock.patch.object(Tdox, "wayback_domain",
                                  side_effect=fake_wayback), \
                mock.patch.object(Tdox, "follow_bio_links",
                                  side_effect=fake_follow):
            hits = await Tdox.dossier_lookup(
                None, "example.dev", "domain", Tdox.Stream())
        self.assertIn(("wayback", "example.dev"), calls)
        self.assertTrue(any(hit.source == "wayback" for hit in hits))

    async def test_trace_node_gather_exception_logged(self):
        Tdox.CFG.verbose = True

        async def boom(*args, **kwargs):
            raise RuntimeError("boom")

        err = io.StringIO()
        with mock.patch.object(Tdox, "identity_pass", side_effect=boom), \
                contextlib.redirect_stderr(err):
            hits = await Tdox.trace_node(
                None, "username", "alice", Tdox.Stream())
        self.assertEqual(hits, [])
        self.assertIn("trace_node username", err.getvalue())
        self.assertIn("boom", err.getvalue())


if __name__ == "__main__":
    unittest.main()
