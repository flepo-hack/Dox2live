"""Hard tests for keyless releases, self-updates and updater scripts (v62)."""

import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402

FORBIDDEN_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "x-api-key",
}

FAKE_TDOX = '''#!/usr/bin/env python3
"""Fake Tdox used by the shell updater tests."""
import sys

VERSION = "{version}"
BUILD = "2030-01-01T00:00:00Z"
TOOLKIT = "test"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv:
        print("tdox " + VERSION)
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def update_source(version="44.0", build="2030-01-01T00:00:00Z", marker=""):
    filler = "# " + ("x" * 70) + "\n"
    return (marker
            + filler * 30
            + 'VERSION = "%s"\n' % version
            + 'BUILD = "%s"\n' % build
            + "def main(argv=None):\n    return 0\n")


def release_payload(source_url, tag="v44.0", published="2030-01-01T00:00:00Z",
                    draft=False, prerelease=False, assets=None, name=None):
    if assets is None:
        assets = [{"name": "Tdox.py", "browser_download_url": source_url}]
    if name is None:
        name = "TDOX " + tag
    return json.dumps({
        "tag_name": tag,
        "name": name,
        "draft": draft,
        "prerelease": prerelease,
        "published_at": published,
        "html_url": "https://example.test/release",
        "assets": assets,
    })


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            return self.body
        return self.body[:size]


class UpdateServer:
    """Local HTTP server standing in for the GitHub release API."""

    def __init__(self):
        self.routes = {}
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append((self.path, dict(self.headers.items())))
                route = outer.routes.get(self.path)
                if route is None:
                    status, ctype, body, extra = (
                        404, "application/json",
                        b'{"message":"Not Found"}', {})
                elif len(route) == 4:
                    status, ctype, body, extra = route
                else:
                    status, ctype, body = route
                    extra = {}
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(status)
                if ctype:
                    self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for name, value in extra.items():
                    self.send_header(name, value)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.httpd.server_port

    @property
    def paths(self):
        return [path for path, _ in self.requests]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        return False


def assert_keyless_requests(test, requests):
    """No request may carry credentials or ask for a signature file."""
    for path, headers in requests:
        lower = {name.lower(): value for name, value in headers.items()}
        for name in FORBIDDEN_HEADERS:
            test.assertNotIn(name, lower, path)
        test.assertNotIn(".sig", path.lower())
        test.assertNotIn("sign", path.lower())
        test.assertTrue(
            lower.get("user-agent", "").startswith("tdox/"), path)


class ReleaseMetadataTests(unittest.TestCase):

    def _release(self, body, url="https://api.test/releases/latest"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        env = {"TDOX_UPDATE_RELEASE_API": url}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  return_value=FakeResponse(body)):
            return Tdox.fetch_latest_release()

    def _commit(self, body, url="https://api.test/commits/main"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8") \
                if not isinstance(body, str) else body.encode("utf-8")
        env = {"TDOX_UPDATE_API": url}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  return_value=FakeResponse(body)):
            return Tdox.fetch_latest_commit()

    def test_release_404_returns_none_and_500_raises(self):
        url = "https://api.test/releases/latest"
        env = {"TDOX_UPDATE_RELEASE_API": url}
        not_found = urllib.error.HTTPError(url, 404, "Not Found", None, None)
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  side_effect=not_found):
            self.assertIsNone(Tdox.fetch_latest_release())
        broken = urllib.error.HTTPError(url, 500, "Boom", None, None)
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open", side_effect=broken):
            with self.assertRaises(urllib.error.HTTPError):
                Tdox.fetch_latest_release()

    def test_release_metadata_rejects_drafts_bad_tags_and_bad_json(self):
        url = "https://cdn.test/Tdox.py"
        valid = json.loads(release_payload(url))
        bad = [
            dict(valid, draft=True),
            dict(valid, prerelease=True),
            dict(valid, tag_name="   ", name=""),
            dict(valid, assets="Tdox.py"),
        ]
        for payload in bad:
            with self.subTest(payload=payload):
                self.assertIsNone(self._release(json.dumps(payload)))
        for raw in ("[]", "null", '"text"', b"\xef\xbb\xbf{"):
            with self.subTest(raw=raw):
                if isinstance(raw, str) and raw.startswith(("[", "n", '"')):
                    self.assertIsNone(self._release(raw))
                else:
                    with self.assertRaises(ValueError):
                        self._release(raw)

    def test_release_requires_exact_tdox_py_asset_with_http_url(self):
        def payload(assets):
            return release_payload("https://cdn.test/Tdox.py", assets=assets)

        cases = [
            [],
            [{"name": "Tdox.py.sig",
              "browser_download_url": "https://cdn.test/Tdox.py.sig"}],
            [{"name": "tdox.py",
              "browser_download_url": "https://cdn.test/tdox.py"}],
            [{"name": "Tdox.py.exe",
              "browser_download_url": "https://cdn.test/Tdox.py.exe"}],
            [{"name": "Tdox.py"}],
            [None, "Tdox.py", {"name": "notes.txt",
                               "browser_download_url": "https://cdn.test/n"}],
        ]
        for assets in cases:
            with self.subTest(assets=assets):
                self.assertIsNone(self._release(payload(assets)))
        for bad_url in ("", "   ", "file:///tmp/Tdox.py", "ftp://cdn.test/x",
                        "javascript:alert(1)", "/assets/Tdox.py",
                        "data:text/plain,Tdox", "https:///nohost",
                        "http://cdn.test/Tdox.py"):
            assets = [{"name": "Tdox.py", "browser_download_url": bad_url}]
            with self.subTest(url=bad_url):
                self.assertIsNone(self._release(payload(assets)))
        mixed = [
            None,
            {"name": "Tdox.py.sig",
             "browser_download_url": "https://cdn.test/Tdox.py.sig"},
            {"name": "Tdox.py",
             "browser_download_url": "https://cdn.test/Tdox.py"},
        ]
        release = self._release(payload(mixed))
        self.assertEqual(release["source_url"], "https://cdn.test/Tdox.py")

    def test_release_truncates_tag_and_message_and_trims_url(self):
        long_tag = "v44.0-" + "a" * 80
        payload = release_payload(
            "  https://cdn.test/Tdox.py  ", tag=long_tag,
            name="First line\nSecond line")
        release = self._release(payload)
        self.assertEqual(release["sha"], long_tag[:40])
        self.assertEqual(release["message"], "First line")
        self.assertEqual(release["source_url"], "https://cdn.test/Tdox.py")
        self.assertTrue(release["release"])
        self.assertNotIn("signature_url", release)
        release = self._release(release_payload("http://cdn.test/Tdox.py"))
        self.assertIsNone(release)

    def test_release_url_uses_repo_override_and_headers(self):
        captured = []

        def fake_open(request, timeout):
            captured.append(request)
            return FakeResponse(release_payload(
                "https://cdn.test/Tdox.py").encode("utf-8"))

        env = {"TDOX_UPDATE_REPO": "acme/fork"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open", side_effect=fake_open):
            Tdox.fetch_latest_release()
        self.assertEqual(captured[0].full_url,
                         "https://api.github.com/repos/acme/fork/"
                         "releases/latest")
        headers = {k.lower(): v for k, v in captured[0].header_items()}
        self.assertEqual(headers["accept"], "application/vnd.github+json")
        self.assertEqual(headers["user-agent"], "tdox/44.0")
        captured.clear()
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(Tdox, "_update_open", side_effect=fake_open):
            Tdox.fetch_latest_release()
        self.assertEqual(captured[0].full_url,
                         "https://api.github.com/repos/flepo-hack/Dox2live/"
                         "releases/latest")

    def test_commit_validation_rules(self):
        commit = {
            "sha": "ABCDEF1234567",
            "html_url": "https://example.test/commit",
            "commit": {"message": "fix thing\nmore body",
                       "committer": {"date": "2026-05-01T00:00:00Z"}},
        }
        got = self._commit(commit)
        self.assertFalse(got["release"])
        self.assertEqual(got["sha"], "abcdef1234567")
        self.assertEqual(got["message"], "fix thing")
        self.assertEqual(got["date"], "2026-05-01T00:00:00Z")
        self.assertEqual(got["url"], "https://example.test/commit")
        self.assertNotIn("source_url", got)

        short = self._commit({"sha": "abc1234"})
        self.assertEqual(short["sha"], "abc1234")
        self.assertEqual(short["message"], "")
        self.assertEqual(short["date"], "")
        full = self._commit({"sha": "A" * 40, "commit": "not-a-dict"})
        self.assertEqual(full["sha"], "a" * 40)

        for sha in ("", "abc123", "a" * 41, "g" * 40, "abc 1234",
                    "../abc1234", "ABC-1234"):
            with self.subTest(sha=sha):
                with self.assertRaises(ValueError):
                    self._commit({"sha": sha})
        with self.assertRaises(ValueError):
            self._commit([])
        with self.assertRaises(ValueError):
            self._commit("{not json")

    def test_release_failure_falls_back_to_commit(self):
        commit = {
            "sha": "ABCDEF1234567",
            "html_url": "https://example.test/commit",
            "commit": {"message": "fallback",
                       "committer": {"date": "2030-05-01T00:00:00Z"}},
        }
        env = {
            "TDOX_UPDATE_RELEASE_API": "https://api.test/releases/latest",
            "TDOX_UPDATE_API": "https://api.test/commits/main",
        }
        for code in (404, 500):
            seen = []

            def fake_open(request, timeout, code=code):
                seen.append(request.full_url)
                if "/releases/latest" in request.full_url:
                    raise urllib.error.HTTPError(
                        request.full_url, code, "release error", None, None)
                return FakeResponse(json.dumps(commit).encode("utf-8"))

            with self.subTest(code=code):
                with mock.patch.dict(os.environ, env, clear=True), \
                        mock.patch.object(Tdox, "_update_open",
                                          side_effect=fake_open):
                    got = Tdox.fetch_latest_commit()
                self.assertEqual(seen, [
                    "https://api.test/releases/latest",
                    "https://api.test/commits/main",
                ])
                self.assertFalse(got["release"])
                self.assertEqual(got["sha"], "abcdef1234567")
                self.assertEqual(got["message"], "fallback")

    def test_valid_release_skips_the_commit_endpoint(self):
        seen = []
        commit = {"sha": "abcdef1234567"}

        def fake_open(request, timeout):
            seen.append(request.full_url)
            return FakeResponse(release_payload(
                "https://cdn.test/Tdox.py").encode("utf-8"))

        env = {
            "TDOX_UPDATE_RELEASE_API": "https://api.test/releases/latest",
            "TDOX_UPDATE_API": "https://api.test/commits/main",
        }
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open", side_effect=fake_open):
            got = Tdox.fetch_latest_commit()
        self.assertTrue(got["release"])
        self.assertEqual(seen, ["https://api.test/releases/latest"])
        self.assertNotIn("abcdef1234567", json.dumps(got))


class DownloadValidationTests(unittest.TestCase):

    def _download(self, body, sha="abc1234", source_url=None, env=None):
        if not isinstance(body, bytes):
            body = body.encode("utf-8")
        captured = []

        def fake_open(request, timeout):
            captured.append(request)
            return FakeResponse(body)

        with mock.patch.dict(os.environ, env or {}, clear=True), \
                mock.patch.object(Tdox, "_update_open", side_effect=fake_open):
            result = Tdox.download_update(sha, source_url=source_url)
        return result, captured

    def test_exact_size_limit_is_accepted(self):
        base = update_source("44.0").encode("utf-8")
        remaining = Tdox.MAX_UPDATE_BYTES - len(base)
        self.assertGreater(remaining, 3)
        exact = base + b"# " + b"x" * (remaining - 3) + b"\n"
        self.assertEqual(len(exact), Tdox.MAX_UPDATE_BYTES)
        (source, version), captured = self._download(
            exact, source_url="https://cdn.test/Tdox.py")
        self.assertEqual(version, "44.0")
        self.assertEqual(source.encode("utf-8"), exact)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].full_url, "https://cdn.test/Tdox.py")
        headers = {k.lower(): v for k, v in captured[0].header_items()}
        self.assertEqual(headers["user-agent"], "tdox/44.0")
        self.assertEqual(headers["cache-control"], "no-cache")
        self.assertNotIn("authorization", headers)

    def test_one_byte_past_the_limit_is_rejected(self):
        base = update_source("44.0").encode("utf-8")
        remaining = Tdox.MAX_UPDATE_BYTES - len(base)
        over = base + b"# " + b"x" * (remaining - 2) + b"\n"
        self.assertEqual(len(over), Tdox.MAX_UPDATE_BYTES + 1)
        with self.assertRaises(ValueError) as ctx:
            self._download(over, source_url="https://cdn.test/Tdox.py")
        self.assertIn("too large", str(ctx.exception))

    def test_download_rejects_bad_payloads(self):
        cases = [
            (b"\xff\xfe\x00" * 1000, "utf"),
            ('VERSION = "44.0"\ndef main():\n    pass\n', "small"),
            (update_source("44.0") + "\ndef broken(:\n    pass\n",
             "syntax"),
            (update_source("44.0").replace("def main(", "def other("),
             "not a tdox program"),
            (update_source("42.0"), "older"),
        ]
        for body, word in cases:
            with self.subTest(word=word):
                with self.assertRaises(ValueError) as ctx:
                    self._download(body, source_url="https://cdn.test/Tdox.py")
                self.assertIn(word, str(ctx.exception).lower())
        (source, version), captured = self._download(
            update_source("44.0"), source_url="https://cdn.test/Tdox.py")
        self.assertEqual(version, "44.0")
        self.assertEqual(len(captured), 1)

    def test_download_uses_source_url_then_environment_fallbacks(self):
        body = update_source("44.0")
        _, captured = self._download(
            body, sha="abc1234", source_url="https://cdn.test/Tdox.py")
        self.assertEqual(captured[0].full_url, "https://cdn.test/Tdox.py")
        self.assertNotIn(".sig", captured[0].full_url)

        _, captured = self._download(
            body, sha="abc1234", env={"TDOX_UPDATE_REPO": "acme/fork"})
        self.assertEqual(
            captured[0].full_url,
            "https://raw.githubusercontent.com/acme/fork/abc1234/Tdox.py")
        _, captured = self._download(
            body, sha="abc1234",
            env={"TDOX_UPDATE_URL": "https://mirror.test/{ref}/Tdox.py"})
        self.assertEqual(captured[0].full_url,
                         "https://mirror.test/abc1234/Tdox.py")
        _, captured = self._download(
            body, sha="abc1234",
            env={"TDOX_UPDATE_URL": "https://mirror.test/Tdox.py"})
        self.assertEqual(captured[0].full_url,
                         "https://mirror.test/Tdox.py")


class AtomicApplyTests(unittest.TestCase):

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

    def test_apply_preserves_mode_and_utf8_and_default_backup_dir(self):
        self.target.write_text("vanha\n", encoding="utf-8")
        os.chmod(str(self.target), 0o755)
        source = update_source("44.0", marker="# päivitys ✓\n")
        backup = Tdox.apply_update(source)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertEqual(backup.parent, Tdox.OUTDIR / "backups")
        self.assertEqual(backup.read_text(encoding="utf-8"), "vanha\n")
        self.assertFalse((self.target.parent / "Tdox.py.update.tmp").exists())

    def test_backup_names_do_not_collide_in_the_same_second(self):
        fixed = datetime.datetime(2031, 5, 6, 7, 8, 9)
        first = update_source("44.0")
        second = update_source("45.0")
        folder = Path(self.tmp.name) / "backups"
        with mock.patch.object(Tdox, "datetime") as fake_datetime:
            fake_datetime.now.return_value = fixed
            backup_one = Tdox.apply_update(first, backup_dir=folder)
            backup_two = Tdox.apply_update(second, backup_dir=folder)
        self.assertEqual(backup_one.name, "Tdox-20310506-070809.py")
        self.assertEqual(backup_two.name, "Tdox-20310506-070809-1.py")
        self.assertEqual(backup_one.read_text(encoding="utf-8"),
                         "old code\n")
        self.assertEqual(backup_two.read_text(encoding="utf-8"), first)
        self.assertEqual(self.target.read_text(encoding="utf-8"), second)

    def test_invalid_update_touches_nothing(self):
        folder = Path(self.tmp.name) / "never"
        bad_sources = [
            "tiny",
            update_source("42.0"),
            update_source("44.0") + "\ndef broken(:\n    pass\n",
            update_source("44.0").replace("def main(", "def other("),
        ]
        for source in bad_sources:
            with self.subTest(source=source[:30]):
                with self.assertRaises(ValueError):
                    Tdox.apply_update(source, backup_dir=folder)
                self.assertEqual(
                    self.target.read_text(encoding="utf-8"), "old code\n")
                self.assertFalse(folder.exists())
                self.assertFalse(
                    (self.target.parent / "Tdox.py.update.tmp").exists())

    def test_missing_target_raises_before_backup(self):
        folder = Path(self.tmp.name) / "never"
        missing = Path(self.tmp.name) / "missing.py"
        with self.assertRaises(FileNotFoundError):
            Tdox.apply_update(update_source(), target=missing,
                              backup_dir=folder)
        self.assertFalse(folder.exists())

    def test_replace_failure_keeps_target_and_cleans_tmp(self):
        folder = Path(self.tmp.name) / "backups"
        with mock.patch.object(Tdox.os, "replace",
                               side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                Tdox.apply_update(update_source(), backup_dir=folder)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        self.assertFalse((self.target.parent / "Tdox.py.update.tmp").exists())
        backups = list(folder.iterdir())
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), "old code\n")

    def test_read_updater_state_sanitizes_bad_values(self):
        Tdox.OUTDIR.mkdir(parents=True, exist_ok=True)
        state_file, _ = Tdox.updater_paths()
        state_file.write_text(json.dumps({
            "enabled": 1, "interval": "abc", "last_check": "abc",
            "last_sha": 123, "last_error": None, "backup": False,
        }), encoding="utf-8")
        state = Tdox.read_updater_state()
        self.assertTrue(state["enabled"])
        self.assertEqual(state["interval"], Tdox.UPDATER_INTERVAL)
        self.assertEqual(state["last_check"], 0.0)
        self.assertEqual(state["last_sha"], "123")
        self.assertEqual(state["last_error"], "")
        self.assertEqual(state["backup"], "")
        state_file.write_text(json.dumps({"interval": 60}), encoding="utf-8")
        self.assertEqual(Tdox.read_updater_state()["interval"], 3600.0)


class KeylessEndToEndTests(unittest.TestCase):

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

    def _env(self, base, **extra):
        env = {
            "TDOX_UPDATE_RELEASE_API": base + "/releases/latest",
            "TDOX_UPDATE_API": base + "/commits/main",
        }
        env.update(extra)
        return env

    def _routes(self, server, source):
        return {
            "/releases/latest": (
                200, "application/json",
                release_payload(server.base + "/assets/Tdox.py")),
            "/assets/Tdox.py": (200, "text/x-python", source),
        }

    def _run(self, base, check_only=False, env=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env or self._env(base),
                             clear=True), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = Tdox.self_update_command(check_only=check_only)
        return rc, out.getvalue(), err.getvalue()

    def test_release_redirect_installs_keyless_without_credentials(self):
        source = update_source("44.0")
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    200, "application/json",
                    release_payload(server.base + "/download/Tdox.py")),
                "/download/Tdox.py": (
                    302, "text/plain", b"",
                    {"Location": server.base + "/cdn/Tdox.py"}),
                "/cdn/Tdox.py": (200, "text/x-python", source),
            })
            rc, out, err = self._run(server.base)
            requests = list(server.requests)
        self.assertEqual(rc, 0, err)
        self.assertIn("updated tdox 44.0 → 44.0", out)
        self.assertIn("backup:", out)
        self.assertNotIn("sign", out.lower())
        self.assertNotIn("key", out.lower())
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertEqual(server.paths, ["/releases/latest",
                                        "/download/Tdox.py",
                                        "/cdn/Tdox.py"])
        assert_keyless_requests(self, requests)
        state = Tdox.read_updater_state()
        self.assertEqual(state["last_sha"], "v44.0")
        self.assertEqual(state["last_error"], "")
        self.assertGreater(state["last_check"], 0)
        backup = Path(state["backup"])
        self.assertEqual(backup.read_text(encoding="utf-8"), "old code\n")
        self.assertFalse(
            (self.target.parent / "Tdox.py.update.tmp").exists())

    def test_commit_fallback_installs_from_raw_url(self):
        source = update_source("44.0")
        commit = {
            "sha": "ABCDEF1234567890",
            "html_url": "https://example.test/commit",
            "commit": {"message": "Push update\nbody",
                       "committer": {"date": "2030-02-01T00:00:00Z"}},
        }
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    404, "application/json", b'{"message":"Not Found"}'),
                "/commits/main": (
                    200, "application/json", json.dumps(commit)),
                "/raw/abcdef1234567890/Tdox.py": (
                    200, "text/x-python", source),
            })
            env = self._env(
                server.base,
                TDOX_UPDATE_URL=server.base + "/raw/{ref}/Tdox.py")
            rc, out, err = self._run(server.base, env=env)
            requests = list(server.requests)
        self.assertEqual(rc, 0, err)
        self.assertIn("updated tdox 44.0 → 44.0", out)
        self.assertIn("abcdef1", out)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertEqual(Tdox.read_updater_state()["last_sha"],
                         "abcdef1234567890")
        self.assertEqual(server.paths, [
            "/releases/latest", "/commits/main",
            "/raw/abcdef1234567890/Tdox.py"])
        assert_keyless_requests(self, requests)

    def test_release_without_asset_uses_commit_and_installs(self):
        source = update_source("44.0")
        commit = {
            "sha": "deadbeef1234",
            "commit": {"message": "fix",
                       "committer": {"date": "2030-03-01T00:00:00Z"}},
        }
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    200, "application/json",
                    release_payload(server.base + "/assets/Tdox.py",
                                    assets=[])),
                "/commits/main": (
                    200, "application/json", json.dumps(commit)),
                "/raw/deadbeef1234/Tdox.py": (200, "text/x-python", source),
            })
            env = self._env(
                server.base,
                TDOX_UPDATE_URL=server.base + "/raw/{ref}/Tdox.py")
            rc, out, err = self._run(server.base, env=env)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertIn("/commits/main", server.paths)
        self.assertIn("/raw/deadbeef1234/Tdox.py", server.paths)

    def test_extra_signature_asset_is_ignored(self):
        source = update_source("44.0")
        with UpdateServer() as server:
            assets = [
                {"name": "Tdox.py.sig",
                 "browser_download_url": server.base + "/Tdox.py.sig"},
                {"name": "Tdox.py",
                 "browser_download_url": server.base + "/assets/Tdox.py"},
                {"name": "notes.txt",
                 "browser_download_url": server.base + "/notes.txt"},
            ]
            server.routes.update(self._routes(server, source))
            server.routes["/releases/latest"] = (
                200, "application/json",
                release_payload(server.base, assets=assets))
            rc, out, err = self._run(server.base)
            paths = list(server.paths)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertIn("/assets/Tdox.py", paths)
        self.assertNotIn("/Tdox.py.sig", paths)
        self.assertNotIn("/notes.txt", paths)
        self.assertNotIn("/releases/latest", [
            p for p in paths if p.endswith(".sig")])

    def test_equal_version_newer_published_date_installs(self):
        source = update_source("44.0")
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            server.routes["/releases/latest"] = (
                200, "application/json",
                release_payload(server.base + "/assets/Tdox.py",
                                tag="v44.0",
                                published="2099-01-01T00:00:00Z"))
            rc, out, err = self._run(server.base)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "v44.0")

    def test_identical_file_is_up_to_date_without_backup(self):
        source = update_source("44.0")
        self.target.write_text(source, encoding="utf-8")
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            rc, out, err = self._run(server.base)
        self.assertEqual(rc, 0, err)
        self.assertIn("up to date", out)
        self.assertNotIn("backup", out)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertFalse((Tdox.OUTDIR / "backups").exists())
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "v44.0")

    def test_offline_update_refused_without_network(self):
        old_offline = Tdox.CFG.offline
        Tdox.CFG.offline = True
        try:
            with UpdateServer() as server:
                server.routes.update(self._routes(
                    server, update_source("44.0")))
                rc, out, err = self._run(server.base)
                requests = list(server.requests)
        finally:
            Tdox.CFG.offline = old_offline
        self.assertEqual(rc, 2)
        self.assertIn("--offline", err)
        self.assertEqual(requests, [])
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")

    def test_http_errors_are_recorded_and_target_kept(self):
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    500, "application/json", b'{"message":"boom"}'),
                "/commits/main": (
                    500, "application/json", b'{"message":"boom"}'),
            })
            rc, out, err = self._run(server.base)
        self.assertEqual(rc, 1)
        self.assertIn("update check failed", err)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        state = Tdox.read_updater_state()
        self.assertTrue(state["last_error"])
        self.assertGreater(state["last_check"], 0)
        self.assertFalse((Tdox.OUTDIR / "backups").exists())

    def test_download_failure_is_recorded_and_target_kept(self):
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    200, "application/json",
                    release_payload(server.base + "/assets/Tdox.py")),
                "/assets/Tdox.py": (
                    404, "application/json", b'{"message":"Not Found"}'),
            })
            rc, out, err = self._run(server.base)
        self.assertEqual(rc, 1)
        self.assertIn("update failed", err)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        state = Tdox.read_updater_state()
        self.assertTrue(state["last_error"])
        self.assertEqual(state["last_sha"], "")
        self.assertFalse((Tdox.OUTDIR / "backups").exists())
        self.assertFalse(
            (self.target.parent / "Tdox.py.update.tmp").exists())

    def test_corrupt_state_recovers_and_saves_new_state(self):
        source = update_source("44.0")
        Tdox.OUTDIR.mkdir(parents=True, exist_ok=True)
        state_file, _ = Tdox.updater_paths()
        state_file.write_text("{broken", encoding="utf-8")
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            rc, out, err = self._run(server.base)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        saved = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["last_sha"], "v44.0")
        self.assertEqual(saved["last_error"], "")

    def test_state_write_failure_does_not_block_install(self):
        source = update_source("44.0")
        Tdox.OUTDIR.mkdir(parents=True, exist_ok=True)
        (Tdox.OUTDIR / "updater.json.tmp").mkdir()
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            rc, out, err = self._run(server.base)
        self.assertEqual(rc, 0, err)
        self.assertIn("updated tdox 44.0 → 44.0", out)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)

    def test_check_only_leaves_target_and_creates_no_backup(self):
        source = update_source("44.0")
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            rc, out, err = self._run(server.base, check_only=True)
            requests = list(server.requests)
        self.assertEqual(rc, 0, err)
        self.assertIn("update available: 44.0", out)
        self.assertIn("run: tdox --update", out)
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        self.assertFalse((Tdox.OUTDIR / "backups").exists())
        state = Tdox.read_updater_state()
        self.assertEqual(state["last_sha"], "")
        self.assertEqual(state["last_error"], "")
        self.assertGreater(state["last_check"], 0)
        self.assertIn("/assets/Tdox.py", server.paths)
        self.assertNotIn("/commits/main", server.paths)
        assert_keyless_requests(self, requests)


class AutoUpdateTests(unittest.TestCase):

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

    def _env(self, base, **extra):
        env = {
            "TDOX_UPDATE_RELEASE_API": base + "/releases/latest",
            "TDOX_UPDATE_API": base + "/commits/main",
        }
        env.update(extra)
        return env

    def _routes(self, server, source):
        return {
            "/releases/latest": (
                200, "application/json",
                release_payload(server.base + "/assets/Tdox.py")),
            "/assets/Tdox.py": (200, "text/x-python", source),
        }

    def test_auto_update_on_installs_release_immediately(self):
        source = update_source("44.0")
        out, err = io.StringIO(), io.StringIO()
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            with mock.patch.dict(os.environ, self._env(server.base),
                                 clear=True), \
                    contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = Tdox.auto_update_command("on")
            requests = list(server.requests)
        text = out.getvalue()
        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn("auto-update: on", text)
        self.assertIn("24h", text)
        self.assertIn("installs a newer update", text)
        self.assertNotIn("sign", text.lower())
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        assert_keyless_requests(self, requests)
        state = Tdox.read_updater_state()
        self.assertTrue(state["enabled"])
        self.assertEqual(state["last_sha"], "v44.0")
        self.assertEqual(state["last_error"], "")
        self.assertGreater(state["last_check"], 0)
        self.assertEqual(Path(state["backup"]).read_text(encoding="utf-8"),
                         "old code\n")

    def test_auto_update_same_sha_skips_second_download(self):
        source = update_source("44.0")
        with UpdateServer() as server:
            server.routes.update(self._routes(server, source))
            env = self._env(server.base)
            with mock.patch.dict(os.environ, env, clear=True), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                with mock.patch.object(Tdox, "maybe_auto_update"):
                    self.assertEqual(Tdox.auto_update_command("on"), 0)
                Tdox.maybe_auto_update()
            self.assertEqual(server.paths.count("/assets/Tdox.py"), 1)
            state = Tdox.read_updater_state()
            state["last_check"] = 0.0
            Tdox.write_updater_state(state)
            with mock.patch.dict(os.environ, env, clear=True), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                Tdox.maybe_auto_update()
            self.assertEqual(server.paths.count("/assets/Tdox.py"), 1)
            self.assertEqual(server.paths.count("/releases/latest"), 2)
        self.assertEqual(self.target.read_text(encoding="utf-8"), source)
        self.assertGreater(Tdox.read_updater_state()["last_check"], 0)

    def test_auto_update_skips_when_disabled_offline_env_or_not_due(self):
        with UpdateServer() as server:
            server.routes.update(self._routes(server, update_source("44.0")))
            with mock.patch.dict(os.environ, self._env(server.base),
                                 clear=True), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                Tdox.maybe_auto_update()
                Tdox.write_updater_state({"enabled": True, "last_check": 0})
                Tdox.CFG.offline = True
                Tdox.maybe_auto_update()
                Tdox.CFG.offline = False
                with mock.patch.dict(
                        os.environ, {"TDOX_NO_AUTO_UPDATE": "1"}):
                    Tdox.maybe_auto_update()
                Tdox.write_updater_state({"enabled": True,
                                          "last_check": Tdox.time.time()})
                Tdox.maybe_auto_update()
        self.assertEqual(server.requests, [])
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")

    def test_auto_update_download_error_is_recorded_not_raised(self):
        Tdox.write_updater_state({"enabled": True, "last_check": 0})
        Tdox.CFG.quiet = False
        out, err = io.StringIO(), io.StringIO()
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    200, "application/json",
                    release_payload(server.base + "/assets/Tdox.py")),
                "/assets/Tdox.py": (
                    404, "application/json", b'{"message":"Not Found"}'),
            })
            with mock.patch.dict(os.environ, self._env(server.base),
                                 clear=True), \
                    contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                Tdox.maybe_auto_update()
        self.assertEqual(out.getvalue(), "")
        self.assertIn("auto-update skipped", err.getvalue())
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        state = Tdox.read_updater_state()
        self.assertTrue(state["last_error"])
        self.assertEqual(state["last_sha"], "")
        self.assertGreater(state["last_check"], 0)

    def test_auto_update_fetch_error_is_recorded_not_raised(self):
        Tdox.write_updater_state({"enabled": True, "last_check": 0})
        with UpdateServer() as server:
            server.routes.update({
                "/releases/latest": (
                    500, "application/json", b'{"message":"boom"}'),
                "/commits/main": (
                    500, "application/json", b'{"message":"boom"}'),
            })
            with mock.patch.dict(os.environ, self._env(server.base),
                                 clear=True), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                Tdox.maybe_auto_update()
        self.assertEqual(self.target.read_text(encoding="utf-8"),
                         "old code\n")
        state = Tdox.read_updater_state()
        self.assertTrue(state["last_error"])
        self.assertGreater(state["last_check"], 0)

    def test_auto_update_command_modes_and_status(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(Tdox, "maybe_auto_update"), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            for mode in ("on", "enable", "enabled", "yes", "1", "true"):
                with self.subTest(mode=mode):
                    self.assertEqual(Tdox.auto_update_command(mode), 0)
                    self.assertTrue(Tdox.read_updater_state()["enabled"])
            for mode in ("off", "disable", "disabled", "no", "0", "false"):
                with self.subTest(mode=mode):
                    self.assertEqual(Tdox.auto_update_command(mode), 0)
                    self.assertFalse(Tdox.read_updater_state()["enabled"])
            self.assertEqual(Tdox.auto_update_command("maybe"), 2)
        self.assertIn("--auto-update takes on or off", err.getvalue())
        Tdox.write_updater_state({
            "enabled": True, "last_check": 1700000000,
            "last_sha": "abc1234", "last_error": "ValueError: boom"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = Tdox.auto_update_command("status")
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("auto-update: on", text)
        self.assertIn("last check:", text)
        self.assertIn("last sha:   abc1234", text)
        self.assertIn("last error: ValueError: boom", text)
        Tdox.write_updater_state({"enabled": False})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            Tdox.auto_update_command("status")
        self.assertIn("auto-update: off", out.getvalue())
        self.assertIn("last check: never", out.getvalue())


class StaticKeylessTests(unittest.TestCase):

    def test_release_workflow_uploads_asset_with_builtin_token_only(self):
        workflow = (ROOT / ".github" / "workflows" /
                    "release-assets.yml").read_text(encoding="utf-8")
        for needle in (
                "release:",
                "types: [published]",
                "workflow_dispatch:",
                "required: true",
                "permissions:",
                "contents: write",
                "ref: ${{ github.event.release.tag_name || inputs.tag }}",
                'gh release upload "$TAG" Tdox.py --clobber',
                "GH_TOKEN: ${{ github.token }}",
                "TAG: ${{ github.event.release.tag_name || inputs.tag }}"):
            self.assertIn(needle, workflow)
        for banned in ("pull_request", "secrets.", ".sig", "sign_update",
                       "gpg", "openssl", "ed25519", "nacl", "private"):
            self.assertNotIn(banned, workflow.lower())

    def test_workflows_are_exactly_tests_and_release_assets(self):
        names = sorted(path.name for path in
                       (ROOT / ".github" / "workflows").iterdir()
                       if path.is_file())
        self.assertEqual(names, ["release-assets.yml", "tests.yml"])
        tests_workflow = (ROOT / ".github" / "workflows" /
                          "tests.yml").read_text(encoding="utf-8")
        self.assertIn("unittest discover -s tests", tests_workflow)
        self.assertNotIn("secrets.", tests_workflow)

    def test_updater_sources_have_no_signing_code_or_material(self):
        banned = (
            "Tdox.py.sig", "UPDATE_PUBKEYS", "sign_update", "Ed25519",
            "ed25519", "nacl", "PUBKEY", "SECRET_KEY", "release.key",
            "verify_update_signature", "verify_ref", "verify_checkout",
            "verify_files", ".tdox-signing",
        )
        for name in ("Tdox.py", "update.sh", "install.sh"):
            text = (ROOT / name).read_text(encoding="utf-8")
            for word in banned:
                with self.subTest(name=name, word=word):
                    self.assertNotIn(word, text)
        self.assertFalse((ROOT / "Tdox.py.sig").exists())
        self.assertFalse((ROOT / "tools" / "sign_update.py").exists())
        self.assertFalse((ROOT / "release.key").exists())
        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn(".tdox-signing/", ignore)
        for name in ("update.sh", "install.sh"):
            result = subprocess.run(["sh", "-n", str(ROOT / name)],
                                    capture_output=True, text=True,
                                    timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)


class ShellUpdaterTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.origin = self.root / "origin"
        self.origin.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.install = self.home / "dox2live"
        self.data = self.home / ".tdox"
        self.git_env = dict(os.environ)
        self.git_env.update({
            "GIT_AUTHOR_NAME": "Tdox Tests",
            "GIT_AUTHOR_EMAIL": "tests@example.test",
            "GIT_COMMITTER_NAME": "Tdox Tests",
            "GIT_COMMITTER_EMAIL": "tests@example.test",
            "GIT_TERMINAL_PROMPT": "0",
        })
        self._write_origin("43.0")
        self.git(self.origin, "init")
        self.git(self.origin, "symbolic-ref", "HEAD", "refs/heads/main")
        self.git(self.origin, "add", "-A")
        self.git(self.origin, "commit", "-m", "initial")

    def git(self, cwd, *args):
        result = subprocess.run(
            ["git", "-C", str(cwd)] + list(args),
            capture_output=True, text=True, env=self.git_env, timeout=60)
        self.assertEqual(result.returncode, 0,
                         result.stderr or result.stdout)
        return result.stdout.strip()

    def _write_origin(self, version, note=""):
        (self.origin / "Tdox.py").write_text(
            FAKE_TDOX.format(version=version) + note, encoding="utf-8")
        (self.origin / "requirements.txt").write_text(
            "aiohttp\n", encoding="utf-8")

    def _env(self, **extra):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "TDOX_REPO": str(self.origin),
            "TDOX_DIR": str(self.install),
            "TDOX_DATA_DIR": str(self.data),
            "TDOX_SKIP_PACKAGES": "1",
            "TDOX_SKIP_DEPS": "1",
            "TDOX_NO_DOCTOR": "1",
        }
        env.update(extra)
        return env

    def _run(self, script, *args, **extra_env):
        return subprocess.run(
            ["sh", str(ROOT / script)] + list(args),
            cwd=str(self.root), env=self._env(**extra_env),
            capture_output=True, text=True, timeout=120)

    def test_update_sh_installs_checks_and_needs_no_key(self):
        self.data.mkdir(parents=True)
        (self.data / "case.txt").write_text("keep me", encoding="utf-8")
        self.assertFalse((self.home / ".tdox-signing").exists())
        first = self._run("update.sh")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("cloning into", first.stdout)
        self.assertIn("tdox 43.0", first.stdout)
        self.assertIn("cases stay in", first.stdout)
        self.assertTrue((self.install / "Tdox.py").exists())
        launcher = self.home / ".local" / "bin" / "tdox"
        self.assertTrue(launcher.exists())
        self.assertTrue(os.access(str(launcher), os.X_OK))
        version = subprocess.run(
            [str(launcher), "--version"], capture_output=True, text=True,
            env=self._env(), timeout=60)
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "tdox 43.0")
        self.assertEqual((self.data / "case.txt").read_text(encoding="utf-8"),
                         "keep me")

        second = self._run("update.sh")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("already newest:", second.stdout)
        check = self._run("update.sh", "--check")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("up to date:", check.stdout)

        helped = self._run("update.sh", "--help")
        self.assertEqual(helped.returncode, 0, helped.stderr)
        self.assertIn("TDOX_DIR", helped.stdout)
        self.assertIn("TDOX_SKIP_PACKAGES", helped.stdout)
        bogus = self._run("update.sh", "--bogus")
        self.assertNotEqual(bogus.returncode, 0)
        self.assertIn("unknown option", bogus.stderr)

        self.assertFalse((self.home / ".tdox-signing").exists())
        self.assertEqual(
            [p.name for p in self.install.glob("*.key")], [])
        self.assertEqual(
            [p.name for p in self.install.glob("*.sig")], [])

    def test_update_sh_pulls_new_commit_and_backs_up_local_edits(self):
        first = self._run("update.sh")
        self.assertEqual(first.returncode, 0, first.stderr)
        old_head = self.git(self.install, "rev-parse", "HEAD")
        old_file = (self.install / "Tdox.py").read_text(encoding="utf-8")

        self._write_origin("44.0", "\n# release 44.0\n")
        self.git(self.origin, "add", "-A")
        self.git(self.origin, "commit", "-m", "release 44.0")
        new_head = self.git(self.origin, "rev-parse", "HEAD")
        self.assertNotEqual(old_head, new_head)

        check = self._run("update.sh", "--check")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("update available:", check.stdout)
        self.assertEqual((self.install / "Tdox.py").read_text(
            encoding="utf-8"), old_file)

        with (self.install / "Tdox.py").open("a", encoding="utf-8") as handle:
            handle.write("\n# local edit kept in patch\n")
        updated = self._run("update.sh")
        self.assertEqual(updated.returncode, 0, updated.stderr)
        self.assertIn("updated:", updated.stdout)
        self.assertIn("local edits saved to", updated.stderr)
        self.assertIn("tdox 44.0", updated.stdout)
        self.assertIn('VERSION = "44.0"',
                      (self.install / "Tdox.py").read_text(encoding="utf-8"))
        self.assertNotIn("# local edit kept in patch",
                         (self.install / "Tdox.py").read_text(
                             encoding="utf-8"))
        self.assertEqual(self.git(self.install, "rev-parse", "HEAD"),
                         new_head)
        self.assertEqual(
            self.git(self.install, "status", "--porcelain",
                     "--untracked-files=no"), "")
        patches = list((self.data / "backups").glob("local-edits-*.patch"))
        self.assertEqual(len(patches), 1)
        self.assertIn("+# local edit kept in patch",
                      patches[0].read_text(encoding="utf-8"))
        launcher = self.home / ".local" / "bin" / "tdox"
        version = subprocess.run(
            [str(launcher), "--version"], capture_output=True, text=True,
            env=self._env(), timeout=60)
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "tdox 44.0")
        again = self._run("update.sh")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("already newest:", again.stdout)

    def test_update_sh_refuses_foreign_dir_and_check_without_clone(self):
        self.install.mkdir()
        (self.install / "Tdox.py").write_text("custom\n", encoding="utf-8")
        refused = self._run("update.sh")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("is not a git checkout", refused.stderr)
        self.assertEqual((self.install / "Tdox.py").read_text(
            encoding="utf-8"), "custom\n")
        fresh = self.root / "fresh-install"
        missing = self._run("update.sh", "--check", TDOX_DIR=str(fresh))
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("no checkout", missing.stderr)

    def test_install_sh_uninstall_removes_launcher_and_venv_without_key(self):
        bin_dir = self.home / ".local" / "bin"
        bin_dir.mkdir(parents=True)
        launcher = bin_dir / "tdox"
        launcher.write_text("#!/usr/bin/env sh\n", encoding="utf-8")
        venv = self.install / ".venv"
        venv.mkdir(parents=True)
        (venv / "marker").write_text("x", encoding="utf-8")
        self.data.mkdir(parents=True)
        (self.data / "cases.db").write_text("data", encoding="utf-8")
        result = self._run("install.sh", "--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("removed", result.stdout)
        self.assertFalse(launcher.exists())
        self.assertFalse(venv.exists())
        self.assertTrue((self.data / "cases.db").exists())
        self.assertIn("cases stay in", result.stdout)
        self.assertFalse((self.home / ".tdox-signing").exists())


if __name__ == "__main__":
    unittest.main()
