"""Checks for custom sites, update URL safety and repo hygiene (v67)."""

import asyncio
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


def update_source(version="44.0"):
    filler = "# " + ("x" * 70) + "\n"
    return (filler * 30
            + 'VERSION = "%s"\n' % version
            + 'BUILD = "2030-01-01T00:00:00Z"\n'
            + "def main(argv=None):\n    return 0\n")


def release_payload(source_url):
    return json.dumps({
        "tag_name": "v44.0", "name": "TDOX 44.0", "draft": False,
        "prerelease": False, "published_at": "2030-01-01T00:00:00Z",
        "html_url": "https://example.test/release",
        "assets": [{"name": "Tdox.py",
                    "browser_download_url": source_url}],
    })


class FakeResponse:
    def __init__(self, body):
        self.body = body if isinstance(body, bytes) else body.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            return self.body
        return self.body[:size]


class CustomSitesTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "sites.json"

    def _write(self, payload):
        text = payload if isinstance(payload, str) else json.dumps(payload)
        self.path.write_text(text, encoding="utf-8")
        return str(self.path)

    def test_valid_site_keeps_fields_and_normalizes_strings(self):
        path = self._write({"sites": [{
            "name": "  example  ",
            "url_tpl": " https://example.test/{u} ",
            "url_main": None,
            "probe_tpl": "https://example.test/__probe__",
            "check": "message",
            "presence": ["Joined", 42, "", None],
            "absence": "Not found",
            "category": None,
            "method": "post",
            "headers": {"X-Test": 7, "Empty": None},
            "payload": {"a": [1, 2], "ok": True},
        }]})
        got = Tdox.load_custom_sites(path)
        self.assertEqual(len(got), 1)
        site = got[0]
        self.assertEqual(site["name"], "example")
        self.assertEqual(site["url_tpl"], "https://example.test/{u}")
        self.assertEqual(site["url_main"], "")
        self.assertEqual(site["probe_tpl"],
                         "https://example.test/__probe__")
        self.assertEqual(site["check"], "message")
        self.assertEqual(site["presence"], ["Joined"])
        self.assertEqual(site["absence"], ["Not found"])
        self.assertEqual(site["category"], "other")
        self.assertEqual(site["method"], "POST")
        self.assertEqual(site["headers"], {"X-Test": "7"})
        self.assertEqual(site["payload"], {"a": [1, 2], "ok": True})

    def test_malformed_items_and_fields_do_not_crash(self):
        path = self._write({"sites": [
            "nope", 7, None, [],
            {"name": "", "url_tpl": "https://x.test/{u}"},
            {"name": 5, "url_tpl": "https://x.test/{u}"},
            {"name": "badtpl", "url_tpl": 5},
            {"name": "noplaceholder", "url_tpl": "https://x.test/"},
            {"name": "odd", "url_tpl": "https://x.test/{u}",
             "presence": 123, "absence": {"a": 1},
             "headers": ["X: 1"], "payload": "raw"},
            {"name": "xtpl", "url_tpl": "https://x.test/{username}"},
        ]})
        got = Tdox.load_custom_sites(path)
        self.assertEqual([s["name"] for s in got], ["odd", "xtpl"])
        odd = got[0]
        self.assertEqual(odd["presence"], [])
        self.assertEqual(odd["absence"], [])
        self.assertEqual(odd["headers"], {})
        self.assertEqual(odd["payload"], {})

    def test_top_level_shapes_and_file_errors(self):
        self.assertEqual(Tdox.load_custom_sites(
            self._write({"sites": {"name": "x"}})), [])
        self.assertEqual(Tdox.load_custom_sites(
            self._write({"sites": "text"})), [])
        got = Tdox.load_custom_sites(self._write(
            '{"sites": [{"name": "a", "url_tpl": '
            '"https://a.test/{u}"}]}'))
        self.assertEqual(got, [{
            "name": "a", "url_tpl": "https://a.test/{u}",
            "url_main": "", "probe_tpl": "", "check": "status",
            "presence": [], "absence": [], "category": "other",
            "method": "GET", "headers": {}, "payload": {},
        }])
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.assertEqual(Tdox.load_custom_sites(
                str(Path(self.tmp.name) / "missing.json")), [])
        self.assertIn("sites file ignored", err.getvalue())
        self.path.write_text("{broken", encoding="utf-8")
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.assertEqual(Tdox.load_custom_sites(str(self.path)), [])
        self.assertIn("sites file ignored", err.getvalue())

    def test_collect_sites_includes_custom_rule(self):
        path = self._write({"sites": [{
            "name": "customone", "url_tpl": "https://custom.test/{u}",
            "category": "other", "check": "status"}]})
        old = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, sites_file=path)
        try:
            names = {site["name"] for site in
                     Tdox.collect_sites(apply_top=False)}
        finally:
            Tdox.CFG = old
        self.assertIn("customone", names)


class UpdateUrlSecurityTests(unittest.TestCase):

    def test_secure_url_helper(self):
        for url in ("https://cdn.test/Tdox.py",
                    "HTTPS://cdn.test/Tdox.py",
                    "https://cdn.test:8443/Tdox.py",
                    "http://localhost:8000/Tdox.py",
                    "http://127.0.0.1:8000/Tdox.py",
                    "http://[::1]:8000/Tdox.py"):
            with self.subTest(url=url):
                self.assertTrue(Tdox._is_secure_update_url(url))
        for url in ("http://cdn.test/Tdox.py",
                    "ftp://cdn.test/Tdox.py",
                    "http://localhost.evil.test/Tdox.py",
                    "http://127.0.0.1.evil.test/x",
                    "", "https:///x", "file:///tmp/Tdox.py"):
            with self.subTest(url=url):
                self.assertFalse(Tdox._is_secure_update_url(url))

    def _release(self, body, env):
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  return_value=FakeResponse(body)):
            return Tdox.fetch_latest_release()

    def test_release_accepts_https_and_loopback_assets_only(self):
        env = {"TDOX_UPDATE_RELEASE_API":
               "https://api.test/releases/latest"}
        for url in ("https://cdn.test/Tdox.py",
                    "http://127.0.0.1:8000/Tdox.py",
                    "http://localhost/Tdox.py"):
            with self.subTest(url=url):
                got = self._release(release_payload(url), env)
                self.assertEqual(got["source_url"], url)
        for url in ("http://cdn.test/Tdox.py",
                    "http://127.0.0.1.evil.test/Tdox.py"):
            with self.subTest(url=url):
                self.assertIsNone(self._release(release_payload(url), env))

    def test_release_api_requires_https(self):
        env = {"TDOX_UPDATE_RELEASE_API":
               "http://api.test/releases/latest"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  side_effect=AssertionError("no request")):
            with self.assertRaises(ValueError) as ctx:
                Tdox.fetch_latest_release()
        self.assertIn("HTTPS", str(ctx.exception))

    def test_commit_api_requires_https(self):
        env = {"TDOX_UPDATE_API": "http://api.test/commits/main"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  side_effect=AssertionError("no request")):
            with self.assertRaises(ValueError) as ctx:
                Tdox.fetch_latest_commit()
        self.assertIn("HTTPS", str(ctx.exception))

    def test_download_rejects_plain_http_remote_url(self):
        with mock.patch.object(Tdox, "_update_open",
                               side_effect=AssertionError("no request")):
            with self.assertRaises(ValueError) as ctx:
                Tdox.download_update(
                    "abc1234", source_url="http://cdn.test/Tdox.py")
        self.assertIn("HTTPS", str(ctx.exception))
        env = {"TDOX_UPDATE_URL": "http://mirror.test/{ref}/Tdox.py"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox, "_update_open",
                                  side_effect=AssertionError("no request")):
            with self.assertRaises(ValueError):
                Tdox.download_update("abc1234")

    def test_download_accepts_loopback_http(self):
        body = update_source("44.0").encode("utf-8")
        seen = {}

        def fake_open(request, timeout):
            seen["url"] = request.full_url
            return FakeResponse(body)

        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(Tdox, "_update_open", side_effect=fake_open):
            source, version = Tdox.download_update(
                "abc1234", source_url="http://127.0.0.1:8765/Tdox.py")
        self.assertEqual(version, "44.0")
        self.assertEqual(source.encode("utf-8"), body)
        self.assertEqual(seen["url"], "http://127.0.0.1:8765/Tdox.py")


class AsyncPrimitivePortabilityTests(unittest.TestCase):

    def _clear_loop(self):
        async def noop():
            return None
        asyncio.run(noop())

    def test_stream_constructs_without_current_event_loop(self):
        self._clear_loop()
        stream = Tdox.Stream()
        stream.silent = True
        self.assertIsNone(stream._stop)
        self.assertIsNone(stream._lock)

        async def run():
            task = stream.start()
            await stream.stop()
            await task

        asyncio.run(run())
        self.assertIsNotNone(stream._stop)
        self.assertTrue(stream._stop.is_set())
        self.assertIsNone(stream._lock)

    def test_host_limiter_constructs_without_current_event_loop(self):
        self._clear_loop()
        limiter = Tdox.HostLimiter(per_host=1, rate=1.0)
        self.assertIsNone(limiter._pace)

        async def run():
            await limiter.wait("https://a.test/x")
            await limiter.wait("https://b.test/x")

        asyncio.run(run())
        self.assertIsNotNone(limiter._pace)


class RepoHygieneTests(unittest.TestCase):

    def test_tests_workflow_pins_runner_and_installs_phone_extra(self):
        text = (ROOT / ".github" / "workflows" /
                "tests.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-22.04", text)
        self.assertIn('".[dev,phone]"', text)
        self.assertIn('"3.9"', text)
        self.assertIn('"3.12"', text)
        self.assertNotIn("secrets.", text)

    def test_shell_scripts_default_to_main_fallback(self):
        for name in ("install.sh", "update.sh"):
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                self.assertNotIn("freebuff/", text)
                self.assertIn(
                    'FALLBACK_BRANCH="${TDOX_FALLBACK_BRANCH:-main}"', text)
        updater = (ROOT / "update.sh").read_text(encoding="utf-8")
        self.assertIn("has_code || die", updater)

    def test_readme_counts_match_bundle(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(len(Tdox.BUNDLED), 144)
        self.assertIn("144 bundled sites", text)
        self.assertIn("bundle (144)", text)
        self.assertIn("| bundled | 144 |", text)
        self.assertIn("TDOX 44.0 · console", text)
        self.assertNotIn("143 bundled", text)
        self.assertNotIn("TDOX 38.0 · console", text)

    def test_test_tdox_uses_future_annotations_for_python_39(self):
        text = (ROOT / "tests" / "test_tdox.py").read_text(encoding="utf-8")
        self.assertIn("from __future__ import annotations", text)


if __name__ == "__main__":
    unittest.main()
