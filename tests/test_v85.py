"""Checks for v85: coverage report, honest skips and site-health auto-skip."""

import asyncio
import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

import Tdox


def run_capture(func, *args, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = func(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


class CoverageTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_stream_skip_keeps_first_reason(self):
        stream = Tdox.Stream()
        stream.skip("hibp-breaches", "no key")
        stream.skip("hibp-breaches", "other reason")
        stream.skip("", "ignored")
        self.assertEqual(stream.skipped, {"hibp-breaches": "no key"})

    def test_coverage_summary_counts_sites_and_skips(self):
        stream = Tdox.Stream()
        stream.total = 10
        stream.scanned = 8
        stream.reject_reasons = {"http-403": 3, "miss": 5}
        stream.skipped = {"hibp-breaches": "no key (HIBP_API_KEY not set)"}
        stream.health_skipped = ["dead-one", "dead-two"]
        summary = Tdox.coverage_summary(stream)
        self.assertEqual(summary["sites_total"], 10)
        self.assertEqual(summary["sites_checked"], 8)
        self.assertEqual(summary["sites_skipped_dead"], 2)
        self.assertEqual(summary["site_reject_reasons"],
                         {"http-403": 3, "miss": 5})
        self.assertEqual(summary["modules_skipped"],
                         {"hibp-breaches": "no key (HIBP_API_KEY not set)"})
        self.assertEqual(Tdox.coverage_summary(None), {})

    def test_render_coverage_names_blockers_and_skipped_modules(self):
        stream = Tdox.Stream()
        stream.total = 12
        stream.checked = 9
        stream.reject_reasons = {"http-403": 3, "miss": 6}
        stream.skipped = {"hibp-breaches": "no key",
                          "emailrep": "needs key"}
        stream.health_skipped = ["dead-a", "dead-b"]
        _, out, _ = run_capture(Tdox.render_coverage, stream)
        self.assertIn("COVERAGE", out)
        self.assertIn("9/12 sites checked", out)
        self.assertIn("http-403 x3", out)
        self.assertNotIn("miss x6", out)
        self.assertIn("2 dead sites skipped (health)", out)
        self.assertIn("NOT RUN", out)
        self.assertIn("hibp-breaches (no key)", out)
        self.assertIn("emailrep (needs key)", out)

    def test_render_coverage_quiet_when_nothing_to_report(self):
        stream = Tdox.Stream()
        _, out, _ = run_capture(Tdox.render_coverage, stream)
        self.assertEqual(out, "")

    def test_case_payload_adds_coverage_only_when_present(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        stream.scanned = 2
        payload = Tdox.case_payload(case, stream)
        self.assertNotIn("modules_skipped", payload["stats"])
        self.assertNotIn("sites_skipped_dead", payload["stats"])
        stream.skipped = {"hibp-breaches": "no key"}
        stream.health_skipped = ["dead-a"]
        payload = Tdox.case_payload(case, stream)
        self.assertEqual(payload["stats"]["modules_skipped"],
                         {"hibp-breaches": "no key"})
        self.assertEqual(payload["stats"]["sites_skipped_dead"], 1)

    def test_render_board_shows_coverage_from_cached_case(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice", confidence=90)]
        case.dossier = Tdox.build_identity(case)
        case.exposure = Tdox.exposure_summary(case)
        stream = Tdox.Stream()
        stream.total = 4
        stream.scanned = 3
        stream.reject_reasons = {"http-403": 1}
        stream.skipped = {"hibp-breaches": "no key"}
        case.coverage = Tdox.coverage_summary(stream)
        Tdox.CFG = Tdox.Config(quiet=False, no_banner=True, no_color=True,
                               cache_ttl=0)
        with mock.patch.object(Tdox, "clear_screen"):
            _, out, _ = run_capture(Tdox.render_board, case)
        self.assertIn("COVERAGE", out)
        self.assertIn("3/4 sites checked", out)
        self.assertIn("NOT RUN", out)
        self.assertIn("hibp-breaches (no key)", out)


class KeylessSkipTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        values = {name: None for name in (
            "hibp_api_key", "emailrep_api_key", "steam_api_key",
            "riot_api_key", "github_token")}
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, **values)
        self.env = mock.patch.dict(os.environ, {}, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        Tdox.CFG = self.old_cfg

    async def test_missing_keys_are_recorded_not_hidden(self):
        stream = Tdox.Stream()
        self.assertEqual(await Tdox.hibp_check(None, "a@b.co", stream), [])
        self.assertEqual(await Tdox.hibp_pastes(None, "a@b.co", stream), [])
        self.assertEqual(
            await Tdox.hibp_stealer_domains(None, "a@b.co", stream), [])
        self.assertEqual(await Tdox.emailrep_check(None, "a@b.co", stream), [])
        self.assertIn("hibp-breaches", stream.skipped)
        self.assertIn("hibp-pastes", stream.skipped)
        self.assertIn("hibp-stealerlogs", stream.skipped)
        self.assertIn("emailrep", stream.skipped)
        for reason in stream.skipped.values():
            self.assertIn("no key", reason)

    async def test_leaks_pass_collects_keyless_sources_and_skips_hibp(self):
        seen = []

        async def fake_xposed(session, email, stream):
            seen.append("xposedornot")
            return []

        async def fake_leakcheck(session, email, stream):
            seen.append("leakcheck")
            return []

        async def fake_hudson(session, email, stream):
            seen.append("hudsonrock")
            return []

        with mock.patch.object(Tdox, "xposedornot", new=fake_xposed), \
                mock.patch.object(Tdox, "leakcheck", new=fake_leakcheck), \
                mock.patch.object(Tdox, "hudson_rock", new=fake_hudson):
            stream = Tdox.Stream()
            hits = await Tdox.leaks_pass(None, "a@b.co", stream)
        self.assertEqual(hits, [])
        self.assertEqual(sorted(seen),
                         ["hudsonrock", "leakcheck", "xposedornot"])
        self.assertIn("hibp-breaches", stream.skipped)
        self.assertNotIn("xposedornot", stream.skipped)

    async def test_hibp_full_without_key_runs_keyless_sources(self):
        calls = []

        async def fake(source):
            async def run(session, email, stream):
                calls.append(source)
                return [Tdox.Hit(source, "exposure", email,
                                 confidence=80)]
            return run

        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "xposedornot",
                               new=await fake("xposedornot")), \
                mock.patch.object(Tdox, "leakcheck",
                                  new=await fake("leakcheck")), \
                mock.patch.object(Tdox, "hudson_rock",
                                  new=await fake("hudsonrock")):
            hits = await Tdox.hibp_full(None, "a@b.co", stream)
        self.assertEqual(sorted(calls),
                         ["hudsonrock", "leakcheck", "xposedornot"])
        self.assertEqual(len(hits), 3)
        self.assertIn("hibp-breaches", stream.skipped)

    def test_run_tool_json_includes_skipped_modules(self):
        async def fake(session, target, stream, limiter):
            stream.skip("hibp-breaches", "no key (HIBP_API_KEY not set)")
            return []

        spec = {"kinds": ("email",), "help": "test", "func": fake}
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, per_host=2,
                               rate=4.0, json_out="-", no_banner=True)
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()):
            rc, out, _ = run_capture(Tdox.run_tool, "fake", "a@b.co", "email")
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["stats"]["modules_skipped"],
                         {"hibp-breaches": "no key (HIBP_API_KEY not set)"})


class SiteHealthTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_dead_site_reason_requires_failures_and_no_hits(self):
        now = datetime(2026, 12, 20, 12, 0, 0)
        dead = {"checked": 4, "hits": 0, "last_reason": "http-403",
                "last_checked": "2026-12-19 10:00:00"}
        self.assertEqual(Tdox.dead_site_reason("site", {"site": dead}, now),
                         "http-403")
        too_few = dict(dead, checked=3)
        self.assertEqual(Tdox.dead_site_reason("site", {"site": too_few},
                                               now), "")
        has_hits = dict(dead, hits=1)
        self.assertEqual(Tdox.dead_site_reason("site", {"site": has_hits},
                                               now), "")
        miss = dict(dead, last_reason="miss")
        self.assertEqual(Tdox.dead_site_reason("site", {"site": miss}, now),
                         "")
        old = dict(dead, last_checked="2026-12-01 10:00:00")
        self.assertEqual(Tdox.dead_site_reason("site", {"site": old}, now),
                         "")
        self.assertEqual(Tdox.dead_site_reason("site", None, now), "")
        self.assertEqual(Tdox.dead_site_reason("site", {}, now), "")

    def test_dead_site_reason_covers_server_errors(self):
        now = datetime(2026, 12, 20, 12, 0, 0)
        stat = {"checked": 5, "hits": 0, "last_reason": "http-503",
                "last_checked": "2026-12-20 11:00:00"}
        self.assertEqual(Tdox.dead_site_reason("site", {"site": stat}, now),
                         "http-503")

    async def test_username_grid_skips_dead_sites_and_records_them(self):
        sites = [
            {"name": "alpha", "url_tpl": "https://a.test/{u}",
             "url_main": "", "category": "social"},
            {"name": "beta", "url_tpl": "https://b.test/{u}",
             "url_main": "", "category": "social"},
        ]
        stats = {"alpha": {"checked": 9, "hits": 0,
                           "last_reason": "http-403",
                           "last_checked": datetime.now().strftime(
                               "%Y-%m-%d %H:%M:%S")}}
        check = mock.AsyncMock(return_value=None)
        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "load_sites",
                               new=mock.AsyncMock(return_value=sites)), \
                mock.patch.object(Tdox, "check_site", new=check):
            await Tdox.username_grid(
                None, "alice", asyncio.Semaphore(2), stream, stats=stats)
        self.assertEqual(stream.total, 1)
        self.assertEqual(stream.health_skipped, ["alpha"])
        self.assertEqual([call.args[1]["name"]
                          for call in check.await_args_list], ["beta"])

    async def test_only_failed_still_checks_a_dead_site(self):
        sites = [
            {"name": "alpha", "url_tpl": "https://a.test/{u}",
             "url_main": "", "category": "social"},
            {"name": "beta", "url_tpl": "https://b.test/{u}",
             "url_main": "", "category": "social"},
        ]
        stats = {"alpha": {"checked": 9, "hits": 0,
                           "last_reason": "http-403",
                           "last_checked": datetime.now().strftime(
                               "%Y-%m-%d %H:%M:%S")}}
        check = mock.AsyncMock(return_value=None)
        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "load_sites",
                               new=mock.AsyncMock(return_value=sites)), \
                mock.patch.object(Tdox, "check_site", new=check):
            await Tdox.username_grid(
                None, "alice", asyncio.Semaphore(2), stream,
                stats=stats, only={"alpha"})
        self.assertEqual(stream.total, 1)
        self.assertEqual(stream.health_skipped, [])
        self.assertEqual([call.args[1]["name"]
                          for call in check.await_args_list], ["alpha"])


class CacheLimitTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        self.old_db = Tdox.CASE_DB
        self.tmp = tempfile.TemporaryDirectory()
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=900, no_banner=True)
        Tdox.CASE_DB = Path(self.tmp.name) / "cache.db"
        if Tdox._CACHE_CONN is not None:
            Tdox._CACHE_CONN.close()
        Tdox._CACHE_CONN = None
        Tdox._CACHE_PATH = None

    def tearDown(self):
        if Tdox._CACHE_CONN is not None:
            Tdox._CACHE_CONN.close()
        Tdox._CACHE_CONN = None
        Tdox._CACHE_PATH = None
        Tdox.CASE_DB = self.old_db
        Tdox.CFG = self.old_cfg
        self.tmp.cleanup()

    def test_large_pages_are_not_written_to_http_cache(self):
        small = Tdox.Page(200, "small body", "https://a.test/", "text/html")
        large = Tdox.Page(200, "x" * (Tdox.CACHE_STORE_MAX_BODY + 5),
                          "https://b.test/", "text/html")
        Tdox.cache_put("GET https://a.test/", small)
        Tdox.cache_put("GET https://b.test/", large)
        self.assertIsNotNone(Tdox.cache_get("GET https://a.test/", 900))
        self.assertIsNone(Tdox.cache_get("GET https://b.test/", 900))
        conn = Tdox._cache_conn()
        rows = conn.execute("SELECT COUNT(*) FROM http_cache").fetchone()[0]
        self.assertEqual(rows, 1)

    def test_prune_cache_drops_old_rows_and_oversized_rows(self):
        Tdox.cache_put("fresh", Tdox.Page(200, "fresh body"))
        conn = Tdox._cache_conn()
        import time as _time
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO http_cache "
                "(key, status, body, final_url, content_type, fetched_at) "
                "VALUES (?,?,?,?,?,?)",
                ("old", 200, "old", "", "text/html", _time.time() - 7200))
            conn.execute(
                "INSERT OR REPLACE INTO http_cache "
                "(key, status, body, final_url, content_type, fetched_at) "
                "VALUES (?,?,?,?,?,?)",
                ("huge", 200, "y" * (Tdox.CACHE_STORE_MAX_BODY + 1), "",
                 "text/html", _time.time()))
        removed = Tdox.prune_cache(max_age=3600)
        self.assertEqual(removed, 2)
        self.assertIsNotNone(Tdox.cache_get("fresh", 900))
        self.assertIsNone(Tdox.cache_get("old", 10 ** 9))
        self.assertIsNone(Tdox.cache_get("huge", 10 ** 9))

    def test_prune_cache_keeps_day_compatible_default(self):
        Tdox.cache_put("fresh", Tdox.Page(200, "fresh body"))
        removed = Tdox.prune_cache(days=7)
        self.assertEqual(removed, 0)
        self.assertIsNotNone(Tdox.cache_get("fresh", 900))


if __name__ == "__main__":
    unittest.main()
