"""Checks for the core tooling: config, filtering, cache, reports, RDAP, DNS."""

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


class GlobalConfigCase(unittest.TestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg


class ConfigTests(GlobalConfigCase):
    def test_config_file_and_cli_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({
                "top": 2, "rate": 2.5, "quiet": True,
                "exclude": ["github"], "cache_ttl": 30,
            }), encoding="utf-8")
            cfg = Tdox.parse_args(["alice", "--config", str(path)])
            self.assertEqual(cfg.top, 2)
            self.assertEqual(cfg.rate, 2.5)
            self.assertTrue(cfg.quiet)
            self.assertEqual(cfg.exclude, ["github"])
            self.assertEqual(cfg.cache_ttl, 30)
            cfg2 = Tdox.parse_args(
                ["alice", "--config", str(path), "--top", "9", "--rate", "8"])
            self.assertEqual(cfg2.top, 9)
            self.assertEqual(cfg2.rate, 8.0)

    def test_env_override(self):
        import os
        old = os.environ.get("TDOX_CONCURRENCY")
        os.environ["TDOX_CONCURRENCY"] = "7"
        try:
            cfg = Tdox.parse_args(["alice", "--config", "/nonexistent.json"])
            self.assertEqual(cfg.concurrency, 7)
        finally:
            if old is None:
                os.environ.pop("TDOX_CONCURRENCY", None)
            else:
                os.environ["TDOX_CONCURRENCY"] = old

    def test_two_stdout_exports_rejected(self):
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--json", "-", "--csv", "-"])

    def test_filter_sites(self):
        Tdox.CFG = Tdox.Config(categories=["code"], include=["git"],
                               exclude=["hub"], cache_ttl=0)
        sites = [{"name": "github", "category": "code"},
                 {"name": "gitlab", "category": "code"},
                 {"name": "vk", "category": "social"}]
        self.assertEqual([s["name"] for s in Tdox.filter_sites(sites)],
                         ["gitlab"])

    def test_order_sites(self):
        sites = [{"name": "a"}, {"name": "b"}, {"name": "c"}]
        stats = {"b": {"checked": 10, "hits": 8, "last_reason": "ok"},
                 "c": {"checked": 1, "hits": 0, "last_reason": "http-403"}}
        self.assertEqual([s["name"] for s in Tdox.order_sites(sites, stats)],
                         ["b", "a", "c"])


class SiteFilterTests(GlobalConfigCase):
    def test_dedupe_sites(self):
        sites = [{"name": "a", "url_tpl": "https://x.test/{u}"},
                 {"name": "b", "url_tpl": "https://x.test/{username}"},
                 {"name": "c", "url_tpl": "https://y.test/{u}"}]
        self.assertEqual([site["name"] for site in Tdox.dedupe_sites(sites)],
                         ["a", "c"])


class DiffTests(GlobalConfigCase):
    def test_diff_hits(self):
        old = [Tdox.Hit("a", "k", "one"), Tdox.Hit("b", "k", "two")]
        new = [Tdox.Hit("b", "k", "two"), Tdox.Hit("c", "k", "three")]
        added, gone = Tdox.diff_hits(old, new)
        self.assertEqual([h.title for h in added], ["three"])
        self.assertEqual([h.title for h in gone], ["one"])

    def test_load_target_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.txt"
            path.write_text("alice\n# skip\n\nbob\nalice\n", encoding="utf-8")
            self.assertEqual(Tdox.load_target_file(str(path)), ["alice", "bob"])


class CacheTests(GlobalConfigCase):
    def test_cache_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db = Tdox.CASE_DB
            Tdox.CASE_DB = Path(tmp) / "cache.db"
            Tdox.CFG = Tdox.Config(cache_ttl=60, quiet=True)
            try:
                page = Tdox.Page(200, "body", "https://x.test/", "text/html")
                Tdox.cache_put("GET https://x.test/", page)
                got = Tdox.cache_get("GET https://x.test/", 60)
                self.assertIsNotNone(got)
                self.assertTrue(got.cached)
                self.assertEqual(got.body, "body")
                self.assertIsNone(Tdox.cache_get("GET https://x.test/", 0))
            finally:
                if Tdox._CACHE_CONN is not None:
                    Tdox._CACHE_CONN.close()
                Tdox._CACHE_CONN = None
                Tdox._CACHE_PATH = None
                Tdox.CASE_DB = old_db


class ParseTests(unittest.TestCase):
    def test_parse_dns(self):
        data = {"Answer": [
            {"type": 1, "data": "1.2.3.4"},
            {"type": 15, "data": "10 mail.example.test."},
            {"type": 16, "data": "\"v=spf1 -all\""},
        ]}
        parsed = Tdox.parse_dns(data)
        self.assertEqual(parsed["A"], ["1.2.3.4"])
        self.assertEqual(parsed["MX"], ["10 mail.example.test."])
        self.assertIn("TXT", parsed)

    def test_parse_rdap(self):
        data = {
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
            ],
            "status": ["client transfer prohibited"],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.TEST"}],
            "entities": [{
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            }],
        }
        info = Tdox.parse_rdap(data)
        self.assertEqual(info["registrar"], "Example Registrar")
        self.assertEqual(info["created"][:4], "2020")
        self.assertEqual(info["nameservers"], ["ns1.example.test"])


class ReportTests(GlobalConfigCase):
    def make_case(self) -> "Tdox.Case":
        case = Tdox.Case("abc", "alice", "username", "2026-01-01 00:00:00")
        case.hits = [Tdox.Hit("demo", "profile", "<script>alert(1)</script>",
                              detail="a | b", url="javascript:alert(1)",
                              confidence=90)]
        case.site_results = {"demo": "ok"}
        return case

    def test_html_escapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Tdox.export_html(self.make_case(), None,
                                    Path(tmp) / "r.html")
            text = path.read_text(encoding="utf-8")
            self.assertIn("&lt;script&gt;", text)
            self.assertNotIn("<script>alert(1)</script>", text)
            self.assertNotIn("javascript:alert", text)

    def test_markdown_escapes_pipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Tdox.export_markdown(self.make_case(), None,
                                        Path(tmp) / "r.md")
            text = path.read_text(encoding="utf-8")
            self.assertIn("a \\| b", text)

    def test_batch_payload_is_json(self):
        case = self.make_case()
        stream = Tdox.Stream()
        payload = Tdox.batch_payload([(case, stream)])
        text = json.dumps(payload)
        self.assertIn("alice", text)
        self.assertEqual(payload["results"][0]["site_results"],
                         {"demo": "ok"})


class ReportChangeTests(GlobalConfigCase):
    def test_change_only_rendered_in_html_and_md(self):
        case = Tdox.Case("abc", "alice", "username", "2026-01-01 00:00:00")
        case.hits = [Tdox.Hit("github", "enriched", "alice",
                              extra={"followers": 12})]
        stream = Tdox.Stream()
        stream.changes = [{"source": "github", "kind": "enriched",
                           "title": "alice", "field": "followers",
                           "before": 10, "after": 12}]
        with tempfile.TemporaryDirectory() as tmp:
            html = Tdox.export_html(case, stream,
                                    Path(tmp) / "r.html").read_text()
            md = Tdox.export_markdown(case, stream,
                                      Path(tmp) / "r.md").read_text()
        self.assertIn("Changes since last run", html)
        self.assertIn("followers", html)
        self.assertIn("Changes since last run", md)
        self.assertIn("followers", md)


class FieldChangeTests(unittest.TestCase):
    def test_field_changes(self):
        old = Tdox.Hit("github", "enriched", "alice",
                       extra={"followers": 10, "bio": "same", "name": "A"})
        new = Tdox.Hit("github", "enriched", "alice",
                       extra={"followers": 12, "bio": "same", "name": "A"})
        changes = Tdox.field_changes([old], [new])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["field"], "followers")
        self.assertEqual(changes[0]["before"], 10)
        self.assertEqual(changes[0]["after"], 12)


class PruneTests(GlobalConfigCase):
    def test_prune_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db = Tdox.CASE_DB
            Tdox.CASE_DB = Path(tmp) / "cases.db"
            try:
                conn = Tdox.db_init()
                for index in range(3):
                    case = Tdox.Case(f"c{index}", "alice", "username",
                                     f"2026-01-0{index + 1} 00:00:00")
                    case.hits = [Tdox.Hit("s", "k", f"t{index}")]
                    case.site_results = {"s": "ok"}
                    Tdox.save_case(conn, case)
                removed = Tdox.prune_cases(conn, 2)
                self.assertEqual(removed, 1)
                cases = Tdox.load_cases(conn)
                self.assertEqual([case.case_id for case in cases], ["c2", "c1"])
                count = conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
                self.assertEqual(count, 2)
                conn.close()
            finally:
                Tdox.CASE_DB = old_db

    def test_prune_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db = Tdox.CASE_DB
            Tdox.CASE_DB = Path(tmp) / "cache.db"
            try:
                page = Tdox.Page(200, "body", "https://x.test/", "text/html")
                Tdox.cache_put("GET https://x.test/", page)
                conn = Tdox._cache_conn()
                conn.execute("UPDATE http_cache SET fetched_at=?",
                             (0.0,))
                conn.commit()
                Tdox.prune_cache()
                self.assertIsNone(Tdox.cache_get("GET https://x.test/", 86400))
            finally:
                if Tdox._CACHE_CONN is not None:
                    Tdox._CACHE_CONN.close()
                Tdox._CACHE_CONN = None
                Tdox._CACHE_PATH = None
                Tdox.CASE_DB = old_db


class RegistryTests(GlobalConfigCase):
    def test_offline_registry_does_not_fetch(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cache = Tdox.MAIGRET_CACHE
            Tdox.MAIGRET_CACHE = Path(tmp) / "missing.json"
            self.addCleanup(setattr, Tdox, "MAIGRET_CACHE", old_cache)
            Tdox.CFG.offline = True

            async def run():
                return await Tdox.fetch_maigret_data(None, Tdox.Stream())

            self.assertIsNone(asyncio.run(run()))


class CommandTests(GlobalConfigCase):
    def test_list_sites_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            Tdox.CFG = Tdox.Config(list_sites=True, json_out=str(path),
                                   quiet=True, cache_ttl=0)
            self.assertEqual(Tdox.list_sites_command(), 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertGreater(len(data), 100)
            self.assertIn("name", data[0])

    def test_data_dir_flag(self):
        cfg = Tdox.parse_args(["alice", "--data-dir", "/tmp/tdox-test",
                               "--config", "/nonexistent.json"])
        self.assertEqual(cfg.data_dir, "/tmp/tdox-test")
        self.assertFalse(cfg.offline)

    def test_offline_flag(self):
        cfg = Tdox.parse_args(["alice", "--offline", "--verbose",
                               "--config", "/nonexistent.json"])
        self.assertTrue(cfg.offline)
        self.assertTrue(cfg.verbose)


if __name__ == "__main__":
    unittest.main()
