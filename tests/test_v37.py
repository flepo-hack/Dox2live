"""Checks for v37: WhatsMyName, variants, clusters, evidence and alerts."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


class ConfigCase(unittest.TestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg


class VariantTests(unittest.TestCase):
    def test_generate_variants(self):
        variants = Tdox.generate_variants("alice.smith", 6)
        self.assertEqual(len(variants), 6)
        self.assertIn("alice_smith", variants)
        self.assertNotIn("alice.smith", variants)
        for variant in variants:
            self.assertRegex(variant, Tdox.USERNAME_RE)

    def test_variants_respect_limit_and_bad_input(self):
        self.assertEqual(Tdox.generate_variants("alice", 0), [])
        self.assertEqual(Tdox.generate_variants("", 5), [])
        self.assertLessEqual(len(Tdox.generate_variants("alice", 2)), 2)

    def test_variant_flags(self):
        cfg = Tdox.parse_args(["alice", "--variants", "4",
                               "--config", "/nonexistent.json"])
        self.assertEqual(cfg.variants, 4)
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--variants", "9",
                             "--config", "/nonexistent.json"])


class WmnTests(unittest.TestCase):
    def data(self):
        return {"sites": [
            {"name": "alpha", "uri_check": "https://a.test/{account}",
             "uri_pretty": "https://a.test/u/{account}", "e_code": 200,
             "e_string": "member since", "m_code": 404,
             "m_string": "not found", "known": ["alice"],
             "cat": "coding", "protection": ["cloudflare"]},
            {"name": "beta", "uri_check": "https://b.test/api",
             "post_body": '{"user":"{account}"}', "headers": {"Accept": "x"},
             "e_code": 200, "e_string": "ok", "m_code": 200,
             "m_string": "missing", "known": [], "cat": "social"},
            {"name": "broken", "uri_check": "https://c.test/{account}",
             "valid": False, "e_code": 200, "e_string": "x",
             "m_code": 404, "m_string": "n", "known": [], "cat": "misc"},
        ]}

    def test_mapping(self):
        sites = Tdox.wmn_sites_from_data(self.data())
        self.assertEqual([site["name"] for site in sites], ["alpha", "beta"])
        alpha = sites[0]
        self.assertEqual(alpha["check"], "wmn")
        self.assertEqual(alpha["probe_tpl"], "https://a.test/{u}")
        self.assertEqual(alpha["url_tpl"], "https://a.test/u/{u}")
        self.assertEqual(alpha["category"], "code")
        self.assertEqual(alpha["known"], ["alice"])
        self.assertEqual(sites[1]["method"], "POST")
        self.assertIn("{account}", sites[1]["body_tpl"])

    def test_invalid_registry(self):
        self.assertEqual(Tdox.wmn_sites_from_data(None), [])
        self.assertEqual(Tdox.wmn_sites_from_data({"sites": "nope"}), [])

    def test_verdict_match(self):
        site = Tdox.wmn_sites_from_data(self.data())[0]
        page = Tdox.Page(200, "hello member since 2020", "", "text/html")
        found, reason, confidence = Tdox.wmn_verdict(page, site)
        self.assertTrue(found)
        self.assertEqual(reason, "wmn-match")
        self.assertGreaterEqual(confidence, 40)
        self.assertLessEqual(confidence, 99)

    def test_verdict_absent(self):
        site = Tdox.wmn_sites_from_data(self.data())[0]
        page = Tdox.Page(404, "not found", "", "text/html")
        found, reason, _confidence = Tdox.wmn_verdict(page, site)
        self.assertFalse(found)
        self.assertEqual(reason, "wmn-absent")

    def test_verdict_inconclusive(self):
        site = Tdox.wmn_sites_from_data(self.data())[0]
        page = Tdox.Page(200, "a different layout", "", "text/html")
        found, reason, _confidence = Tdox.wmn_verdict(page, site)
        self.assertFalse(found)
        self.assertEqual(reason, "wmn-inconclusive")

    def test_empty_m_string_uses_status(self):
        site = {"e_code": 200, "e_string": "present", "m_code": 404,
                "m_string": ""}
        found, reason, _confidence = Tdox.wmn_verdict(
            Tdox.Page(404, "", "", "text/html"), site)
        self.assertFalse(found)
        self.assertEqual(reason, "wmn-absent")


class ClusterTests(unittest.TestCase):
    def make_case(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01 00:00:00")
        case.hits = [
            Tdox.Hit("github", "profile:code", "alice", confidence=90,
                     extra={"display_name": "Alice Doe", "avatar_hash": "abc",
                            "bio": "coffee and rust in berlin"}),
            Tdox.Hit("gitlab", "profile:code", "alice", confidence=85,
                     extra={"name": "Alice Doe", "avatar_hash": "abc",
                            "bio": "coffee and rust in berlin"}),
            Tdox.Hit("demo", "profile:other", "bob", confidence=70,
                     detail="profile exists"),
            Tdox.Hit("other", "profile:other", "carol", confidence=70,
                     detail="profile exists"),
        ]
        return case

    def test_clusters_group_shared_signals(self):
        clusters = Tdox.build_clusters(self.make_case())
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["label"], "Alice Doe")
        self.assertEqual(len(cluster["members"]), 2)
        self.assertIn("same avatar", cluster["evidence"])
        self.assertIn("same display name", cluster["evidence"])
        self.assertGreater(cluster["score"], 50)

    def test_generic_hits_do_not_cluster(self):
        case = Tdox.Case("c2", "alice", "username", "2026-01-01 00:00:00")
        case.hits = [Tdox.Hit("a", "profile", "bob", detail="profile exists"),
                     Tdox.Hit("b", "profile", "carol", detail="profile exists")]
        self.assertEqual(Tdox.build_clusters(case), [])

    def test_single_source_does_not_cluster(self):
        case = Tdox.Case("c5", "alice", "username", "2026-01-01 00:00:00")
        case.hits = [
            Tdox.Hit("github", "profile", "alice", extra={
                "display_name": "Alice Doe", "avatar_hash": "abc"}),
            Tdox.Hit("github", "enriched", "alice", extra={
                "name": "Alice Doe", "avatar_hash": "abc"}),
        ]
        self.assertEqual(Tdox.build_clusters(case), [])

    def test_cluster_db_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db = Tdox.CASE_DB
            Tdox.CASE_DB = Path(tmp) / "cases.db"
            try:
                conn = Tdox.db_init()
                case = self.make_case()
                case.clusters = Tdox.build_clusters(case)
                Tdox.save_case(conn, case)
                loaded = Tdox.load_cases(conn)
                self.assertEqual(loaded[0].clusters, case.clusters)
                conn.close()
            finally:
                Tdox.CASE_DB = old_db


class StreamTests(unittest.IsolatedAsyncioTestCase):
    async def test_hit_status_not_overwritten_by_alias_miss(self):
        stream = Tdox.Stream()
        await stream.site_done("demo", "ok")
        await stream.site_done("demo", "not-found")
        self.assertEqual(stream.site_results["demo"], "ok")
        self.assertEqual(stream.scanned, 2)


class EvidenceTests(unittest.TestCase):
    def test_evidence_fingerprint(self):
        page = Tdox.Page(200, "body", "https://x.test/alice", "text/html",
                         cached=True)
        evidence = Tdox.evidence_of(page, "ok")
        self.assertEqual(evidence["status"], 200)
        self.assertEqual(len(evidence["sha256"]), 16)
        self.assertTrue(evidence["retrieved_at"].endswith("Z"))
        self.assertTrue(evidence["cached"])

    def test_html_renders_clusters_and_evidence(self):
        case = Tdox.Case("c3", "alice", "username", "2026-01-01 00:00:00")
        case.hits = [
            Tdox.Hit("a", "profile", "alice", confidence=90,
                     extra={"evidence": {"status": 200, "sha256": "deadbeef",
                                         "retrieved_at": "2026-01-01T00:00:00Z"}}),
        ]
        case.clusters = [{"label": "Alice", "score": 70,
                          "evidence": ["same avatar"],
                          "members": [{"source": "a", "title": "alice"}]}]
        with tempfile.TemporaryDirectory() as tmp:
            text = Tdox.export_html(case, None,
                                    Path(tmp) / "r.html").read_text()
        self.assertIn("Identity clusters", text)
        self.assertIn("same avatar", text)
        self.assertIn("sha256:deadbeef", text)


class AlertTests(unittest.TestCase):
    def test_alert_payload(self):
        case = Tdox.Case("c4", "alice", "username", "2026-01-01 00:00:00")
        stream = Tdox.Stream()
        stream.diff_new = [Tdox.Hit("github", "profile", "alice")]
        stream.changes = [{"source": "github", "field": "followers",
                           "before": 1, "after": 2}]
        alert = Tdox.build_alert(case, stream)
        self.assertIn("TDOX change: alice", alert["content"])
        self.assertEqual(alert["new"][0]["source"], "github")
        self.assertEqual(alert["changed"][0]["field"], "followers")
        json.dumps(alert)

    def test_send_webhook_posts_json(self):
        class FakeResponse:
            status = 204

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with mock.patch("Tdox.urllib.request.urlopen",
                        return_value=FakeResponse()) as patched:
            ok = Tdox.send_webhook("https://example.test/hook",
                                   {"content": "hello"})
            self.assertTrue(ok)
            request = patched.call_args[0][0]
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(json.loads(request.data), {"content": "hello"})

    def test_webhook_flag_validation(self):
        cfg = Tdox.parse_args(["alice", "--webhook",
                               "https://example.test/hook",
                               "--config", "/nonexistent.json"])
        self.assertEqual(cfg.webhook, "https://example.test/hook")
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--webhook", "not a url",
                             "--config", "/nonexistent.json"])


class RegistryMergeTests(ConfigCase):
    def test_bundle_collect(self):
        sites = Tdox.collect_sites(apply_top=False)
        self.assertGreater(len(sites), 100)
        self.assertTrue(all(site.get("url_tpl") for site in sites))

    def test_registry_label(self):
        self.assertIn("bundle", Tdox.registry_label())
        Tdox.CFG.full = True
        self.assertIn("full", Tdox.registry_label())

    def test_no_wmn_flag(self):
        cfg = Tdox.parse_args(["alice", "--full", "--no-wmn",
                               "--config", "/nonexistent.json"])
        self.assertTrue(cfg.no_wmn)

    def test_audit_range(self):
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["--audit", "201",
                             "--config", "/nonexistent.json"])


if __name__ == "__main__":
    unittest.main()
