"""Checks for v86: infrastructure card, DB maintenance, replay and --all."""

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import Tdox


def run_capture(func, *args, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = func(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


class InfraCardTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, no_color=True,
                               cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def _ip_case(self):
        case = Tdox.Case("c-ip", "8.8.8.8", "ip", "2026-12-20")
        case.hits = [
            Tdox.Hit("rdap-ip", "ip", "8.8.8.8", confidence=90,
                     extra={"network": "GOGL", "handle": "NET-8-8-8-0-1",
                            "range": "8.8.8.0-8.8.8.255",
                            "country": "US", "abuse": ["abuse@example.net"]}),
            Tdox.Hit("geo-consensus", "ip", "8.8.8.8", confidence=85,
                     extra={"location": "Mountain View, United States",
                            "country": "United States", "ip_estimate": True}),
            Tdox.Hit("shodan", "ip", "8.8.8.8", confidence=85,
                     extra={"ports": [53, 443],
                            "hostnames": ["dns.google"]}),
            Tdox.Hit("dns", "ptr", "8.8.8.8", confidence=80,
                     extra={"ptr": ["dns.google"]}),
            # A page that merely shares the address must not become a person.
            Tdox.Hit("instagram", "profile", "Google for Developers",
                     confidence=64, detail="profile exists",
                     extra={"name": "Google for Developers",
                            "bio": "Discover developer resources",
                            "links": ["https://instagram.com/googlefordevs"]}),
            # A linked neighbour IP must not leak into this card.
            Tdox.Hit("rdap-ip", "ip", "151.101.0.67", confidence=88,
                     extra={"network": "SKYCA-3",
                            "range": "151.101.0.0-151.101.255.255"}),
        ]
        return case

    def test_ip_infra_card_lists_network_facts_only(self):
        case = self._ip_case()
        dossier = Tdox.build_identity(case)
        infra = dossier["infra"]
        self.assertEqual(infra["type"], "ip")
        rows = {(row["label"], row["value"]): row["source"]
                for row in infra["rows"]}
        self.assertEqual(rows[("network", "GOGL")], "rdap-ip")
        self.assertEqual(rows[("range", "8.8.8.0-8.8.8.255")], "rdap-ip")
        self.assertEqual(rows[("geo", "Mountain View, United States")],
                         "geo-consensus")
        self.assertEqual(rows[("ports", "53, 443")], "shodan")
        self.assertEqual(rows[("ptr", "dns.google")], "dns")
        values = {row["value"] for row in infra["rows"]}
        self.assertNotIn("SKYCA-3", values)
        self.assertNotIn("Google for Developers", values)
        self.assertEqual(dossier["names"], [])
        self.assertEqual(dossier["links"], [])

    def test_domain_infra_card_lists_registration_and_dns(self):
        case = Tdox.Case("c-dom", "example.com", "domain", "2026-12-20")
        case.hits = [
            Tdox.Hit("rdap", "domain", "example.com", confidence=90,
                     extra={"registrar": "Example Registrar",
                            "created": "1995-08-14T04:00:00Z",
                            "expires": "2026-08-13T04:00:00Z",
                            "nameservers": ["a.iana-servers.net",
                                            "b.iana-servers.net"]}),
            Tdox.Hit("dns", "domain", "example.com", confidence=90,
                     extra={"A": ["93.184.216.34"],
                            "MX": ["mail.example.com"],
                            "NS": ["a.iana-servers.net"]}),
        ]
        dossier = Tdox.build_identity(case)
        labels = {row["label"]: row["value"]
                  for row in dossier["infra"]["rows"]}
        self.assertEqual(labels["registrar"], "Example Registrar")
        self.assertEqual(labels["ip"], "93.184.216.34")
        self.assertEqual(labels["mx"], "mail.example.com")

    def test_username_card_has_no_infra_block(self):
        case = Tdox.Case("c-u", "alice", "username", "2026-12-20")
        case.hits = [Tdox.Hit("github", "profile", "alice", confidence=90,
                              extra={"name": "Alice Example"})]
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["infra"], {})

    def test_render_dossier_shows_infra_instead_of_profile_leads(self):
        case = self._ip_case()
        case.dossier = Tdox.build_identity(case)
        Tdox.CFG = Tdox.Config(quiet=False, no_banner=True, no_color=True,
                               cache_ttl=0)
        with mock.patch.object(Tdox, "clear_screen"):
            _, out, _ = run_capture(Tdox.render_dossier, case)
        self.assertIn("INFRA", out)
        self.assertIn("not a person", out)
        self.assertIn("GOGL", out)
        self.assertIn("Mountain View, United States", out)
        self.assertNotIn("Google for Developers", out)

    def test_infra_rows_respect_all_flag(self):
        case = Tdox.Case("c-big", "example.org", "domain", "2026-12-20")
        hits = []
        for index in range(30):
            hits.append(Tdox.Hit(
                "dns", "domain", "example.org", confidence=80,
                extra={"TXT": [f"v=spf{index}"]}))
        case.hits = [Tdox.Hit("dns", "domain", "example.org", confidence=90,
                              extra={"A": [f"10.0.0.{i}" for i in range(30)]})]
        case.hits.extend(hits)
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)
        dossier = Tdox.build_identity(case)
        self.assertEqual(len(dossier["infra"]["rows"]), 24)
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               all_hits=True)
        dossier = Tdox.build_identity(case)
        self.assertGreater(len(dossier["infra"]["rows"]), 24)


class DatabaseMaintenanceTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        self.old_db = Tdox.CASE_DB
        self.tmp = tempfile.TemporaryDirectory()
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=3600, keep_cases=1,
                               no_banner=True)
        Tdox.CASE_DB = Path(self.tmp.name) / "cases.db"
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

    def _seed(self):
        conn = Tdox.db_init()
        for index, created in enumerate(("2026-01-01 00:00:00",
                                         "2026-01-02 00:00:00")):
            case = Tdox.Case(f"c{index}", "alice", "username", created)
            case.hits = [Tdox.Hit("github", "profile", "alice",
                                  confidence=90)]
            Tdox.save_case(conn, case)
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO http_cache "
                "(key, status, body, final_url, content_type, fetched_at) "
                "VALUES (?,?,?,?,?,?)",
                ("big", 200, "z" * (Tdox.CACHE_STORE_MAX_BODY + 100), "",
                 "text/html", 0.0))
        return conn

    def test_db_stats_reports_tables_and_sizes(self):
        conn = self._seed()
        try:
            stats = Tdox.db_stats(conn)
        finally:
            conn.close()
        self.assertEqual(stats["tables"]["cases"]["rows"], 2)
        self.assertEqual(stats["tables"]["hits"]["rows"], 2)
        self.assertEqual(stats["tables"]["http_cache"]["rows"], 1)
        self.assertGreater(stats["size_bytes"], 0)
        self.assertGreater(stats["tables"]["http_cache"]["bytes"], 0)

    def test_compact_db_prunes_old_cases_and_big_cache_rows(self):
        self._seed()
        before = Tdox.CASE_DB.stat().st_size
        stats = Tdox.compact_db()
        self.assertGreaterEqual(stats["removed_cache_rows"], 1)
        self.assertEqual(stats["removed_cases"], 1)
        self.assertEqual(stats["tables"]["cases"]["rows"], 1)
        self.assertEqual(stats["tables"]["http_cache"]["rows"], 0)
        self.assertLessEqual(stats["size_bytes"], before)
        conn = Tdox.db_init()
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0], 1)
        finally:
            conn.close()

    def test_db_stats_and_compact_commands(self):
        self._seed()
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, keep_cases=1)
        rc, out, _ = run_capture(Tdox.db_stats_command)
        self.assertEqual(rc, 0)
        self.assertIn("CASE DATABASE", out)
        self.assertIn("http_cache", out)
        rc, out, _ = run_capture(Tdox.compact_db_command)
        self.assertEqual(rc, 0)
        self.assertIn("removed", out)

        path = Path(self.tmp.name) / "stats.json"
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, json_out=str(path))
        rc, _, _ = run_capture(Tdox.db_stats_command)
        self.assertEqual(rc, 0)
        self.assertIn("tables", json.loads(path.read_text(encoding="utf-8")))

    def test_replay_renders_saved_case_without_network(self):
        self._seed()
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, no_color=True)
        with mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_export_single") as export:
            rc, _, _ = run_capture(Tdox.replay_command, "c0")
        self.assertEqual(rc, 0)
        board.assert_called_once()
        self.assertEqual(board.call_args[0][0].case_id, "c0")
        export.assert_called_once()

    def test_replay_accepts_unique_prefix_and_rejects_unknown(self):
        self._seed()
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, no_color=True)
        with mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_export_single"):
            rc, _, err = run_capture(Tdox.replay_command, "c1")
        self.assertEqual(rc, 0)
        self.assertEqual(board.call_args[0][0].case_id, "c1")
        with mock.patch.object(Tdox, "render_board"):
            rc, _, err = run_capture(Tdox.replay_command, "missing")
        self.assertEqual(rc, 2)
        self.assertIn("no saved case", err)


class AllHitsAndCliTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, no_banner=True, no_color=True,
                               cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def _case(self, count=20):
        case = Tdox.Case("c-many", "alice", "username", "2026-12-20")
        case.hits = [Tdox.Hit("github", "profile", f"lead {index}",
                              confidence=90) for index in range(count)]
        case.dossier = Tdox.build_identity(case)
        case.exposure = Tdox.exposure_summary(case)
        return case

    def test_board_caps_hits_per_source_unless_all(self):
        case = self._case(20)
        Tdox.CFG = Tdox.Config(quiet=False, no_banner=True, no_color=True,
                               cache_ttl=0)
        with mock.patch.object(Tdox, "clear_screen"):
            _, out, _ = run_capture(Tdox.render_board, case)
        self.assertEqual(out.count("profile        lead"), 15)
        Tdox.CFG = Tdox.Config(quiet=False, no_banner=True, no_color=True,
                               cache_ttl=0, all_hits=True)
        with mock.patch.object(Tdox, "clear_screen"):
            _, out, _ = run_capture(Tdox.render_board, case)
        self.assertEqual(out.count("profile        lead"), 20)

    def test_cli_parses_new_flags(self):
        cfg = Tdox.parse_args(["alice", "--all"])
        self.assertTrue(cfg.all_hits)
        cfg = Tdox.parse_args(["--replay", "abc123"])
        self.assertEqual(cfg.replay, "abc123")
        cfg = Tdox.parse_args(["--db-stats"])
        self.assertTrue(cfg.db_stats)
        cfg = Tdox.parse_args(["--compact-db"])
        self.assertTrue(cfg.compact_db)
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--replay", "abc"])
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["--replay", "abc", "--tool", "github"])

    def test_defaults_cover_new_fields(self):
        fields = set(Tdox.Config.__dataclass_fields__) - {"target"}
        self.assertEqual(set(Tdox._defaults()), fields)


if __name__ == "__main__":
    unittest.main()
