"""Hard tests for persistence, reports, exports, graphs, tools and CLI (v66)."""

import contextlib
import csv
import io
import json
import os
import re
import signal
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


class FakeHTTPResponse:
    def __init__(self, status=200):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class PersistenceTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CASE_DB, Tdox.OUTDIR, Tdox.CFG,
                    Tdox._CACHE_CONN, Tdox._CACHE_PATH)
        Tdox.CASE_DB = self.dir / "cases.db"
        Tdox.OUTDIR = self.dir
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        Tdox._CACHE_CONN = None
        Tdox._CACHE_PATH = None
        self.conn = Tdox.db_init()

    def tearDown(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass
        if Tdox._CACHE_CONN is not None:
            try:
                Tdox._CACHE_CONN.close()
            except sqlite3.Error:
                pass
        (Tdox.CASE_DB, Tdox.OUTDIR, Tdox.CFG,
         Tdox._CACHE_CONN, Tdox._CACHE_PATH) = self.old
        self.tmp.cleanup()

    def test_db_init_creates_private_file_and_parent(self):
        path = self.dir / "nested" / "private.db"
        conn = Tdox.db_init(path)
        try:
            self.assertTrue(path.exists())
            self.assertTrue(path.parent.is_dir())
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0], 0)
        finally:
            conn.close()

    def test_db_init_migrates_old_schema_and_keeps_rows(self):
        path = self.dir / "old.db"
        old = sqlite3.connect(str(path))
        old.execute(
            "CREATE TABLE cases (case_id TEXT PRIMARY KEY, target TEXT, "
            "target_type TEXT, created TEXT, notes TEXT, pins TEXT, "
            "entities TEXT, graph TEXT)")
        old.execute(
            "CREATE TABLE hits (case_id TEXT, source TEXT, kind TEXT, "
            "title TEXT, detail TEXT, url TEXT, confidence INTEGER, "
            "extra TEXT)")
        old.execute(
            "INSERT INTO cases VALUES (?,?,?,?,?,?,?,?)",
            ("old1", "alice", "username", "2025-01-01 00:00:00",
             "old note", "[]", "{}", "{}"))
        old.execute(
            "INSERT INTO hits VALUES (?,?,?,?,?,?,?,?)",
            ("old1", "github", "profile", "alice", "", "", 90, "{}"))
        old.commit()
        old.close()
        conn = Tdox.db_init(path)
        try:
            case_cols = [row[1] for row in
                         conn.execute("PRAGMA table_info(cases)")]
            for column in ("clusters", "dossier", "exposure", "trace"):
                self.assertIn(column, case_cols)
            hit_cols = [row[1] for row in
                        conn.execute("PRAGMA table_info(hits)")]
            self.assertIn("via", hit_cols)
            self.assertIn("scope", hit_cols)
            cases = Tdox.load_cases(conn)
            self.assertEqual(len(cases), 1)
            self.assertEqual(cases[0].case_id, "old1")
            self.assertEqual(cases[0].notes, "old note")
            self.assertEqual(cases[0].hits[0].source, "github")
            self.assertEqual(cases[0].hits[0].via, "")
            self.assertEqual(cases[0].hits[0].scope, "")
            # The migrated database accepts new writes.
            fresh = Tdox.Case("new1", "bob", "username", "2026-01-01")
            Tdox.save_case(conn, fresh)
            self.assertEqual(len(Tdox.load_cases(conn)), 2)
        finally:
            conn.close()

    def test_save_case_roundtrip_and_upsert_replaces_hits_and_results(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01 00:00:00")
        case.notes = "muistiinpano ✓"
        case.pins = [0]
        case.entities = {"email:a@site.dev": Tdox.Entity(
            "email", "a@site.dev", "2026-01-01", ["github"])}
        case.graph = {"username:alice": ["hit:github:alice"]}
        case.clusters = [{"label": "Alice", "score": 70}]
        case.dossier = {"found": True, "confidence": 80}
        case.exposure = {"found": True, "records": 2}
        case.trace = [{"kind": "username", "value": "alice"}]
        case.site_results = {"github": "ok", "demo": "timeout"}
        case.hits = [
            Tdox.Hit("github", "profile", "alice", detail="d1", url="u1",
                     confidence=90, extra={"name": "Alice", "n": 2},
                     via="seed", scope="target"),
            Tdox.Hit("demo", "profile", "alice", confidence=50),
        ]
        Tdox.save_case(self.conn, case)
        loaded = Tdox.load_cases(self.conn)
        self.assertEqual(len(loaded), 1)
        got = loaded[0]
        self.assertEqual(got.notes, case.notes)
        self.assertEqual(got.pins, [0])
        self.assertEqual(got.entities, case.entities)
        self.assertEqual(got.graph, case.graph)
        self.assertEqual(got.clusters, case.clusters)
        self.assertEqual(got.dossier, case.dossier)
        self.assertEqual(got.exposure, case.exposure)
        self.assertEqual(got.trace, case.trace)
        self.assertEqual(got.site_results, case.site_results)
        self.assertEqual(len(got.hits), 2)
        self.assertEqual(got.hits[0].extra, {"name": "Alice", "n": 2})
        self.assertEqual(got.hits[0].via, "seed")
        self.assertEqual(got.hits[0].scope, "target")

        case.notes = "changed"
        case.site_results = {"other": "ok"}
        case.hits = [Tdox.Hit("other", "profile", "alice", confidence=70)]
        Tdox.save_case(self.conn, case)
        loaded = Tdox.load_cases(self.conn)
        self.assertEqual(len(loaded), 1)
        got = loaded[0]
        self.assertEqual(got.notes, "changed")
        self.assertEqual(got.site_results, {"other": "ok"})
        self.assertEqual([hit.source for hit in got.hits], ["other"])
        raw_hits = self.conn.execute(
            "SELECT COUNT(*) FROM hits WHERE case_id='c1'").fetchone()[0]
        self.assertEqual(raw_hits, 1)

        second = Tdox.Case("c2", "alice", "username",
                           "2026-01-02 00:00:00")
        Tdox.save_case(self.conn, second)
        ids = [item.case_id for item in Tdox.load_cases(self.conn)]
        self.assertEqual(ids, ["c2", "c1"])

    def test_save_case_sanitizes_non_serializable_extras(self):
        class Thing:
            def __str__(self):
                return "THING"

        extra = {
            "text": "ok", "number": 3, "flag": True, "none": None,
            "items": [1, "a", {"k": "v"}], "thing": Thing(),
            "set": {1, 2}, "bytes": b"ab", "nested": {"bad": {1}},
        }
        safe = Tdox._safe_extra(extra)
        self.assertEqual(safe["thing"], "THING")
        self.assertEqual(safe["items"], [1, "a", {"k": "v"}])
        self.assertIsInstance(safe["set"], str)
        self.assertIsInstance(safe["bytes"], str)
        self.assertIsInstance(safe["nested"], str)
        self.assertEqual(safe["number"], 3)
        self.assertTrue(safe["flag"])
        self.assertIsNone(safe["none"])
        self.assertEqual(Tdox._safe_extra(None), {})
        self.assertEqual(Tdox._safe_extra({}), {})

        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice", extra=extra)]
        Tdox.save_case(self.conn, case)
        loaded = Tdox.load_cases(self.conn)[0].hits[0]
        self.assertEqual(loaded.extra, safe)

    def test_load_cases_tolerates_corrupt_json_and_bad_entities(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice", extra={"a": 1})]
        Tdox.save_case(self.conn, case)
        self.conn.execute(
            "UPDATE cases SET pins='{oops', entities=?, graph='not json', "
            "clusters='[broken', dossier='{', exposure='oops', trace='bad' "
            "WHERE case_id='c1'",
            (json.dumps({"ok": {"type": "email", "value": "a@site.dev"},
                         "bad": {"nope": 1}}),))
        self.conn.execute(
            "UPDATE hits SET extra='oops' WHERE case_id='c1'")
        self.conn.commit()
        loaded = Tdox.load_cases(self.conn)
        self.assertEqual(len(loaded), 1)
        got = loaded[0]
        self.assertEqual(got.pins, [])
        self.assertEqual(got.graph, {})
        self.assertEqual(got.clusters, [])
        self.assertEqual(got.dossier, {})
        self.assertEqual(got.exposure, {})
        self.assertEqual(got.trace, [])
        self.assertEqual(list(got.entities), ["ok"])
        self.assertEqual(got.entities["ok"],
                         Tdox.Entity("email", "a@site.dev"))
        self.assertEqual(got.hits[0].extra, {})

    def test_load_cases_and_helpers_are_safe_on_missing_tables(self):
        memory = sqlite3.connect(":memory:")
        try:
            self.assertEqual(Tdox.load_cases(memory), [])
            self.assertEqual(Tdox.db_overview(memory),
                             {"cases": 0, "targets": 0, "hits": 0})
            self.assertEqual(Tdox.recent_cases(memory), [])
            self.assertEqual(Tdox.prune_cases(memory, 2), 0)
            self.assertEqual(Tdox.load_site_stats(memory), {})
        finally:
            memory.close()
        closed = sqlite3.connect(":memory:")
        closed.close()
        self.assertEqual(Tdox.db_overview(closed),
                         {"cases": 0, "targets": 0, "hits": 0})
        self.assertEqual(Tdox.recent_cases(closed), [])
        self.assertEqual(Tdox.prune_cases(closed, 2), 0)

    def test_persist_case_merges_results_updates_stats_and_prunes(self):
        Tdox.CFG.keep_cases = 1
        page = Tdox.Page(200, "body", "https://site.test/", "text/html")
        Tdox.cache_put("GET https://old.test/", page)
        Tdox._cache_conn().execute(
            "UPDATE http_cache SET fetched_at=0 WHERE key=?",
            ("GET https://old.test/",))
        Tdox._cache_conn().commit()

        first = Tdox.Case("c1", "alice", "username",
                          "2026-01-01 00:00:00")
        first.hits = [Tdox.Hit("github", "profile", "alice")]
        stream_one = Tdox.Stream()
        stream_one.site_results = {"site": "ok", "other": "timeout"}
        Tdox.persist_case(self.conn, first, stream_one)
        self.assertEqual(first.site_results,
                         {"site": "ok", "other": "timeout"})
        self.assertIsNone(
            Tdox.cache_get("GET https://old.test/", 86400))

        second = Tdox.Case("c2", "alice", "username",
                           "2026-01-02 00:00:00")
        second.hits = [Tdox.Hit("gitlab", "profile", "alice")]
        stream_two = Tdox.Stream()
        stream_two.site_results = {"site": "ok"}
        Tdox.persist_case(self.conn, second, stream_two)

        cases = Tdox.load_cases(self.conn)
        self.assertEqual([case.case_id for case in cases], ["c2"])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0], 1)
        stats = Tdox.load_site_stats(self.conn)
        self.assertEqual(stats["site"]["checked"], 2)
        self.assertEqual(stats["site"]["hits"], 2)
        self.assertEqual(stats["site"]["last_reason"], "ok")
        self.assertTrue(stats["site"]["last_checked"])
        self.assertEqual(stats["other"]["checked"], 1)
        self.assertEqual(stats["other"]["hits"], 0)
        self.assertEqual(stats["other"]["last_reason"], "timeout")

    def test_load_last_case_and_failed_sites(self):
        self.assertIsNone(Tdox.load_last_case(self.conn, "alice"))
        self.assertIsNone(Tdox.load_failed_sites(self.conn, "alice"))
        older = Tdox.Case("older", "alice", "username", "2026-01-01")
        older.site_results = {"site": "ok", "blocked": "http-403",
                              "slow": "timeout"}
        Tdox.save_case(self.conn, older)
        newest = Tdox.Case("newest", "alice", "username", "2026-01-02")
        newest.site_results = {"site": "ok"}
        Tdox.save_case(self.conn, newest)
        self.assertEqual(Tdox.load_last_case(self.conn, "alice").case_id,
                         "newest")
        self.assertEqual(Tdox.load_failed_sites(self.conn, "alice"), set())
        self.assertEqual(Tdox.load_failed_sites(self.conn, "bob"), None)
        Tdox.save_case(self.conn, Tdox.Case(
            "bob1", "bob", "username", "2026-01-01"))
        self.assertIsNone(Tdox.load_failed_sites(self.conn, "bob"))
        bad = Tdox.Case("bob2", "bob", "username", "2026-01-02")
        bad.site_results = {"blocked": "http-403", "site": "ok"}
        Tdox.save_case(self.conn, bad)
        self.assertEqual(Tdox.load_failed_sites(self.conn, "bob"),
                         {"blocked"})


class CacheTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CASE_DB, Tdox.CFG, Tdox._CACHE_CONN,
                    Tdox._CACHE_PATH)
        Tdox.CASE_DB = self.dir / "cache.db"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        Tdox._CACHE_CONN = None
        Tdox._CACHE_PATH = None

    def tearDown(self):
        if Tdox._CACHE_CONN is not None:
            try:
                Tdox._CACHE_CONN.close()
            except sqlite3.Error:
                pass
        Tdox.CASE_DB, Tdox.CFG, Tdox._CACHE_CONN, Tdox._CACHE_PATH = self.old
        self.tmp.cleanup()

    def test_cache_put_rules_and_cache_get_fields(self):
        Tdox.cache_put("", Tdox.Page(200, "x"))
        Tdox.cache_put("k500", Tdox.Page(500, "x"))
        Tdox.cache_put("k301", Tdox.Page(301, "x"))
        Tdox.cache_put("kempty", Tdox.Page(200, ""))
        Tdox.cache_put("kbig", Tdox.Page(200, "x" * (Tdox.MAX_BODY + 1)))
        for key in ("k500", "k301", "kempty", "kbig"):
            self.assertIsNone(Tdox.cache_get(key, 900), key)
        page = Tdox.Page(200, "hello", "https://site.test/a", "text/html")
        Tdox.cache_put("good", page)
        got = Tdox.cache_get("good", 900)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, "hello")
        self.assertEqual(got.final_url, "https://site.test/a")
        self.assertEqual(got.content_type, "text/html")
        self.assertTrue(got.cached)
        self.assertEqual(got.error, "")
        Tdox.cache_put("missing", Tdox.Page(404, "", "https://site.test/m",
                                            "text/plain"))
        got = Tdox.cache_get("missing", 900)
        self.assertEqual(got.status, 404)
        self.assertEqual(got.body, "")
        self.assertEqual(Tdox.cache_get("good", 0), None)
        self.assertEqual(Tdox.cache_get("good", -5), None)
        Tdox.CFG.refresh = True
        self.assertEqual(Tdox.cache_get("good", 900), None)

    def test_cache_ttl_boundary_and_prune(self):
        with mock.patch.object(Tdox.time, "time", return_value=1000.0):
            Tdox.cache_put("key", Tdox.Page(200, "body"))
        with mock.patch.object(Tdox.time, "time", return_value=1010.0):
            self.assertIsNotNone(Tdox.cache_get("key", 10))
        with mock.patch.object(Tdox.time, "time", return_value=1010.01):
            self.assertIsNone(Tdox.cache_get("key", 10))

        with mock.patch.object(Tdox.time, "time", return_value=1000.0):
            Tdox.cache_put("old", Tdox.Page(200, "old"))
        with mock.patch.object(Tdox.time, "time", return_value=700000.0):
            Tdox.cache_put("fresh", Tdox.Page(200, "fresh"))
            Tdox.prune_cache(days=7)
        with mock.patch.object(Tdox.time, "time",
                               return_value=700001.0):
            self.assertIsNone(Tdox.cache_get("old", 10 ** 9))
            self.assertIsNotNone(Tdox.cache_get("fresh", 10 ** 9))
            Tdox.prune_cache(days=0)
            self.assertIsNone(Tdox.cache_get("fresh", 10 ** 9))

    def test_cache_conn_reopens_when_db_path_changes(self):
        Tdox.cache_put("one", Tdox.Page(200, "one"))
        first = Tdox._cache_conn()
        second_path = self.dir / "second.db"
        Tdox.CASE_DB = second_path
        Tdox.cache_put("two", Tdox.Page(200, "two"))
        second = Tdox._cache_conn()
        self.assertIsNot(second, first)
        self.assertTrue(second_path.exists())
        self.assertEqual(Tdox.cache_get("two", 900).body, "two")
        self.assertIsNone(Tdox.cache_get("one", 900))
        with self.assertRaises(sqlite3.ProgrammingError):
            first.execute("SELECT 1")
        corrupt = self.dir / "corrupt.db"
        corrupt.write_text("this is not sqlite", encoding="utf-8")
        Tdox.CASE_DB = corrupt
        Tdox._CACHE_CONN = None
        Tdox._CACHE_PATH = None
        self.assertIsNone(Tdox.cache_get("x", 900))


class ReportAndExportTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.COLOR)
        Tdox.OUTDIR = self.dir
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG, Tdox.OUTDIR, Tdox.COLOR = self.old
        self.tmp.cleanup()

    def _run(self, func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            result = func(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()

    def test_md_cell_and_markdown_table_escaping(self):
        self.assertEqual(Tdox._md_cell("a | b\nc \n"), "a \\| b c")
        self.assertEqual(Tdox._md_cell(None), "")
        self.assertEqual(Tdox._md_cell(0), "0")
        self.assertEqual(Tdox._md_cell("  x  "), "x")
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [
            Tdox.Hit("demo", "profile", "x | y\n| --- | --- |",
                     detail="line1\nline2", url="javascript:alert(1)"),
            Tdox.Hit("ok", "profile", "ok", url="https://ok.test/a"),
        ]
        path = Tdox.export_markdown(case, None, self.dir / "r.md")
        text = path.read_text(encoding="utf-8")
        row = next(line for line in text.splitlines()
                   if line.startswith("| demo |"))
        self.assertIn("x \\| y \\| --- \\| --- \\|", row)
        self.assertIn("line1 line2", row)
        self.assertNotIn("javascript:", text)
        self.assertIn("[link](https://ok.test/a)", text)

    def test_markdown_and_html_render_dossier_exposure_and_trace(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.dossier = {
            "found": True, "confidence": 77, "sources": ["github"],
            "summary": "name from github", "verdict": "lead",
            "names": [{
                "value": "Alice <Ö>", "tier": "target", "own": True,
                "sources": ["github"], "confidence": 90,
                "evidence": [{"tier": "target",
                              "path": "github → name",
                              "url": "https://github.com/alice"}],
            }],
            "bios": [], "locations": [], "emails": [], "phones": [],
            "links": [],
        }
        case.exposure = {
            "found": True, "records": 2, "breaches": 1, "stealers": 0,
            "fields": ["password"], "sources": ["S1"], "weak_records": 1,
            "weak_breaches": 0, "weak_stealers": 0,
        }
        case.trace = [
            {"depth": 1, "kind": "username", "value": "alice",
             "from": "start", "total_hits": 2, "parent": None,
             "children": [1]},
            {"depth": 2, "kind": "email", "value": "a@site.dev",
             "from": "github", "total_hits": 1, "parent": 0,
             "children": []},
        ]
        md = Tdox.export_markdown(case, None,
                                  self.dir / "r.md").read_text(encoding="utf-8")
        self.assertIn("## Identity (real data)", md)
        self.assertIn("| name | Alice <Ö> | target | github |", md)
        self.assertIn("github → name", md)
        self.assertIn("Identity confidence: **77%**", md)
        self.assertIn("verdict: lead", md)
        self.assertIn("## Exposure", md)
        self.assertIn("- leaked records: 2", md)
        self.assertIn("- breach sources: 1", md)
        self.assertIn("- data classes: password", md)
        self.assertIn("- same handle, not proof: 1 leaked record", md)
        self.assertIn("## Trace", md)
        self.assertIn("| 1 | username | alice | start | 2 |", md)
        self.assertIn("username alice → email a@site.dev", md)

        html_text = Tdox.export_html(
            case, None, self.dir / "r.html").read_text(encoding="utf-8")
        self.assertIn("Identity", html_text)
        self.assertIn("Alice &lt;Ö&gt;", html_text)
        self.assertIn('href="https://github.com/alice"', html_text)
        self.assertIn("<b>2</b><span>leaked records</span>", html_text)
        self.assertIn("<b>1</b><span>breach source</span>", html_text)
        self.assertIn("<div class=chain>", html_text)
        self.assertIn("username alice → email a@site.dev", html_text)

    def test_html_export_escapes_every_untrusted_field(self):
        case = Tdox.Case('"><script>id=1</script>',
                         '<img src=x onerror=1>', "username",
                         "<b>2026</b>")
        case.dossier = {
            "found": True, "confidence": 50, "sources": ["<b>s</b>"],
            "summary": "<script>sum</script>", "verdict": "<i>v</i>",
            "names": [{
                "value": "<script>dos</script>", "tier": "target",
                "own": True, "sources": ["<b>s</b>"], "confidence": 80,
                "evidence": [{"tier": "target", "path": "<b>path</b>",
                              "url": "javascript:alert(1)"}],
            }],
            "bios": [], "locations": [], "emails": [], "phones": [],
            "links": [],
        }
        case.hits = [
            Tdox.Hit("src<b>", 'kind"x', "<script>alert(1)</script>",
                     detail="<img src=x onerror=2>",
                     url="javascript:alert(1)", confidence=250,
                     extra={"evidence": {
                         "status": 200, "sha256": "<svg onload=3>",
                         "retrieved_at": '"><script>4</script>'},
                         "variant": "<i>v</i>"}),
            Tdox.Hit("ok", "profile", "ok",
                     url="https://ok.test/a?b=1&c=2", confidence=-5),
        ]
        case.clusters = [{
            "label": "<script>cluster</script>", "score": 80,
            "evidence": ["<b>ev</b>"],
            "members": [{"source": "s<1", "title": "<u>t</u>"}],
        }]
        case.trace = [{
            "depth": 1, "kind": "username", "value": "<script>trace</script>",
            "from": "<i>from</i>", "total_hits": 1, "children": [],
        }]
        stream = Tdox.Stream()
        stream.reject_reasons = {"<script>reason</script>": 2}
        stream.diff_new = [Tdox.Hit("s", "k", "<script>new</script>")]
        stream.diff_gone = [Tdox.Hit("s2", "k", "<b>gone</b>")]
        stream.changes = [{"source": "s", "field": "<b>f</b>",
                           "before": "<script>b</script>",
                           "after": "<script>a</script>"}]
        text = Tdox.export_html(case, stream,
                                self.dir / "x.html").read_text(
                                    encoding="utf-8")
        for raw in ("<script>alert(1)</script>", "<script>dos</script>",
                    "<script>cluster</script>", "<script>trace</script>",
                    "<script>reason</script>", "<script>new</script>",
                    "<script>sum</script>", "<script>b</script>",
                    "<img src=x onerror=1>", "<svg onload=3>",
                    "javascript:alert(1)", "<b>2026</b>", "<b>path</b>"):
            self.assertNotIn(raw, text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertIn("&lt;img src=x onerror=1&gt;", text)
        self.assertIn("&lt;svg onload=3&gt;", text)
        self.assertIn('style="width:100%"', text)
        self.assertIn('style="width:0%"', text)
        self.assertIn("https://ok.test/a?b=1&amp;c=2", text)

    def test_export_case_writes_json_with_default_str(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.notes = "note"
        case.hits = [Tdox.Hit(
            "github", "profile", "alice", confidence=90,
            extra={"path": Path("/tmp/example")})]
        path = Tdox.export_case(case, self.dir / "nested" / "case.json")
        text = path.read_text(encoding="utf-8")
        payload = json.loads(text)
        self.assertEqual(payload["tool"], "tdox")
        self.assertEqual(payload["version"], Tdox.VERSION)
        self.assertEqual(payload["target"], "alice")
        self.assertEqual(payload["notes"], "note")
        self.assertEqual(payload["hits"][0]["extra"]["path"],
                         "/tmp/example")
        self.assertTrue(text.endswith("\n"))
        default = Tdox.export_case(case)
        self.assertEqual(default.parent, self.dir)
        self.assertTrue(default.name.startswith("case-c1-"))
        self.assertTrue(default.name.endswith(".json"))

    def test_export_csv_roundtrip_order_and_escaping(self):
        hits = [
            Tdox.Hit("b", "profile", "Zed",
                     detail='line1\nline2, "quoted"', confidence=50),
            Tdox.Hit("a", "profile", "álice", detail="unicode ✓",
                     confidence=90),
        ]
        path = Tdox.export_csv(hits, self.dir / "out" / "hits.csv",
                               target="tar,get")
        with path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.reader(handle))
        self.assertEqual(rows[0], ["target", "source", "kind", "title",
                                   "detail", "url", "confidence"])
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1][1], "a")
        self.assertEqual(rows[1][3], "álice")
        self.assertEqual(rows[1][6], "90")
        self.assertEqual(rows[2][4], 'line1\nline2, "quoted"')
        self.assertEqual(rows[2][0], "tar,get")
        self.assertEqual([p.name for p in path.parent.iterdir()],
                         ["hits.csv"])
        default = Tdox.export_csv([], target="alice")
        self.assertEqual(default.parent, self.dir)
        self.assertTrue(default.name.startswith("hits-"))
        with default.open(encoding="utf-8", newline="") as handle:
            self.assertEqual(len(list(csv.reader(handle))), 1)

    def test_csv_exports_neutralize_formula_injection(self):
        hits = [
            Tdox.Hit("+source", "profile", "=1+1",
                     detail="@SUM(A1:A2)", confidence=90),
            Tdox.Hit("-src", "profile", "title", detail="+cmd|' /C calc'",
                     confidence=80),
        ]
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = hits
        single = Tdox.export_csv(hits, self.dir / "single.csv", "alice")
        batch = Tdox.export_batch_csv([(case, None)], self.dir / "batch.csv")
        for path in (single, batch):
            with path.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.reader(handle))[1:]
            for row in rows:
                for value in row:
                    with self.subTest(file=path.name, value=value):
                        self.assertFalse(
                            value.startswith(("=", "+", "-", "@", "\t", "\r")),
                            value)

    def test_export_batch_csv_roundtrip_and_case_order(self):
        one = Tdox.Case("c1", "alice", "username", "2026-01-01")
        one.hits = [Tdox.Hit("s1", "profile", "one", confidence=90),
                    Tdox.Hit("s2", "profile", "two", confidence=80)]
        two = Tdox.Case("c2", "bob", "username", "2026-01-02")
        three = Tdox.Case("c3", "carol", "username", "2026-01-03")
        three.hits = [Tdox.Hit("s3", "profile", "three", confidence=70)]
        path = Tdox.export_batch_csv(
            [(one, None), (two, None), (three, Tdox.Stream())],
            self.dir / "nested" / "all.csv")
        with path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.reader(handle))
        self.assertEqual(rows[0][0], "target")
        self.assertEqual([row[0] for row in rows[1:]],
                         ["alice", "alice", "carol"])
        self.assertEqual([row[3] for row in rows[1:]],
                         ["one", "two", "three"])
        self.assertEqual([item.name for item in path.parent.iterdir()],
                         ["all.csv"])

    def test_export_hits_csv_modes(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("demo", "profile", "alice", confidence=90)]
        Tdox.CFG.csv_out = None
        self.assertIsNone(Tdox.export_hits_csv(case))
        self.assertEqual(list(self.dir.iterdir()), [])
        Tdox.CFG.csv_out = str(self.dir / "hits.csv")
        Tdox.export_hits_csv(case)
        with (self.dir / "hits.csv").open(encoding="utf-8",
                                           newline="") as handle:
            rows = list(csv.reader(handle))
        self.assertEqual(rows[1][0], "alice")
        self.assertEqual(rows[1][3], "alice")
        Tdox.CFG.csv_out = "-"
        _, out, _ = self._run(Tdox.export_hits_csv, case)
        parsed = list(csv.reader(io.StringIO(out)))
        self.assertEqual(parsed[0][0], "target")
        self.assertEqual(parsed[1][0], "alice")
        self.assertTrue((self.dir / ".stdout.csv").exists())

    def test_report_sections_counts_and_limits(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [
            Tdox.Hit("a", "profile", "high", confidence=85),
            Tdox.Hit("b", "profile", "mid-upper", confidence=84),
            Tdox.Hit("c", "profile", "mid-lower", confidence=60),
            Tdox.Hit("d", "profile", "low", confidence=59),
            Tdox.Hit("github-pivot", "pivot", "pivot-title"),
            Tdox.Hit("discord", "profile", "discord-title",
                     detail="discord detail"),
        ]
        case.clusters = [{
            "label": "Alice Doe", "score": 70,
            "evidence": ["same avatar"],
            "members": [{"source": "a", "title": "high"},
                        {"source": "b", "title": "mid-upper"}],
        }]
        stream = Tdox.Stream()
        stream.scanned = 7
        stream.checked = 9
        stream.duration = 1.234
        stream.reject_reasons = {("reason-%d" % i): i
                                 for i in range(1, 10)}
        stream.changes = [{"source": "a", "field": "followers",
                           "before": 1, "after": 2}] * 13
        stream.diff_new = [Tdox.Hit("a", "profile", "new-hit")]
        stream.diff_gone = [Tdox.Hit("b", "profile", "gone-hit")]
        _, out, _ = self._run(Tdox.report, case, stream)
        self.assertIn("high (85+): 1", out)
        self.assertIn("medium (60-84): 2", out)
        self.assertIn("low (<60): 3", out)
        self.assertIn("sites checked: 7", out)
        self.assertIn("duration: 1.2s", out)
        self.assertIn("identity clusters: 1", out)
        self.assertIn("Alice Doe score 70 · 2 profiles", out)
        self.assertIn("same avatar", out)
        self.assertIn("REJECTED BY REASON", out)
        self.assertIn("reason-9", out)
        self.assertNotIn("reason-1:", out)
        self.assertIn("CONNECTION PIVOTS", out)
        self.assertIn("pivot-title", out)
        self.assertIn("DISCORD", out)
        self.assertIn("discord detail", out)
        self.assertIn("CHANGED FIELDS", out)
        self.assertEqual(out.count("followers: 1 -> 2"), 12)
        self.assertIn("CHANGES SINCE LAST RUN", out)
        self.assertIn("+ [a] new-hit", out)
        self.assertIn("- [b] gone-hit", out)

        empty = Tdox.Case("c2", "bob", "username", "2026-01-01")
        _, out, _ = self._run(Tdox.report, empty, None)
        self.assertIn("no verified hits", out)
        self.assertIn("NEXT", out)
        self.assertIn("https://github.com/bob", out)
        self.assertNotIn("sites checked:", out)

    def test_case_payload_and_batch_payload_with_stream_and_chain(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice",
                              confidence=90, extra={"followers": 3})]
        case.trace = [
            {"depth": 1, "kind": "username", "value": "alice",
             "from": "start", "total_hits": 2, "parent": None,
             "children": [1]},
            {"depth": 2, "kind": "email", "value": "a@site.dev",
             "from": "github", "total_hits": 1, "parent": 0,
             "children": []},
        ]
        stream = Tdox.Stream()
        stream.scanned = 5
        stream.duration = 1.239
        stream.reject_reasons = {"blocked": 2}
        stream.diff_new = [Tdox.Hit("x", "profile", "new")]
        stream.diff_gone = [Tdox.Hit("y", "profile", "gone")]
        stream.changes = [{"source": "github", "field": "followers",
                           "before": 1, "after": 3}]
        payload = Tdox.case_payload(case, stream)
        self.assertEqual(payload["stats"],
                         {"hits": 1, "sites_checked": 5,
                          "duration_sec": 1.24,
                          "reject_reasons": {"blocked": 2}})
        self.assertEqual(payload["chain"],
                         ["username alice → email a@site.dev"])
        self.assertEqual(payload["diff"]["new"][0]["source"], "x")
        self.assertEqual(payload["diff"]["gone"][0]["source"], "y")
        self.assertEqual(payload["diff"]["changed"][0]["field"],
                         "followers")
        self.assertNotIn("next", payload)

        stream.scanned = 0
        stream.checked = 3
        stream.diff_new, stream.diff_gone, stream.changes = [], [], []
        quiet_payload = Tdox.case_payload(case, stream)
        self.assertEqual(quiet_payload["stats"]["sites_checked"], 3)
        self.assertNotIn("diff", quiet_payload)
        bare = Tdox.case_payload(case)
        self.assertEqual(bare["stats"], {"hits": 1})
        self.assertNotIn("diff", bare)

        empty = Tdox.Case("c2", "bob", "username", "2026-01-02")
        batch = Tdox.batch_payload([(case, stream), (empty, None)])
        self.assertEqual(batch["tool"], "tdox")
        self.assertEqual(batch["version"], Tdox.VERSION)
        self.assertRegex(batch["generated"],
                         r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertEqual(batch["results"][0], quiet_payload)
        self.assertEqual(batch["results"][1]["stats"], {"hits": 0})
        self.assertTrue(batch["results"][1]["next"])
        json.dumps(batch)

    def test_html_diff_renders_zero_instead_of_dash(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        stream.changes = [
            {"source": "github", "field": "followers",
             "before": 10, "after": 0},
            {"source": "github", "field": "public_repos",
             "before": 0, "after": 5},
        ]
        html_text = Tdox.export_html(
            case, stream, self.dir / "zero.html").read_text(encoding="utf-8")
        self.assertIn("10 → 0", html_text)
        self.assertIn("0 → 5", html_text)

    def test_alert_text_renders_zero_instead_of_dash(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        stream.changes = [
            {"source": "github", "field": "followers",
             "before": 10, "after": 0},
            {"source": "github", "field": "public_repos",
             "before": 0, "after": 5},
        ]
        alert = Tdox.build_alert(case, stream)
        self.assertIn("10 -> 0", alert["content"])
        self.assertIn("0 -> 5", alert["content"])

    def test_report_changes_renders_zero_instead_of_dash(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        stream.changes = [
            {"source": "github", "field": "followers",
             "before": 10, "after": 0},
            {"source": "github", "field": "public_repos",
             "before": 0, "after": 5},
        ]
        _, out, _ = self._run(Tdox.report, case, stream)
        self.assertIn("followers: 10 -> 0", out)
        self.assertIn("public_repos: 0 -> 5", out)


class GraphClusterTests(unittest.TestCase):

    def test_dedupe_hits_keeps_first_and_uses_full_key(self):
        first = Tdox.Hit("github", "profile", "alice", detail="first",
                         confidence=90)
        duplicate = Tdox.Hit("github", "profile", "alice", detail="second",
                             confidence=20)
        other_url = Tdox.Hit("github", "profile", "alice",
                             url="https://github.com/alice", confidence=50)
        other_kind = Tdox.Hit("github", "enriched", "alice", confidence=40)
        hits = Tdox.dedupe_hits([first, duplicate, other_url, other_kind])
        self.assertEqual(hits, [first, other_url, other_kind])
        self.assertIs(hits[0], first)

    def test_sort_hits_orders_by_confidence_source_and_lower_title(self):
        hits = [
            Tdox.Hit("b", "profile", "Beta", confidence=50),
            Tdox.Hit("a", "profile", "zeta", confidence=50),
            Tdox.Hit("a", "profile", "alpha", confidence=50),
            Tdox.Hit("z", "profile", "top", confidence=95),
            Tdox.Hit("B", "profile", "A", confidence=50),
        ]
        ordered = Tdox.sort_hits(iter(hits))
        self.assertEqual([(h.source, h.title) for h in ordered], [
            ("z", "top"), ("B", "A"), ("a", "alpha"), ("a", "zeta"),
            ("b", "Beta")])
        self.assertEqual(len(hits), 5)

    def test_cluster_tokens_and_jaccard(self):
        tokens = Tdox._cluster_tokens(
            "The coffee and rust in Berlin! coffee, 42")
        self.assertEqual(tokens, {"coffee", "rust", "berlin"})
        self.assertEqual(Tdox._cluster_tokens(""), set())
        self.assertEqual(Tdox._cluster_tokens(None), set())
        self.assertEqual(Tdox._jaccard(set(), {"a"}), 0.0)
        self.assertEqual(Tdox._jaccard({"a", "b"}, {"a", "b"}), 1.0)
        self.assertEqual(Tdox._jaccard({"a", "b"}, {"b", "c", "d"}), 0.25)

    def test_hit_display_name_bio_and_emails(self):
        hit = Tdox.Hit("github", "profile", "alice", extra={
            "display_name": "  Alice Doe  ", "name": "Other",
            "email": "Alice@Site.dev",
            "bio": "mail alice@site.dev or bob@site.dev"})
        self.assertEqual(Tdox._hit_display_name(hit), "Alice Doe")
        self.assertEqual(Tdox._hit_bio(hit),
                         "mail alice@site.dev or bob@site.dev")
        self.assertEqual(Tdox._hit_emails(hit),
                         {"alice@site.dev", "bob@site.dev"})
        fallback = Tdox.Hit("x", "profile", "alice",
                            extra={"display_name": 5, "name": "  ",
                                   "full_name": "Full Name"})
        self.assertEqual(Tdox._hit_display_name(fallback), "Full Name")
        self.assertEqual(Tdox._hit_display_name(
            Tdox.Hit("x", "profile", "alice", extra={"name": 7})), "")
        generic = Tdox.Hit("x", "profile", "alice",
                           detail="Profile Exists")
        self.assertEqual(Tdox._hit_bio(generic), "")
        detail = Tdox.Hit("x", "profile", "alice", detail="  real bio  ")
        self.assertEqual(Tdox._hit_bio(detail), "real bio")
        self.assertEqual(Tdox._hit_emails(detail), set())

    def test_build_clusters_email_bio_and_transitive_union(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        bio = "coffee rust berlin cycling"
        case.hits = [
            Tdox.Hit("github", "profile", "alice", confidence=90,
                     extra={"display_name": "Alice Doe", "bio": bio,
                            "email": "alice@site.dev"}),
            Tdox.Hit("gitlab", "profile", "alice", confidence=80,
                     extra={"name": "Alice Doe", "bio": bio}),
            Tdox.Hit("mastodon", "profile", "alice", confidence=70,
                     extra={"bio": bio, "email": "alice@site.dev"}),
            Tdox.Hit("twitter", "profile", "alice", confidence=60,
                     extra={"display_name": "Alice"}),
        ]
        clusters = Tdox.build_clusters(case)
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["label"], "Alice Doe")
        self.assertEqual(cluster["sources"],
                         ["github", "gitlab", "mastodon"])
        self.assertEqual(cluster["evidence"],
                         ["same display name", "shared email",
                          "similar bio"])
        self.assertEqual([m["source"] for m in cluster["members"]],
                         ["github", "gitlab", "mastodon"])
        self.assertEqual(cluster["score"], 86)

    def test_build_clusters_target_name_and_short_names(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [
            Tdox.Hit("a", "profile", "alice",
                     extra={"display_name": "ALICE"}),
            Tdox.Hit("b", "profile", "alice",
                     extra={"display_name": " Alice "}),
        ]
        self.assertEqual(Tdox.build_clusters(case), [])
        case.hits = [
            Tdox.Hit("a", "profile", "alice",
                     extra={"display_name": "Al"}),
            Tdox.Hit("b", "profile", "alice",
                     extra={"display_name": "AL"}),
        ]
        self.assertEqual(Tdox.build_clusters(case), [])
        case.hits = [
            Tdox.Hit("a", "profile", "alice",
                     extra={"display_name": " Bob "}),
            Tdox.Hit("b", "profile", "alice",
                     extra={"display_name": "BOB"}),
        ]
        clusters = Tdox.build_clusters(case)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["evidence"], ["same display name"])
        self.assertEqual(clusters[0]["label"], "Bob")
        self.assertEqual(clusters[0]["score"], 57)

    def test_build_clusters_avatar_and_non_profile_with_extra(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [
            Tdox.Hit("a", "mention", "one"),
            Tdox.Hit("b", "mention", "two"),
        ]
        self.assertEqual(Tdox.build_clusters(case), [])
        case.hits = [
            Tdox.Hit("a", "mention", "one",
                     extra={"avatar_hash": "abc"}),
            Tdox.Hit("b", "mention", "two",
                     extra={"avatar_hash": "abc"}),
        ]
        clusters = Tdox.build_clusters(case)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["evidence"], ["same avatar"])
        self.assertEqual(clusters[0]["label"], "alice")
        self.assertEqual(clusters[0]["score"], 57)

    def test_build_graph_links_entities_and_truncates_avatar(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        extra = {"email": "extra@site.dev", "avatar_hash": "a" * 32,
                 "bio": "more bob@site.dev 9.9.9.9"}
        case.hits = [
            Tdox.Hit("github", "profile", "alice",
                     detail="mail dev@site.dev ip 8.8.8.8 1.1.1.1",
                     extra=extra),
            Tdox.Hit("github", "profile", "alice", extra=extra),
            Tdox.Hit("other", "profile", "x", extra={"avatar_hash": 123}),
        ]
        Tdox.build_graph(case)
        root = "username:alice"
        hit_key = "hit:github:alice"
        self.assertIn(root, case.graph)
        self.assertIn(hit_key, case.graph)
        self.assertIn(hit_key, case.graph[root])
        self.assertIn(root, case.graph[hit_key])
        self.assertNotIn(root, case.graph[root])
        for key, neighbours in case.graph.items():
            self.assertEqual(len(neighbours), len(set(neighbours)), key)
            for other in neighbours:
                self.assertIn(key, case.graph[other], (key, other))
        self.assertEqual(
            sorted(k for k in case.entities if k.startswith("email:")),
            ["email:bob@site.dev", "email:dev@site.dev",
             "email:extra@site.dev"])
        self.assertEqual(
            sorted(k for k in case.entities if k.startswith("ip:")),
            ["ip:1.1.1.1", "ip:8.8.8.8", "ip:9.9.9.9"])
        avatars = [k for k in case.entities if k.startswith("avatar:")]
        self.assertEqual(avatars, ["avatar:" + "a" * 16])
        self.assertEqual(case.entities["avatar:" + "a" * 16].value, "a" * 16)
        self.assertEqual(case.entities[hit_key].sources, ["github"])
        self.assertEqual(case.entities[root].sources, ["target"])
        self.assertTrue(case.entities[root].first_seen)
        self.assertNotIn("avatar:123",
                         " ".join(case.entities.keys()))

    def test_generate_variants_multi_part_and_whitespace(self):
        self.assertEqual(Tdox.generate_variants("a.b", 3),
                         ["a_b", "a-b", "ab"])
        variants = Tdox.generate_variants("  alice  ", 100)
        self.assertNotIn("alice", variants)
        self.assertNotIn("  alice  ", variants)
        self.assertEqual(len(variants), len(set(variants)))
        self.assertTrue(all(Tdox.USERNAME_RE.match(v) for v in variants))
        self.assertEqual(Tdox.generate_variants("a..b__c", 4),
                         ["a.b.c", "a_b_c", "a-b-c", "abc"])

    def test_next_steps_remaining_target_types(self):
        ip_steps = "\n".join(Tdox.next_steps("8.8.8.8", "ip"))
        self.assertIn("--tool dnsbl", ip_steps)
        self.assertIn("--trace --deep", ip_steps)
        steam_steps = "\n".join(Tdox.next_steps("76561198000000000", "steam"))
        self.assertIn("--tool steam", steam_steps)
        self.assertIn("STEAM_COOKIE", steam_steps)
        self.assertIn("STEAM_API_KEY", steam_steps)
        roblox_steps = "\n".join(Tdox.next_steps("12345", "roblox"))
        self.assertIn("--tool roblox", roblox_steps)
        phone_steps = "\n".join(
            Tdox.next_steps("+1 (415) 555-0100", "phone"))
        self.assertIn("--tool phone", phone_steps)
        self.assertIn("https://t.me/+14155550100", phone_steps)
        self.assertIn("logged-in app", phone_steps)
        wallet_steps = Tdox.next_steps("1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                                       "wallet")
        self.assertIn("--trace --deep", "\n".join(wallet_steps))
        self.assertEqual(Tdox.next_steps("", "ip"), [])
        self.assertEqual(Tdox.next_steps("", "phone"), [])

    def test_hit_brief_and_alert_truncation(self):
        hit = Tdox.Hit("github", "profile", "alice", detail="d",
                       url="https://x.test", confidence=90,
                       extra={"ignored": "yes"})
        self.assertEqual(Tdox._hit_brief(hit), {
            "source": "github", "kind": "profile", "title": "alice",
            "detail": "d", "url": "https://x.test", "confidence": 90})
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        stream.diff_new = [Tdox.Hit("s%d" % i, "profile", "new%d" % i)
                           for i in range(12)]
        stream.diff_gone = [Tdox.Hit("g%d" % i, "profile", "gone%d" % i)
                            for i in range(12)]
        stream.changes = [{"source": "s", "field": "f%d" % i,
                           "before": i, "after": i + 1}
                          for i in range(12)]
        alert = Tdox.build_alert(case, stream)
        content = alert["content"]
        self.assertEqual(content, alert["text"])
        self.assertEqual(len([line for line in content.splitlines()
                              if line.startswith("+ ")]), 10)
        self.assertEqual(len([line for line in content.splitlines()
                              if line.startswith("- ")]), 10)
        self.assertEqual(len([line for line in content.splitlines()
                              if line.startswith("~ ")]), 10)
        self.assertEqual(len(alert["new"]), 12)
        self.assertEqual(len(alert["gone"]), 12)
        self.assertEqual(len(alert["changed"]), 12)
        self.assertIn("TDOX change: alice (username)", content)
        self.assertIn("case c1 · 0 hits", content)
        json.dumps(alert)


class WebhookTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=False, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_send_webhook_posts_json_and_checks_status_range(self):
        payload = {"content": "hi", "obj": Path("/tmp/x")}
        for status, expected in ((200, True), (204, True), ("204", True),
                                 (299, True), (300, False), (500, False)):
            with self.subTest(status=status):
                with mock.patch.object(
                        Tdox.urllib.request, "urlopen",
                        return_value=FakeHTTPResponse(status)) as patched:
                    ok = Tdox.send_webhook(
                        "https://hook.test/x", payload, timeout=3.5)
                self.assertEqual(ok, expected)
                request = patched.call_args[0][0]
                self.assertEqual(request.full_url, "https://hook.test/x")
                self.assertEqual(request.get_method(), "POST")
                headers = {k.lower(): v
                           for k, v in request.header_items()}
                self.assertEqual(headers["content-type"],
                                 "application/json")
                self.assertTrue(headers["user-agent"])
                self.assertEqual(json.loads(request.data),
                                 {"content": "hi", "obj": "/tmp/x"})
                self.assertEqual(patched.call_args[1]["timeout"], 3.5)

    def test_send_webhook_swallows_errors_and_logs(self):
        errors = [Tdox.urllib.error.URLError("down"),
                  OSError("reset"), ValueError("bad")]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                err = io.StringIO()
                with mock.patch.object(
                        Tdox.urllib.request, "urlopen",
                        side_effect=error), \
                        contextlib.redirect_stderr(err):
                    ok = Tdox.send_webhook("https://hook.test/x", {})
                self.assertFalse(ok)
                self.assertIn("webhook failed:", err.getvalue())
                self.assertIn(type(error).__name__, err.getvalue())
        err = io.StringIO()
        with mock.patch.object(
                Tdox.urllib.request, "urlopen",
                return_value=FakeHTTPResponse("not-a-number")), \
                contextlib.redirect_stderr(err):
            ok = Tdox.send_webhook("https://hook.test/x", {})
        self.assertFalse(ok)
        self.assertIn("ValueError", err.getvalue())

    def test_send_webhook_refuses_non_http_schemes(self):
        for url in ("file:///tmp/x", "ftp://hook.test/x",
                    "data:text/plain,hi", "javascript:alert(1)"):
            with self.subTest(url=url):
                err = io.StringIO()
                with mock.patch.object(
                        Tdox.urllib.request, "urlopen",
                        return_value=FakeHTTPResponse(204)) as patched, \
                        contextlib.redirect_stderr(err):
                    ok = Tdox.send_webhook(url, {"content": "hi"})
                self.assertFalse(ok)
                patched.assert_not_called()

    def test_notify_change_gates_sending_and_reports_result(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        stream.diff_new = [Tdox.Hit("github", "profile", "new")]
        with mock.patch.object(Tdox, "send_webhook") as sender:
            Tdox.CFG.webhook = None
            self.assertFalse(Tdox.notify_change(case, stream))
            sender.assert_not_called()
            Tdox.CFG.webhook = "https://hook.test/x"
            empty = Tdox.Stream()
            self.assertFalse(Tdox.notify_change(case, empty))
            sender.assert_not_called()

            sender.return_value = True
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertTrue(Tdox.notify_change(case, stream))
            sender.assert_called_once()
            url, payload = sender.call_args[0]
            self.assertEqual(url, "https://hook.test/x")
            self.assertEqual(payload["target"], "alice")
            self.assertEqual(payload["new"][0]["source"], "github")
            self.assertIn("webhook sent: 1 new, 0 gone, 0 changed",
                          err.getvalue())

            Tdox.CFG.quiet = True
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertTrue(Tdox.notify_change(case, stream))
            self.assertEqual(err.getvalue(), "")

            Tdox.CFG.quiet = False
            sender.return_value = False
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertFalse(Tdox.notify_change(case, stream))
            self.assertIn("webhook failed: 1 new, 0 gone, 0 changed",
                          err.getvalue())


class MiscUiAndOutputTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.COLOR)
        Tdox.OUTDIR = self.dir
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG, Tdox.OUTDIR, Tdox.COLOR = self.old
        self.tmp.cleanup()

    def test_term_width_rule_and_summary_line(self):
        for columns, expected in ((30, 64), (66, 64), (70, 68),
                                  (90, 88), (200, 88)):
            with mock.patch.object(Tdox.os, "get_terminal_size",
                                   return_value=SimpleNamespace(
                                       columns=columns)):
                self.assertEqual(Tdox._term_width(), expected)
        with mock.patch.object(Tdox.os, "get_terminal_size",
                               side_effect=OSError("no tty")):
            self.assertEqual(Tdox._term_width(), 78)

        out = io.StringIO()
        with mock.patch.object(Tdox, "_term_width", return_value=40):
            with contextlib.redirect_stdout(out):
                Tdox._rule()
                Tdox._rule("hello")
                Tdox._rule("x" * 100)
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0], "  " + "─" * 40)
        self.assertEqual(lines[2], "  hello " + "─" * 32)
        self.assertNotIn("─", lines[4])
        self.assertIn("x" * 100, lines[4])

        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("a", "p", "x", confidence=90),
                     Tdox.Hit("b", "p", "y", confidence=85),
                     Tdox.Hit("c", "p", "z", confidence=60)]
        expected = f"{'alice':<28} {3:>4} hits  {2:>3} high"
        self.assertEqual(Tdox.summary_line(case), expected)
        stream = Tdox.Stream()
        stream.duration = 2.54
        self.assertEqual(Tdox.summary_line(case, stream),
                         expected + "  2.5s")
        long_case = Tdox.Case("c2", "a" * 35, "username", "2026-01-01")
        self.assertTrue(Tdox.summary_line(long_case).startswith("a" * 35))

    def test_ask_int_defaults_and_bounds(self):
        with mock.patch.object(Tdox, "_ask", return_value=None):
            self.assertEqual(Tdox._ask_int("p", 5, 1, 10), 5)
        with mock.patch.object(Tdox, "_ask", return_value=""):
            self.assertEqual(Tdox._ask_int("p", 5, 1, 10), 5)
        for raw, expected_text in (("abc", "keep 5"),
                                   ("0", "keep 5 (range 1-10)"),
                                   ("11", "keep 5 (range 1-10)"),
                                   ("   ", "keep 5")):
            out = io.StringIO()
            with mock.patch.object(Tdox, "_ask", return_value=raw), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(Tdox._ask_int("p", 5, 1, 10), 5)
            self.assertIn(expected_text, out.getvalue())
        for raw, expected in (("1", 1), ("10", 10), (" 7 ", 7)):
            with mock.patch.object(Tdox, "_ask", return_value=raw):
                self.assertEqual(Tdox._ask_int("p", 5, 1, 10), expected)

    def test_db_overview_and_recent_cases(self):
        old_db = Tdox.CASE_DB
        Tdox.CASE_DB = self.dir / "overview.db"
        try:
            conn = Tdox.db_init()
            self.assertEqual(Tdox.db_overview(conn),
                             {"cases": 0, "targets": 0, "hits": 0})
            self.assertEqual(Tdox.recent_cases(conn), [])
            for case_id, target, created, hits in (
                    ("c1", "alice", "2026-01-01", 2),
                    ("c2", "alice", "2026-01-03", 1),
                    ("c3", "bob", "2026-01-02", 0),
                    ("c4", "bob", "2026-01-03", 0)):
                case = Tdox.Case(case_id, target, "username", created)
                case.hits = [Tdox.Hit("s", "p", "%s-%d" % (case_id, i))
                             for i in range(hits)]
                Tdox.save_case(conn, case)
            self.assertEqual(Tdox.db_overview(conn),
                             {"cases": 4, "targets": 2, "hits": 3})
            recent = Tdox.recent_cases(conn, 3)
            self.assertEqual([row["case_id"] for row in recent],
                             ["c4", "c2", "c3"])
            self.assertEqual(recent[1]["hits"], 1)
            self.assertEqual(recent[2]["hits"], 0)
            self.assertEqual(set(recent[0]),
                             {"case_id", "target", "target_type",
                              "created", "hits"})
            self.assertEqual(len(Tdox.recent_cases(conn)), 4)
            self.assertEqual(Tdox.recent_cases(conn, 0), [])
            self.assertEqual(Tdox.recent_cases(conn, 1)[0]["case_id"], "c4")
            conn.close()
        finally:
            Tdox.CASE_DB = old_db

    def test_registry_label_exact_variants(self):
        Tdox.CFG = Tdox.Config(quiet=True, no_bundle=False, full=False)
        self.assertEqual(Tdox.registry_label(),
                         "bundle (%d)" % len(Tdox.BUNDLED))
        Tdox.CFG = Tdox.Config(quiet=True, no_bundle=False, full=True)
        self.assertEqual(Tdox.registry_label(),
                         "full (bundle + maigret + wmn)")
        Tdox.CFG = Tdox.Config(quiet=True, no_bundle=True, full=True)
        self.assertEqual(Tdox.registry_label(),
                         "registries only (maigret + wmn)")

    def test_write_output_file_and_stdout(self):
        path = self.dir / "nested" / "out.txt"
        Tdox._write_output(str(path), "héllo ✓\n")
        self.assertEqual(path.read_text(encoding="utf-8"), "héllo ✓\n")
        Tdox._write_output(str(path), "short")
        self.assertEqual(path.read_text(encoding="utf-8"), "short")
        self.assertEqual([p.name for p in path.parent.iterdir()],
                         ["out.txt"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            Tdox._write_output("-", "printed")
        self.assertEqual(out.getvalue(), "printed\n")

    def test_export_single_all_formats_and_stdout(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice",
                              confidence=90, detail="bio")]
        cfg = Tdox.Config(
            quiet=True, cache_ttl=0,
            json_out=str(self.dir / "a.json"),
            csv_out=str(self.dir / "a.csv"),
            html_out=str(self.dir / "a.html"),
            md_out=str(self.dir / "a.md"))
        Tdox.CFG = cfg
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            Tdox._export_single(case, None)
        payload = json.loads((self.dir / "a.json").read_text(
            encoding="utf-8"))
        self.assertEqual(payload["target"], "alice")
        self.assertIn("alice", (self.dir / "a.csv").read_text(
            encoding="utf-8"))
        self.assertIn("TDOX report — alice",
                      (self.dir / "a.html").read_text(encoding="utf-8"))
        self.assertIn("# TDOX report — alice",
                      (self.dir / "a.md").read_text(encoding="utf-8"))
        for word in ("json written:", "csv written:", "html written:",
                     "md written:"):
            self.assertIn(word, err.getvalue())
        self.assertEqual(
            [p.name for p in self.dir.iterdir() if p.name.startswith(".")],
            [])

    def test_export_single_stdout_modes(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice",
                              confidence=90)]
        for field in ("json_out", "csv_out", "html_out", "md_out"):
            with self.subTest(field=field):
                Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0,
                                       **{field: "-"})
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(err):
                    Tdox._export_single(case, None)
                text = out.getvalue()
                self.assertTrue(text.strip())
                self.assertNotIn("written:", err.getvalue())
                if field == "json_out":
                    self.assertEqual(json.loads(text)["target"], "alice")
                elif field == "csv_out":
                    rows = list(csv.reader(io.StringIO(text)))
                    self.assertEqual(rows[0][0], "target")
                    self.assertEqual(rows[1][0], "alice")
                elif field == "html_out":
                    self.assertIn("<!doctype html>", text)
                    self.assertIn("TDOX report — alice", text)
                    self.assertTrue((self.dir / ".stdout.html").exists())
                else:
                    self.assertIn("# TDOX report — alice", text)
                    self.assertTrue((self.dir / ".stdout.md").exists())

    def test_export_batch_files_and_stdout(self):
        one = Tdox.Case("c1", "alice", "username", "2026-01-01")
        one.hits = [Tdox.Hit("github", "profile", "alice",
                             confidence=90)]
        two = Tdox.Case("c2", "bob", "username", "2026-01-02")
        two.hits = [Tdox.Hit("gitlab", "profile", "bob", confidence=70)]
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0,
            json_out=str(self.dir / "batch.json"),
            csv_out=str(self.dir / "batch.csv"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            Tdox._export_batch([(one, None), (two, Tdox.Stream())])
        payload = json.loads((self.dir / "batch.json").read_text(
            encoding="utf-8"))
        self.assertEqual([row["target"] for row in payload["results"]],
                         ["alice", "bob"])
        self.assertIn("json written:", err.getvalue())
        self.assertIn("csv written:", err.getvalue())
        with (self.dir / "batch.csv").open(encoding="utf-8",
                                           newline="") as handle:
            rows = list(csv.reader(handle))
        self.assertEqual([row[0] for row in rows[1:]], ["alice", "bob"])

        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, json_out="-")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            Tdox._export_batch([(one, None)])
        self.assertEqual(json.loads(out.getvalue())["results"][0]["target"],
                         "alice")
        self.assertEqual(err.getvalue(), "")

        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, csv_out="-")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            Tdox._export_batch([(one, None), (two, None)])
        rows = list(csv.reader(io.StringIO(out.getvalue())))
        self.assertEqual([row[0] for row in rows[1:]], ["alice", "bob"])
        self.assertEqual(err.getvalue(), "")


class ToolsAndDoctorTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.COLOR, Tdox.TOKEN_FILE,
                    Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE,
                    Tdox.CASE_DB)
        Tdox.OUTDIR = self.dir / "data"
        Tdox.CASE_DB = Tdox.OUTDIR / "cases.db"
        Tdox.TOKEN_FILE = Tdox.OUTDIR / "discord_token"
        Tdox.SPOTIFY_KEY_FILE = Tdox.OUTDIR / "spotify_key.json"
        Tdox.SPOTIFY_TOKEN_FILE = Tdox.OUTDIR / "spotify_token.json"
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        (Tdox.CFG, Tdox.OUTDIR, Tdox.COLOR, Tdox.TOKEN_FILE,
         Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE,
         Tdox.CASE_DB) = self.old
        self.tmp.cleanup()

    def _run(self, func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            result = func(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()

    def test_tools_registry_consistency(self):
        allowed = {"username", "email", "discord_id", "phone", "ip",
                   "domain", "wallet", "url", "steam", "roblox", "name"}
        self.assertGreater(len(Tdox.TOOLKIT), 30)
        for name, spec in Tdox.TOOLKIT.items():
            with self.subTest(tool=name):
                self.assertEqual(name, name.lower())
                self.assertNotIn(" ", name)
                self.assertTrue(spec["kinds"])
                self.assertTrue(set(spec["kinds"]) <= allowed)
                self.assertIsInstance(spec["help"], str)
                self.assertTrue(spec["help"].strip())
                self.assertTrue(callable(spec["func"]))
        self.assertEqual(Tdox.TOOLKIT["wallet"]["kinds"], ("wallet",))
        self.assertEqual(Tdox.TOOLKIT["phone"]["kinds"], ("phone",))
        for kind in ("username", "email", "domain"):
            self.assertIn(kind, Tdox.TOOLKIT["leaks"]["kinds"])

    def test_list_tools_plain_text_and_json_stdout(self):
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        rc, out, _ = self._run(Tdox.list_tools_command)
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("%d modules — run one with:" %
                                       len(Tdox.TOOLKIT)))
        for name in Tdox.TOOLKIT:
            self.assertIn("\n  %-14s " % name, out)
        trace_line = next(line for line in out.splitlines()
                          if line.startswith("  trace"))
        self.assertIn("most types", trace_line)
        self.assertIn("types: username, email", out)

        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, json_out="-")
        rc, out, err = self._run(Tdox.list_tools_command)
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(len(data), len(Tdox.TOOLKIT))
        row = next(item for item in data if item["name"] == "github")
        self.assertEqual(row["kinds"], ["username"])
        self.assertTrue(row["help"])
        self.assertEqual(sorted(item["name"] for item in data),
                         sorted(Tdox.TOOLKIT))

    def _fake_tool(self, result=None, error=None):
        calls = []

        async def fake(session, target, stream, limiter):
            calls.append((session, target, stream))
            if error is not None:
                raise error
            return list(result or [])

        spec = {"kinds": ("username",), "help": "test tool",
                "func": fake}
        return spec, calls

    def test_run_tool_filters_dedupes_and_writes_json(self):
        spec, calls = self._fake_tool([
            Tdox.Hit("b", "profile", "t", confidence=50),
            Tdox.Hit("a", "profile", "t", confidence=90),
            Tdox.Hit("a", "profile", "t", confidence=90, detail="dup"),
            "not a hit", None,
        ])
        path = self.dir / "tool.json"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, per_host=2,
                               rate=4.0, json_out=str(path))
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()) as session:
            rc, out, err = self._run(Tdox.run_tool, "FAKE", "alice",
                                     "username")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], "alice")
        session.assert_called_once()
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(payload["target"], "alice")
        self.assertEqual([(row["source"], row["confidence"])
                          for row in payload["hits"]],
                         [("a", 90), ("b", 50)])
        self.assertEqual(payload["hits"][0]["detail"], "")

        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, per_host=2,
                               rate=4.0, fail_on_hit=True)
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()):
            rc, _, _ = self._run(Tdox.run_tool, "fake", "alice", "username")
        self.assertEqual(rc, 3)

    def test_run_tool_renders_board_and_writes_exports(self):
        spec, _ = self._fake_tool([
            Tdox.Hit("github", "profile", "alice", confidence=90,
                     detail="bio")])
        Tdox.CFG = Tdox.Config(
            quiet=False, cache_ttl=0, no_banner=True, per_host=2,
            rate=4.0, csv_out=str(self.dir / "t.csv"),
            html_out=str(self.dir / "t.html"),
            md_out=str(self.dir / "t.md"))
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()), \
                mock.patch.object(Tdox, "clear_screen"):
            rc, out, err = self._run(Tdox.run_tool, "fake", "alice",
                                     "username")
        self.assertEqual(rc, 0, err)
        self.assertIn("CASE:", out)
        self.assertIn("TARGET: alice", out)
        self.assertIn("tool fake · target alice (username)", err)
        self.assertIn("html written:", err)
        self.assertIn("md written:", err)
        self.assertIn("TDOX report — alice",
                      (self.dir / "t.html").read_text(encoding="utf-8"))
        self.assertIn("# TDOX report — alice",
                      (self.dir / "t.md").read_text(encoding="utf-8"))
        self.assertIn("alice",
                      (self.dir / "t.csv").read_text(encoding="utf-8"))

    def test_run_tool_refusals_errors_and_trace_delegation(self):
        with mock.patch.dict(Tdox.TOOLKIT, {}):
            rc, _, err = self._run(Tdox.run_tool, "nope", "alice",
                                   "username")
        self.assertEqual(rc, 2)
        self.assertIn("unknown tool: nope", err)
        self.assertIn("--list-tools", err)
        rc, _, err = self._run(Tdox.run_tool, "github", "8.8.8.8", "ip")
        self.assertEqual(rc, 2)
        self.assertIn("github does not take a ip target", err)
        self.assertIn("it takes username", err)

        spec, calls = self._fake_tool([])
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, offline=True)
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}):
            rc, _, err = self._run(Tdox.run_tool, "fake", "alice",
                                   "username")
        self.assertEqual(rc, 2)
        self.assertIn("--tool needs network access", err)
        self.assertEqual(calls, [])

        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, per_host=2,
                               rate=4.0)
        boom_spec, _ = self._fake_tool(error=RuntimeError("boom"))
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": boom_spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()):
            rc, _, err = self._run(Tdox.run_tool, "fake", "alice",
                                   "username")
        self.assertEqual(rc, 1)
        self.assertIn("error: boom", err)

        stop_spec, _ = self._fake_tool(error=KeyboardInterrupt())
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": stop_spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()):
            rc, _, _ = self._run(Tdox.run_tool, "fake", "alice",
                                 "username")
        self.assertEqual(rc, 130)

        with mock.patch.object(Tdox, "trace_command",
                               return_value=7) as trace:
            rc, _, _ = self._run(Tdox.run_tool, "TRACE", "alice",
                                 "username")
        self.assertEqual(rc, 7)
        trace.assert_called_once_with("alice", "username", Tdox.CFG.depth)

    def test_doctor_success_reports_all_rows(self):
        Tdox.OUTDIR.mkdir(parents=True)
        Tdox.TOKEN_FILE.write_text("token", encoding="utf-8")
        Tdox.write_updater_state({"enabled": True,
                                  "last_check": 1700000000})
        env = dict(os.environ)
        env.pop("STEAM_COOKIE", None)
        env["STEAM_API_KEY"] = "steam-key"
        seen = []

        def fake_urlopen(request, timeout=8):
            seen.append(request.full_url)
            return FakeHTTPResponse(204)

        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox.urllib.request, "urlopen",
                                  side_effect=fake_urlopen):
            rc, out, _ = self._run(Tdox.doctor_command)
        self.assertEqual(rc, 0)
        self.assertIn("TDOX DOCTOR — version %s" % Tdox.VERSION, out)
        self.assertIn("discord token", out)
        self.assertIn("saved", out)
        self.assertIn("steam key", out)
        self.assertIn("set", out)
        self.assertIn("updater", out)
        self.assertIn("on · last check", out)
        self.assertIn("all checks passed", out)
        self.assertEqual(len(seen), 6)
        self.assertIn("https://api.github.com/zen", seen)
        self.assertIn("https://discord.com/api/v10/gateway", seen)
        self.assertIn("https://cloudflare-dns.com/dns-query", seen[5])

    def test_doctor_failures_return_one(self):
        blocker = self.dir / "blocker"
        blocker.write_text("x", encoding="utf-8")
        Tdox.OUTDIR = blocker / "data"
        env = dict(os.environ)
        env.pop("STEAM_COOKIE", None)
        env.pop("STEAM_API_KEY", None)

        def fake_urlopen(request, timeout=8):
            url = request.full_url
            if "api.github.com" in url:
                raise OSError("timed out")
            if "discord.com" in url:
                return FakeHTTPResponse(503)
            return FakeHTTPResponse(200)

        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(Tdox.urllib.request, "urlopen",
                                  side_effect=fake_urlopen):
            rc, out, _ = self._run(Tdox.doctor_command)
        self.assertEqual(rc, 1)
        self.assertIn("OSError: timed out", out)
        self.assertIn("HTTP 503", out)
        self.assertIn("check(s) failed", out)
        self.assertNotIn("all checks passed", out)
        self.assertIn("data dir", out)


class CliMainTests(unittest.TestCase):

    GLOBALS = ("CFG", "OUTDIR", "CASE_DB", "TOKEN_FILE",
               "SPOTIFY_KEY_FILE", "SPOTIFY_TOKEN_FILE", "MAIGRET_CACHE",
               "WMN_CACHE", "COLOR", "UA", "HEADERS", "_CACHE_CONN",
               "_CACHE_PATH")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.data = self.dir / "data"
        self.config = self.dir / "missing-config.json"
        self.old = {name: getattr(Tdox, name) for name in self.GLOBALS}
        self.old["HEADERS"] = dict(Tdox.HEADERS)
        self.env = mock.patch.dict(os.environ,
                                   {"TDOX_NO_AUTO_UPDATE": "1"})
        self.env.start()
        self.sigpipe = None
        if hasattr(signal, "SIGPIPE"):
            try:
                self.sigpipe = signal.getsignal(signal.SIGPIPE)
            except (ValueError, OSError):
                self.sigpipe = None

    def tearDown(self):
        self.env.stop()
        if Tdox._CACHE_CONN is not None:
            try:
                Tdox._CACHE_CONN.close()
            except sqlite3.Error:
                pass
        for name, value in self.old.items():
            if name == "HEADERS":
                value = dict(value)
            setattr(Tdox, name, value)
        if self.sigpipe is not None:
            try:
                signal.signal(signal.SIGPIPE, self.sigpipe)
            except (ValueError, OSError):
                pass
        self.tmp.cleanup()

    def _args(self, *args):
        return list(args) + ["--data-dir", str(self.data),
                             "--config", str(self.config),
                             "--no-color", "--no-banner"]

    def _main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = Tdox.main(self._args(*args))
        return rc, out.getvalue(), err.getvalue()

    def test_main_checks_auto_update_on_startup(self):
        with mock.patch.object(Tdox, "maybe_auto_update") as auto, \
                mock.patch.object(sys, "stdin",
                                  SimpleNamespace(isatty=lambda: False)), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = Tdox.main(self._args())
        self.assertEqual(rc, 2)
        auto.assert_called_once_with()

    def test_main_version_and_no_target_usage(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                Tdox.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("tdox %s" % Tdox.VERSION, out.getvalue())

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin",
                               SimpleNamespace(isatty=lambda: False)), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = Tdox.main(self._args())
        self.assertEqual(rc, 2)
        self.assertIn("usage: tdox TARGET", err.getvalue())
        self.assertIn("--doctor", err.getvalue())

    def test_main_dispatches_update_and_auto_update(self):
        with mock.patch.object(Tdox, "self_update_command",
                               return_value=7) as update, \
                mock.patch.object(Tdox, "auto_update_command",
                                  return_value=8) as auto:
            self.assertEqual(self._main("--update")[0], 7)
            update.assert_called_once_with()
            update.reset_mock()
            self.assertEqual(self._main("--check-update")[0], 7)
            update.assert_called_once_with(check_only=True)
            self.assertEqual(self._main("--auto-update")[0], 8)
            auto.assert_called_once_with("on")
            auto.reset_mock()
            self.assertEqual(self._main("--auto-update", "off")[0], 8)
            auto.assert_called_once_with("off")

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                Tdox.main(self._args("alice", "--update"))
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("do not take a target", err.getvalue())

    def test_main_dispatches_doctor_token_and_site_commands(self):
        with mock.patch.object(Tdox, "doctor_command",
                               return_value=11) as doctor, \
                mock.patch.object(Tdox, "find_token_command",
                                  return_value=12) as find_token, \
                mock.patch.object(Tdox, "save_token_command",
                                  return_value=13) as save_token, \
                mock.patch.object(Tdox, "forget_token_command",
                                  return_value=14) as forget_token, \
                mock.patch.object(Tdox, "list_sites_command",
                                  return_value=15) as list_sites:
            self.assertEqual(self._main("--doctor")[0], 11)
            doctor.assert_called_once_with()
            self.assertEqual(self._main("--find-token")[0], 12)
            find_token.assert_called_once_with()
            self.assertEqual(self._main("--save-token", "tok-123")[0], 13)
            save_token.assert_called_once_with("tok-123")
            save_token.reset_mock()
            self.assertEqual(self._main("--save-token")[0], 13)
            save_token.assert_called_once_with("")
            self.assertEqual(self._main("--forget-token")[0], 14)
            forget_token.assert_called_once_with()
            self.assertEqual(self._main("--list-sites")[0], 15)
            list_sites.assert_called_once_with()
            list_sites.reset_mock()
            rc, _, err = self._main("--list-sites", "--csv", "out.csv")
            self.assertEqual(rc, 2)
            self.assertIn("supports only --json or plain text", err)
            list_sites.assert_not_called()

    def test_main_list_tools_and_audit_dispatch_and_guards(self):
        with mock.patch.object(Tdox, "list_tools_command",
                               return_value=0) as command:
            self.assertEqual(self._main("--list-tools")[0], 0)
            command.assert_called_once_with()
            command.reset_mock()
            rc, _, err = self._main("--list-tools", "alice")
            self.assertEqual(rc, 2)
            self.assertIn("--list-tools does not take a target", err)
            rc, _, err = self._main("--list-tools", "--csv", "out.csv")
            self.assertEqual(rc, 2)
            self.assertIn("supports only --json or plain text", err)
            command.assert_not_called()

        calls = []

        async def fake_audit(limit):
            calls.append(limit)
            return 9

        with mock.patch.object(Tdox, "audit_wmn", side_effect=fake_audit):
            self.assertEqual(self._main("--audit", "3")[0], 9)
            self.assertEqual(calls, [3])
            rc, _, err = self._main("--audit", "3", "alice")
            self.assertEqual(rc, 2)
            self.assertIn("--audit does not take a target", err)
            rc, _, err = self._main("--audit", "3", "--no-wmn")
            self.assertEqual(rc, 2)
            self.assertIn("needs WhatsMyName", err)
            self.assertEqual(calls, [3])

    def test_main_dispatches_dossier_trace_and_tool(self):
        with mock.patch.object(Tdox, "dossier_command",
                               return_value=5) as dossier, \
                mock.patch.object(Tdox, "trace_command",
                                  return_value=6) as trace, \
                mock.patch.object(Tdox, "run_tool",
                                  return_value=4) as tool:
            self.assertEqual(self._main("alice", "--dossier")[0], 5)
            dossier.assert_called_once_with("alice", "username")
            dossier.reset_mock()
            self.assertEqual(
                self._main("8.8.8.8", "--type", "ip", "--dossier")[0], 5)
            dossier.assert_called_once_with("8.8.8.8", "ip")
            self.assertEqual(
                self._main("alice", "--trace", "--depth", "4")[0], 6)
            trace.assert_called_once_with("alice", "username", 4)
            self.assertEqual(self._main("alice", "--tool", "github")[0], 4)
            tool.assert_called_once_with("github", "alice", "username")

    def test_main_validation_errors_before_work(self):
        Tdox.CFG = Tdox.Config(quiet=True)
        with mock.patch.object(Tdox, "run_single",
                               side_effect=AssertionError("no scan")), \
                mock.patch.object(Tdox, "run_watch",
                                  side_effect=AssertionError("no watch")):
            rc, _, err = self._main("not-an-ip", "--type", "ip")
            self.assertEqual(rc, 2)
            self.assertIn("invalid IP address", err)
            rc, _, err = self._main("bad name")
            self.assertEqual(rc, 2)
            self.assertIn("username must be", err)
            rc, _, err = self._main("alice", "--watch", "30",
                                   "--json", str(self.dir / "x.json"))
            self.assertEqual(rc, 2)
            self.assertIn("cannot be combined with batch input", err)
            input_file = self.dir / "targets.txt"
            input_file.write_text("alice\n", encoding="utf-8")
            rc, _, err = self._main("--input", str(input_file),
                                   "--html", "out.html")
            self.assertEqual(rc, 2)
            self.assertIn("--html and --md need a single target", err)

    def test_main_offline_commands_never_touch_network(self):
        with mock.patch.object(Tdox, "self_update_command",
                               wraps=Tdox.self_update_command), \
                mock.patch.object(Tdox.urllib.request, "urlopen",
                                  side_effect=AssertionError("network")):
            rc, _, err = self._main("--update", "--offline")
            self.assertEqual(rc, 2)
            self.assertIn("--update needs network access", err)
            rc, _, err = self._main("alice", "--trace", "--offline")
            self.assertEqual(rc, 2)
            self.assertIn("--trace needs network access", err)
            rc, _, err = self._main("alice", "--tool", "github",
                                    "--offline")
            self.assertEqual(rc, 2)
            self.assertIn("--tool needs network access", err)
            rc, _, err = self._main("8.8.8.8", "--type", "ip",
                                    "--tool", "github", "--offline")
            self.assertEqual(rc, 2)
            self.assertIn("github does not take a ip target", err)

    def test_main_run_single_flow_and_exit_codes(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        case.hits = [Tdox.Hit("github", "profile", "alice",
                              confidence=90)]
        stream = Tdox.Stream()
        calls = []

        def fake_single(conn, target, target_type):
            calls.append((target, target_type))
            return case, stream

        with mock.patch.object(Tdox, "run_single",
                               side_effect=fake_single), \
                mock.patch.object(Tdox, "boot") as boot, \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "report") as rep, \
                mock.patch.object(Tdox, "_export_single") as export, \
                mock.patch.object(Tdox, "notify_change") as notify:
            rc, out, err = self._main("alice")
            self.assertEqual(rc, 0, err)
            self.assertEqual(calls, [("alice", "username")])
            self.assertEqual((out, err), ("", ""))
            boot.assert_not_called()
            board.assert_called_once_with(case)
            rep.assert_called_once_with(case, stream)
            export.assert_called_once_with(case, stream)
            notify.assert_called_once_with(case, stream)

            rc, _, _ = self._main("alice", "--fail-on-hit")
            self.assertEqual(rc, 3)
            rc, _, _ = self._main("alice", "--fail-on-change")
            self.assertEqual(rc, 0)
            stream.diff_new = [Tdox.Hit("x", "profile", "new")]
            rc, _, _ = self._main("alice", "--fail-on-change")
            self.assertEqual(rc, 4)
            rc, _, _ = self._main("alice", "--fail-on-hit",
                                  "--fail-on-change")
            self.assertEqual(rc, 3)
            stream.diff_new = []
            stream.changes = [{"source": "github", "field": "followers",
                               "before": 1, "after": 2}]
            rc, _, _ = self._main("alice", "--fail-on-change")
            self.assertEqual(rc, 4)
        self.assertTrue((self.data / "cases.db").exists())

        def failing_single(conn, target, target_type):
            raise RuntimeError("boom")

        with mock.patch.object(Tdox, "run_single",
                               side_effect=failing_single), \
                mock.patch.object(Tdox, "boot"), \
                mock.patch.object(Tdox, "render_board"), \
                mock.patch.object(Tdox, "report"), \
                mock.patch.object(Tdox, "_export_single"), \
                mock.patch.object(Tdox, "notify_change"):
            rc, _, err = self._main("alice")
        self.assertEqual(rc, 1)
        self.assertIn("error: boom", err)

    def test_main_run_single_no_hits_returns_zero(self):
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "run_single",
                               return_value=(case, stream)), \
                mock.patch.object(Tdox, "boot"), \
                mock.patch.object(Tdox, "render_board"), \
                mock.patch.object(Tdox, "report"), \
                mock.patch.object(Tdox, "_export_single"), \
                mock.patch.object(Tdox, "notify_change"):
            rc, _, err = self._main("alice", "--fail-on-hit",
                                    "--fail-on-change")
        self.assertEqual(rc, 0, err)

    def test_main_batch_skips_invalid_and_writes_json(self):
        input_file = self.dir / "targets.txt"
        input_file.write_text(
            "alice\nnot a valid name!\n\n bob \nalice\n"
            "https://example.com\n", encoding="utf-8")
        case = Tdox.Case("c1", "alice", "username", "2026-01-01")
        stream = Tdox.Stream()
        seen = []

        def fake_batch(conn, targets):
            seen.extend(targets)
            return 0, [(case, stream)]

        with mock.patch.object(Tdox, "run_batch",
                               side_effect=fake_batch), \
                mock.patch.object(Tdox, "boot"), \
                mock.patch.object(Tdox, "_export_batch") as export:
            rc, _, err = self._main(
                "--input", str(input_file), "--json", str(self.dir / "o"))
        self.assertEqual(rc, 0, err)
        self.assertEqual(seen, [("alice", "username"),
                                ("bob", "username"),
                                ("https://example.com", "url")])
        export.assert_called_once_with([(case, stream)])
        self.assertIn("skip not a valid name!", err)

        with mock.patch.object(Tdox, "run_batch",
                               side_effect=fake_batch), \
                mock.patch.object(Tdox, "boot"):
            rc, out, err = self._main(
                "--input", str(input_file), "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["results"][0]["target"], "alice")

    def test_main_batch_without_valid_targets_returns_two(self):
        input_file = self.dir / "bad.txt"
        input_file.write_text("bad name!\n\n", encoding="utf-8")
        with mock.patch.object(Tdox, "run_batch",
                               side_effect=AssertionError("no batch")):
            rc, _, err = self._main("--input", str(input_file))
        self.assertEqual(rc, 2)
        self.assertIn("no valid targets in input file", err)

    def test_main_target_inputs_dispatch_forms(self):
        with mock.patch.object(Tdox, "trace_command",
                               return_value=6) as trace:
            rc, _, _ = self._main("alice", "--trace")
            self.assertEqual(rc, 6)
            trace.assert_called_once_with("alice", "username", 2)
            rc, _, _ = self._main("alice", "--trace", "--deep")
            self.assertEqual(rc, 6)
            trace.assert_called_with("alice", "username", 3)


if __name__ == "__main__":
    unittest.main()
