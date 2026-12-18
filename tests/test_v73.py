"""Checks for v73: CDN-aware IPs, direct social menu keys and trace."""

import asyncio
import contextlib
import io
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


class FakeStream:
    def __init__(self):
        self.hits = []
        self.site_results = {}

    async def emit(self, hit):
        self.hits.append(hit)

    async def site_done(self, name, reason):
        self.site_results[name] = reason


class DummySession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class CdnIpTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_static_cloudflare_returns_only_cdn_edge_hit(self):
        for ip in ("104.26.15.116", "172.67.73.131",
                   "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                stream = FakeStream()
                with mock.patch.object(
                        Tdox, "fetch_page",
                        side_effect=AssertionError("no network")) as fetch:
                    hits = await Tdox.ip_full(None, ip, stream)
                fetch.assert_not_called()
                self.assertEqual([hit.source for hit in hits], ["cdn"])
                self.assertEqual([hit.source for hit in stream.hits],
                                 ["cdn"])
                hit = hits[0]
                self.assertEqual(hit.extra["cdn"], "Cloudflare")
                self.assertTrue(hit.extra["origin_hidden"])
                self.assertTrue(hit.extra["location_is_datacenter"])
                self.assertIn("not the user's IP", hit.detail)
                self.assertNotIn("Newark", hit.detail)
                self.assertNotIn("San Francisco", hit.detail)

    async def test_cloudflare_resolve_is_marked_and_skips_geo(self):
        async def fake_doh(session, name, rtype, limiter=None):
            if name == "guns.lol" and rtype == "A":
                return ["104.26.15.116"]
            return []

        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh):
            hits = await Tdox.ip_lookup(None, "guns.lol", FakeStream())
        self.assertEqual([hit.source for hit in hits],
                         ["resolve", "cdn"])
        self.assertEqual(hits[0].title, "104.26.15.116")
        self.assertEqual(hits[0].extra["cdn"], "Cloudflare")
        self.assertIn("CDN edge", hits[0].detail)
        self.assertNotIn("geo-consensus",
                         [hit.source for hit in hits])
        case = Tdox.Case("c", "guns.lol", "domain", "")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"], [])
        self.assertIn("Cloudflare CDN edge", dossier["summary"])
        self.assertEqual(Tdox.trace_candidates(hits, "guns.lol")["ip"],
                         [])

    async def test_dynamic_cdn_flags_geo_and_skips_unrelated_hosts(self):
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            if "ipwho.is" in url:
                return Tdox.Page(200, json.dumps({
                    "success": True, "city": "Frankfurt",
                    "region": "Hesse", "country": "Germany",
                    "country_code": "DE",
                    "connection": {"isp": "Fastly, Inc.",
                                   "org": "Fastly, Inc.",
                                   "asn": 54113}}), url,
                    "application/json")
            return Tdox.Page(404, "", url, "text/plain")

        async def forbidden(*args, **kwargs):
            raise AssertionError("must not run for a CDN edge IP")

        with mock.patch.object(
                Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "reverse_dns", new=forbidden), \
                mock.patch.object(Tdox, "reverse_ip_hosts", new=forbidden), \
                mock.patch.object(Tdox, "dnsbl_check", new=forbidden):
            hits = await Tdox.ip_full(None, "151.101.1.69", FakeStream())
        sources = [hit.source for hit in hits]
        self.assertIn("cdn", sources)
        self.assertIn("geo-consensus", sources)
        cdn = [hit for hit in hits if hit.source == "cdn"][0]
        self.assertEqual(cdn.extra["cdn"], "Fastly")
        consensus = [hit for hit in hits
                     if hit.source == "geo-consensus"][0]
        self.assertEqual(consensus.extra["cdn"], "Fastly")
        self.assertTrue(consensus.extra["location_is_datacenter"])
        self.assertLessEqual(consensus.confidence, 65)
        self.assertIn("CDN edge", consensus.detail)
        geo_hits = [hit for hit in hits
                    if hit.source not in ("cdn", "geo-consensus")]
        self.assertTrue(geo_hits)
        for hit in geo_hits:
            self.assertEqual(hit.extra.get("cdn"), "Fastly")
            self.assertIn("Fastly CDN edge", hit.detail)
        for url in calls:
            for bad in ("shodan", "greynoise", "hackertarget",
                        "reverse-ip", "dnsbl"):
                self.assertNotIn(bad, url.lower())
        case = Tdox.Case("c", "151.101.1.69", "ip", "")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"], [])
        self.assertTrue(dossier["found"])
        self.assertIn("Fastly CDN edge", dossier["summary"])
        self.assertIn("Fastly CDN edge", dossier["geo_note"])

    def test_cdn_edge_addresses_are_not_pivoted_or_traced(self):
        hits = [
            Tdox.Hit("dns", "domain", "guns.lol",
                     detail="A 104.26.15.116  AAAA 2606:4700::1",
                     extra={"A": ["104.26.15.116"]}),
            Tdox.Hit("resolve", "ip", "172.67.73.131",
                     detail="guns.lol resolves to Cloudflare CDN edge "
                            "(not origin IP)",
                     extra={"A": ["172.67.73.131"], "cdn": "Cloudflare",
                            "origin_hidden": True}),
            Tdox.Hit("web-profile", "profile", "alice",
                     detail="mirror 1.2.3.4 and 104.26.15.116"),
            Tdox.Hit("hudsonrock", "profile", "alice",
                     detail="infostealer record",
                     extra={"ip": "104.26.15.116"}),
            Tdox.Hit("geo-consensus", "ip", "151.101.1.69",
                     detail="Fastly CDN edge",
                     extra={"cdn": "Fastly",
                            "location_is_datacenter": True}),
        ]
        buckets = Tdox._pivot_buckets(hits)
        self.assertEqual(buckets["ip"], ["1.2.3.4"])
        self.assertEqual(buckets["domain"], [])
        traced = Tdox.trace_candidates(hits, "guns.lol")
        self.assertEqual([item["value"] for item in traced["ip"]],
                         ["1.2.3.4"])

    def test_cdn_ip_dossier_has_no_datacenter_location(self):
        hit = Tdox.Hit("cdn", "ip", "104.26.15.116",
                       detail="Cloudflare CDN edge — shared proxy address",
                       confidence=95,
                       extra={"cdn": "Cloudflare", "origin_hidden": True,
                              "location_is_datacenter": True})
        case = Tdox.Case("c", "104.26.15.116", "ip", "")
        case.hits = [hit]
        dossier = Tdox.build_identity(case)
        self.assertTrue(dossier["found"])
        self.assertEqual(dossier["locations"], [])
        self.assertIn("Cloudflare CDN edge", dossier["summary"])
        self.assertIn("Cloudflare CDN edge", dossier["verdict"])
        self.assertIn("no user location is claimed", dossier["geo_note"])


class MenuSocialTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.TOKEN_FILE,
                    Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE,
                    Tdox.COLOR)
        Tdox.OUTDIR = self.dir / "data"
        Tdox.OUTDIR.mkdir(parents=True, exist_ok=True)
        Tdox.CASE_DB = Tdox.OUTDIR / "cases.db"
        Tdox.TOKEN_FILE = Tdox.OUTDIR / "discord_token"
        Tdox.SPOTIFY_KEY_FILE = Tdox.OUTDIR / "spotify_key.json"
        Tdox.SPOTIFY_TOKEN_FILE = Tdox.OUTDIR / "spotify_token.json"
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)
        self.conn = Tdox.db_init()

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.TOKEN_FILE,
         Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE,
         Tdox.COLOR) = self.old
        self.tmp.cleanup()

    @staticmethod
    def _capture(func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            result = func(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()

    def test_toolkit_and_handle_parsing(self):
        for name in ("facebook", "instagram", "snapchat"):
            self.assertIn(name, Tdox.TOOLKIT)
            self.assertIn("username", Tdox.TOOLKIT[name]["kinds"])
        self.assertEqual(
            Tdox._menu_social_handle(
                "facebook", "https://www.facebook.com/NASA/"), "NASA")
        self.assertEqual(
            Tdox._menu_social_handle(
                "facebook",
                "https://www.facebook.com/profile.php?id=100044123456789"),
            "100044123456789")
        self.assertEqual(Tdox._menu_social_handle("instagram", "@nasa"),
                         "nasa")
        self.assertEqual(
            Tdox._menu_social_handle(
                "instagram", "https://instagram.com/nasa/?hl=en"), "nasa")
        self.assertEqual(
            Tdox._menu_social_handle(
                "snapchat", "https://www.snapchat.com/add/nasa"),
            "nasa")
        self.assertEqual(Tdox._menu_social_handle("snapchat", "@nasa"),
                         "nasa")
        for platform, value in (
                ("facebook", "https://facebook.com/"),
                ("instagram", "https://instagram.com/p/abc123/"),
                ("snapchat", "https://www.snapchat.com/add/"),
                ("snapchat", "spotlight"),
                ("facebook", "bad handle"),
                ("twitter", "nasa")):
            self.assertEqual(
                Tdox._menu_social_handle(platform, value), "",
                (platform, value))

    def test_menu_shows_and_dispatches_direct_social_keys(self):
        with mock.patch.object(Tdox, "discord_token_source",
                               return_value=""), \
                mock.patch.object(Tdox, "_ask", return_value="q"):
            _, out, _ = self._capture(Tdox.menu, self.conn)
        self.assertIn("1  new investigation", out)
        for text in ("f  facebook", "i  instagram", "s  snapchat"):
            self.assertNotIn(text, out)
        table = {
            "f": "facebook", "fb": "facebook", "facebook": "facebook",
            "i": "instagram", "ig": "instagram", "insta": "instagram",
            "instagram": "instagram",
            "s": "snapchat", "snap": "snapchat", "snapchat": "snapchat",
        }
        for key, platform in table.items():
            with self.subTest(key=key):
                with mock.patch.object(Tdox, "_direct_social") as direct, \
                        mock.patch.object(
                            Tdox, "discord_token_source",
                            return_value=""), \
                        mock.patch.object(Tdox, "_ask",
                                          side_effect=[key, "q"]):
                    self._capture(Tdox.menu, self.conn)
                direct.assert_called_once_with(self.conn, platform)

    def test_help_mentions_direct_lookups_and_case_trace(self):
        with mock.patch.object(Tdox, "_pause"):
            _, out, _ = self._capture(Tdox._help_screen)
        self.assertIn("f facebook", out)
        self.assertIn("i instagram", out)
        self.assertIn("s snapchat", out)
        self.assertIn("t) trace", out)

    def test_direct_social_runs_lookup_saves_case_and_opens_trace_menu(self):
        table = (
            ("facebook", "https://www.facebook.com/NASA/", "NASA",
             "facebook_lookup"),
            ("instagram", "https://instagram.com/nasa/?hl=en", "nasa",
             "instagram_lookup"),
            ("snapchat", "https://www.snapchat.com/add/nasa", "nasa",
             "snapchat_full"),
        )
        for platform, raw, handle, func_name in table:
            with self.subTest(platform=platform):
                calls = []

                async def fake_lookup(session, value, stream, limiter=None,
                                      _platform=platform, _calls=calls):
                    _calls.append(value)
                    return [Tdox.Hit(
                        _platform, "profile:social",
                        f"{_platform} public name",
                        detail="followers=10  bio=hello",
                        url=f"https://example.test/{_platform}/{value}",
                        confidence=90,
                        extra={"username": value, "bio": "hello",
                               "followers": "10"})]

                with mock.patch.object(Tdox, func_name,
                                       new=fake_lookup), \
                        mock.patch.object(
                            Tdox.aiohttp, "ClientSession",
                            return_value=DummySession()), \
                        mock.patch.object(Tdox, "_ask", return_value=raw), \
                        mock.patch.object(Tdox, "_pause") as pause, \
                        mock.patch.object(Tdox, "render_board") as board, \
                        mock.patch.object(Tdox, "_case_actions") as actions:
                    _, out, _ = self._capture(
                        Tdox._direct_social, self.conn, platform)
                self.assertEqual(calls, [handle])
                self.assertIn(f"target   {handle}", out)
                self.assertIn(f"source   {platform} direct", out)
                board.assert_called_once()
                pause.assert_called_once()
                actions.assert_called_once()
                self.assertIs(actions.call_args[0][0], self.conn)
                saved = [case for case in Tdox.load_cases(self.conn)
                         if case.target == handle]
                self.assertTrue(saved)
                self.assertEqual(len(saved[-1].hits), 1)
                self.assertEqual(saved[-1].hits[0].source, platform)

    def test_direct_social_rejects_invalid_or_cancelled_input(self):
        with mock.patch.object(Tdox, "_ask",
                               return_value="https://instagram.com/p/abc/"), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "instagram_lookup") as lookup, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            _, out, _ = self._capture(
                Tdox._direct_social, self.conn, "instagram")
        self.assertIn("invalid instagram handle", out)
        pause.assert_called_once()
        lookup.assert_not_called()
        actions.assert_not_called()
        for raw in (None, "b", "back", "q", ""):
            with self.subTest(raw=raw):
                with mock.patch.object(Tdox, "_ask",
                                       return_value=raw), \
                        mock.patch.object(
                            Tdox, "facebook_lookup") as lookup, \
                        mock.patch.object(Tdox, "_pause") as pause:
                    self._capture(
                        Tdox._direct_social, self.conn, "facebook")
                lookup.assert_not_called()
                pause.assert_not_called()
        # A direct lookup with zero hits is still saved and reported
        # honestly, without inventing a profile.
        async def empty_lookup(session, value, stream, limiter=None):
            return []

        with mock.patch.object(Tdox, "snapchat_full",
                               new=empty_lookup), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=DummySession()), \
                mock.patch.object(Tdox, "_ask", return_value="nobody"), \
                mock.patch.object(Tdox, "_pause"), \
                mock.patch.object(Tdox, "render_board"), \
                mock.patch.object(Tdox, "_case_actions"):
            _, out, _ = self._capture(
                Tdox._direct_social, self.conn, "snapchat")
        self.assertIn("no public profile found", out)

    def test_every_case_type_has_trace_action(self):
        self.assertTrue(set(Tdox.TARGET_TYPES.values())
                        <= set(Tdox.TRACE_NODE_KINDS))
        for target_type in Tdox.TRACE_NODE_KINDS:
            with self.subTest(target_type=target_type):
                case = Tdox.Case("c-" + target_type, "alice",
                                 target_type, "2026-01-01 00:00:00")
                with mock.patch.object(
                        Tdox, "_ask", side_effect=["t", "b"]), \
                        mock.patch.object(
                            Tdox, "trace_command",
                            return_value=0) as trace, \
                        mock.patch.object(Tdox, "_pause") as pause:
                    _, out, _ = self._capture(
                        Tdox._case_actions, self.conn, case)
                trace.assert_called_once_with(
                    "alice", target_type, Tdox.CFG.depth, conn=self.conn)
                pause.assert_called_once()
                self.assertIn("t) trace", out)
                self.assertIn("p) pin", out)

    def test_trace_action_reports_error_and_pin_false_prompt(self):
        case = Tdox.Case("c", "alice", "username", "2026-01-01 00:00:00")
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["t", "b"]), \
                mock.patch.object(Tdox, "trace_command",
                                  return_value=2) as trace, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(
                Tdox._case_actions, self.conn, case, pin=False)
        trace.assert_called_once_with(
            "alice", "username", Tdox.CFG.depth, conn=self.conn)
        pause.assert_called_once()
        self.assertIn("t) trace", out)
        self.assertNotIn("p) pin", out)
        self.assertIn("trace stopped (exit 2)", out)


class TraceCommandTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB)
        Tdox.OUTDIR = self.dir
        Tdox.CASE_DB = self.dir / "cases.db"
        Tdox.CFG = Tdox.Config(quiet=False, no_banner=True, cache_ttl=0)
        self.conn = Tdox.db_init()

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB = self.old
        self.tmp.cleanup()

    def test_trace_command_saves_case_when_conn_is_given(self):
        hit = Tdox.Hit("github", "profile", "alice",
                       detail="name=Alice", confidence=90,
                       extra={"username": "alice", "name": "Alice"})
        steps = [{"kind": "username", "value": "alice",
                  "depth": 0, "hits": 1}]

        async def fake_chain(session, target, target_type, stream,
                             limiter, depth, deep):
            return [hit], steps

        with mock.patch.object(Tdox.aiohttp, "ClientSession",
                               return_value=DummySession()), \
                mock.patch.object(Tdox, "trace_chain", new=fake_chain), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "export_hits_csv") as csv_out:
            code = Tdox.trace_command("alice", "username", 1,
                                      conn=self.conn)
        self.assertEqual(code, 0)
        board.assert_called_once()
        csv_out.assert_called_once()
        cases = Tdox.load_cases(self.conn)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].target, "alice")
        self.assertEqual(cases[0].target_type, "username")
        self.assertEqual(cases[0].trace, steps)
        self.assertEqual([item.source for item in cases[0].hits],
                         ["github"])

    def test_trace_command_without_conn_keeps_cli_behavior(self):
        async def fake_chain(session, target, target_type, stream,
                             limiter, depth, deep):
            return [], []

        with mock.patch.object(Tdox.aiohttp, "ClientSession",
                               return_value=DummySession()), \
                mock.patch.object(Tdox, "trace_chain", new=fake_chain), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "export_hits_csv") as csv_out:
            code = Tdox.trace_command("alice", "username", 1)
        self.assertEqual(code, 0)
        board.assert_called_once()
        csv_out.assert_called_once()
        self.assertEqual(Tdox.load_cases(self.conn), [])


if __name__ == "__main__":
    unittest.main()
