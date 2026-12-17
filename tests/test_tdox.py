"""Focused checks for the TDOX verification path.

Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

import aiohttp
from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


BIG = "profile content " * 200


def page(title: str = "", body: str = "", status: int = 200,
         headers: dict | None = None) -> web.Response:
    html = f"<!doctype html><html><head><title>{title}</title></head>" \
           f"<body>{body}{BIG}</body></html>"
    return web.Response(text=html, status=status, content_type="text/html",
                        headers=headers or {})


class SignalTests(unittest.TestCase):
    def test_meta_content_before_property(self):
        html = ('<html><head><meta content="alice on Example" '
                'property="og:title"></head><body></body></html>')
        self.assertEqual(Tdox._get_meta(html, "og:title"), "alice on Example")

    def test_meta_single_quotes(self):
        html = "<meta name='description' content='hello world'>"
        self.assertEqual(Tdox._get_meta(html, "description"), "hello world")

    def test_username_token_boundary(self):
        self.assertTrue(Tdox._name_in("alice", "alice · Example"))
        self.assertFalse(Tdox._name_in("alice", "malice · Example"))

    def test_extract_bio(self):
        html = '<meta property="og:description" content="bio here">'
        self.assertEqual(Tdox.extract_bio(html), "bio here")

    def test_extract_emails_skips_images(self):
        text = "contact me@mail.co logo@2x.png noreply@site.io"
        self.assertEqual(Tdox.extract_emails(text), ["me@mail.co"])

    def test_extract_ips_skips_private(self):
        text = "10.0.0.1 and 8.8.8.8 and 999.1.1.1"
        self.assertEqual(Tdox.extract_ips(text), ["8.8.8.8"])

    def test_validate_username(self):
        self.assertEqual(Tdox.validate_target("a.b_c-1", "username"),
                         "a.b_c-1")
        for bad in ("a/b", "a b", "", "-leading"):
            with self.assertRaises(ValueError):
                Tdox.validate_target(bad, "username")

    def test_validate_private_ip(self):
        with self.assertRaises(ValueError):
            Tdox.validate_target("10.0.0.1", "ip")

    def test_detect_target_type(self):
        self.assertEqual(Tdox.detect_target_type("123456789012345678"),
                         "discord_id")
        self.assertEqual(Tdox.detect_target_type("me@example.com"), "email")
        self.assertEqual(Tdox.detect_target_type("8.8.8.8"), "ip")
        self.assertEqual(Tdox.detect_target_type("example.com"), "domain")
        self.assertEqual(Tdox.detect_target_type("octocat"), "username")


class DbTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db, old_out = Tdox.CASE_DB, Tdox.OUTDIR
            Tdox.CASE_DB = Path(tmp) / "cases.db"
            Tdox.OUTDIR = Path(tmp)
            try:
                conn = Tdox.db_init()
                case = Tdox.Case("abc123", "alice", "username",
                                 "2026-01-01 00:00:00")
                case.hits = [Tdox.Hit("github", "profile", "alice",
                                      confidence=90)]
                Tdox.save_case(conn, case)
                loaded = Tdox.load_cases(conn)
                self.assertEqual(len(loaded), 1)
                self.assertEqual(loaded[0].target, "alice")
                self.assertEqual(len(loaded[0].hits), 1)
                self.assertEqual(loaded[0].hits[0].confidence, 90)
                conn.close()
            finally:
                Tdox.CASE_DB, Tdox.OUTDIR = old_db, old_out


class CheckSiteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, timeout=5, retries=0,
                               cache_ttl=0)
        self.stream = Tdox.Stream()
        self.limiter = Tdox.HostLimiter(2)
        self.session = aiohttp.ClientSession()

        async def handler(request: web.Request) -> web.Response:
            path = request.path
            if path == "/alice":
                return page("alice (@alice) · GitHub", "<h1>alice</h1>")
            if path == "/h1only":
                return page("Profile · Example",
                            "<h1>alice</h1><nav>Sign in</nav>")
            if path == "/missing":
                return page("User not found · Example", "nothing")
            if path == "/echo":
                return page("Welcome · Example",
                            '<a href="/alice">profile</a>')
            if path == "/message":
                return page("Profile · Example", "welcome, alice")
            if path == "/trust":
                return page("alice · Profile", "member page for alice")
            if path == "/small":
                return web.Response(
                    text="<title>alice</title><h1>alice</h1>",
                    content_type="text/html")
            if path == "/login":
                return page("Log in to continue", "nothing")
            if path == "/redirect":
                raise web.HTTPFound("/login")
            if path == "/gone":
                return page("Gone", "nothing", status=404)
            if path == "/big":
                return web.Response(text="x" * 300_000,
                                    content_type="text/html")
            if path == "/huge":
                return web.Response(text="y" * (Tdox.MAX_BODY + 4096),
                                    content_type="text/html")
            return page("Home · Example", "welcome")

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handler)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await self.site.start()
        port = self.site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{port}"

    async def asyncTearDown(self):
        await self.session.close()
        await self.runner.cleanup()
        Tdox.CFG = self.old_cfg

    def make_site(self, path: str, **overrides) -> dict:
        site = {
            "name": "demo", "url_tpl": self.base + path, "url_main": "",
            "probe_tpl": "", "check": "status", "presence": [],
            "absence": [], "category": "other", "method": "GET",
            "headers": {}, "payload": {},
        }
        site.update(overrides)
        return site

    async def test_full_body_read(self):
        page = await Tdox.fetch_page(
            self.session, "GET", self.base + "/big",
            limiter=self.limiter, use_cache=False, timeout=10)
        self.assertEqual(page.status, 200)
        self.assertEqual(len(page.body), 300_000)

    async def test_body_cap(self):
        page = await Tdox.fetch_page(
            self.session, "GET", self.base + "/huge",
            limiter=self.limiter, use_cache=False, timeout=10)
        self.assertEqual(page.status, 200)
        self.assertEqual(len(page.body), Tdox.MAX_BODY)

    async def test_body_cap_can_be_raised_for_large_pages(self):
        page = await Tdox.fetch_page(
            self.session, "GET", self.base + "/huge",
            limiter=self.limiter, use_cache=False, timeout=10,
            max_bytes=Tdox.MAX_BODY * 2)
        self.assertEqual(page.status, 200)
        self.assertEqual(len(page.body), Tdox.MAX_BODY + 4096)

    async def test_profile_hit(self):
        hit = await Tdox.check_site(self.session, self.make_site("/alice"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNotNone(hit)
        self.assertGreaterEqual(hit.confidence, 70)

    async def test_h1_signal_beats_footer_login_link(self):
        hit = await Tdox.check_site(self.session, self.make_site("/h1only"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNotNone(hit)

    async def test_soft_404_title_rejected(self):
        hit = await Tdox.check_site(self.session, self.make_site("/missing"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNone(hit)
        self.assertIn("soft-404", self.stream.reject_reasons)

    async def test_url_echo_only_rejected(self):
        hit = await Tdox.check_site(self.session, self.make_site("/echo"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNone(hit)

    async def test_message_check_accepts_presence(self):
        site = self.make_site("/message", check="message", presence=["alice"])
        hit = await Tdox.check_site(self.session, site, "alice",
                                    self.limiter_as_sem(), self.stream,
                                    self.limiter)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.confidence, 72)

    async def test_message_check_without_rules_uses_signals(self):
        site = self.make_site("/alice", check="message")
        hit = await Tdox.check_site(self.session, site, "alice",
                                    self.limiter_as_sem(), self.stream,
                                    self.limiter)
        self.assertIsNotNone(hit)

    async def test_trust_list_accepts_200(self):
        site = self.make_site("/trust", name="github")
        hit = await Tdox.check_site(self.session, site, "alice",
                                    self.limiter_as_sem(), self.stream,
                                    self.limiter)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.confidence, 88)

    async def test_small_page_with_title_accepted(self):
        hit = await Tdox.check_site(self.session, self.make_site("/small"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNotNone(hit)

    async def test_login_wall_rejected(self):
        hit = await Tdox.check_site(self.session, self.make_site("/login"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNone(hit)
        self.assertIn("login-wall", self.stream.reject_reasons)

    async def test_redirect_to_login_rejected(self):
        hit = await Tdox.check_site(self.session, self.make_site("/redirect"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNone(hit)
        self.assertIn("redirect-home", self.stream.reject_reasons)

    async def test_404_rejected(self):
        hit = await Tdox.check_site(self.session, self.make_site("/gone"),
                                    "alice", self.limiter_as_sem(),
                                    self.stream, self.limiter)
        self.assertIsNone(hit)
        self.assertIn("not-found", self.stream.reject_reasons)

    def limiter_as_sem(self):
        import asyncio
        return asyncio.Semaphore(4)


if __name__ == "__main__":
    unittest.main()
