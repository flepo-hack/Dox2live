"""Regression tests for v76: broader social coverage and fewer dead sites."""

import asyncio
import contextlib
import inspect
import io
import json
import ssl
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
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               retries=0, timeout=5.0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg


class RegistryPriorityTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               retries=0, timeout=5.0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_wmn_replaces_maigret_and_bundled_duplicates(self):
        maigret = {
            "engines": {},
            "sites": {
                "ExampleSite": {
                    "url": "https://example.test/{username}",
                    "checkType": "status_code",
                },
            },
        }
        wmn = {
            "sites": [
                {"name": "ExampleSite",
                 "uri_check": "https://example.test/api/{account}",
                 "uri_pretty": "https://example.test/u/{account}",
                 "e_code": 200, "e_string": "member since",
                 "m_code": 404, "m_string": "missing", "cat": "social"},
                {"name": "GitHub (User)",
                 "uri_check": "https://api.github.com/users/{account}",
                 "uri_pretty": "https://github.com/{account}",
                 "e_code": 200, "e_string": '"id":',
                 "m_code": 404, "m_string": "", "cat": "coding"},
            ],
        }
        with mock.patch.object(Tdox, "fetch_maigret_data",
                               new=mock.AsyncMock(return_value=maigret)), \
                mock.patch.object(Tdox, "fetch_wmn_data",
                                  new=mock.AsyncMock(return_value=wmn)):
            sites = await Tdox.load_sites(None, Tdox.Stream(), full=True)
        names = [site["name"] for site in sites]
        self.assertEqual(names.count("ExampleSite"), 1)
        example = next(site for site in sites
                       if site["name"] == "ExampleSite")
        self.assertEqual(example["registry"], "wmn")
        self.assertEqual(example["url_tpl"], "https://example.test/u/{u}")
        self.assertEqual(example["probe_tpl"],
                         "https://example.test/api/{u}")
        github = next(site for site in sites
                      if site["name"] == "GitHub (User)")
        self.assertEqual(github["registry"], "wmn")
        self.assertNotIn("github", names)
        self.assertEqual(len(sites), len(Tdox.dedupe_sites(sites)))

    async def test_wmn_url_collision_replaces_maigret_not_dropped(self):
        maigret = {
            "engines": {},
            "sites": {
                "OldName": {
                    "url": "https://same.test/{username}",
                    "checkType": "status_code",
                },
            },
        }
        wmn = {"sites": [{
            "name": "NewName",
            "uri_check": "https://same.test/api/{account}",
            "uri_pretty": "https://same.test/{account}",
            "e_code": 200, "e_string": "member since",
            "m_code": 404, "m_string": "missing", "cat": "social",
        }]}
        with mock.patch.object(Tdox, "fetch_maigret_data",
                               new=mock.AsyncMock(return_value=maigret)), \
                mock.patch.object(Tdox, "fetch_wmn_data",
                                  new=mock.AsyncMock(return_value=wmn)):
            sites = await Tdox.load_sites(None, Tdox.Stream(), full=True)
        names = [site["name"] for site in sites]
        self.assertIn("NewName", names)
        self.assertNotIn("OldName", names)
        self.assertEqual(Tdox._site_url_key(next(
            site for site in sites if site["name"] == "NewName")),
            "https://same.test/{u}")

    def test_dedupe_sites_prefers_wmn_and_understands_username_placeholder(self):
        sites = [
            {"name": "old", "url_tpl": "https://x.test/{username}",
             "registry": "maigret"},
            {"name": "new", "url_tpl": "https://x.test/{u}",
             "registry": "wmn"},
            {"name": "plain", "url_tpl": "https://y.test/{u}"},
        ]
        deduped = Tdox.dedupe_sites(sites)
        self.assertEqual([site["name"] for site in deduped],
                         ["new", "plain"])

    def test_dedupe_sites_keeps_distinct_wmn_checks_with_same_url(self):
        shared = "https://{u}.wordpress.com"
        sites = [
            {"name": "WordPress.com (Deleted)", "url_tpl": shared,
             "probe_tpl": "https://api.test/{u}", "registry": "wmn"},
            {"name": "WordPress.com (Private)", "url_tpl": shared,
             "probe_tpl": "https://api.test/{u}", "registry": "wmn"},
            {"name": "WordPress.com (Public)", "url_tpl": shared,
             "probe_tpl": "https://api.test/{u}", "registry": "wmn"},
            {"name": "Old WordPress", "url_tpl": shared,
             "probe_tpl": "https://old.test/{u}", "registry": "maigret"},
        ]
        deduped = Tdox.dedupe_sites(sites)
        self.assertEqual([site["name"] for site in deduped], [
            "WordPress.com (Deleted)", "WordPress.com (Private)",
            "WordPress.com (Public)"])

    async def test_load_sites_keeps_multiple_wmn_checks_with_same_url(self):
        wmn = {"sites": [
            {"name": "Docker Hub (Organization)",
             "uri_check": "https://hub.test/v2/orgs/{account}/",
             "uri_pretty": "https://hub.test/u/{account}",
             "e_code": 200, "e_string": '"uuid":',
             "m_code": 404, "m_string": "not found", "cat": "code"},
            {"name": "Docker Hub (User)",
             "uri_check": "https://hub.test/v2/users/{account}/",
             "uri_pretty": "https://hub.test/u/{account}",
             "e_code": 200, "e_string": '"uuid":',
             "m_code": 404, "m_string": "not found", "cat": "code"},
        ]}
        with mock.patch.object(Tdox, "fetch_maigret_data",
                               new=mock.AsyncMock(return_value=None)), \
                mock.patch.object(Tdox, "fetch_wmn_data",
                                  new=mock.AsyncMock(return_value=wmn)):
            sites = await Tdox.load_sites(None, Tdox.Stream(), full=True)
        names = [site["name"] for site in sites]
        self.assertIn("Docker Hub (Organization)", names)
        self.assertIn("Docker Hub (User)", names)
        self.assertEqual(names.count("Docker Hub (User)"), 1)
        deduped = Tdox.dedupe_sites(sites)
        self.assertEqual([site["name"] for site in deduped],
                         [site["name"] for site in sites])


class JsonProfileTests(ConfigCase):

    def test_json_value_accepts_short_api_profile(self):
        ok, reason, confidence, _ = Tdox.verify_profile_signals(
            '{"username": "alice", "created": "2020"}', "alice",
            "https://api.test/users/alice", "https://api.test/users/alice",
            "demo", "application/json; charset=utf-8")
        self.assertTrue(ok)
        self.assertEqual(reason, "json-value")
        self.assertGreaterEqual(confidence, 76)

    def test_json_key_only_and_wrong_value_are_not_proof(self):
        for body in ('{"alice": 1}', '{"username": "bob"}'):
            with self.subTest(body=body):
                ok, reason, _, _ = Tdox.verify_profile_signals(
                    body, "alice", "https://api.test/users/alice",
                    "https://api.test/users/alice", "demo",
                    "application/json")
                self.assertFalse(ok)
                self.assertIn(reason, ("no-identity", "no-identity-signal"))


class JsonProfileAsyncTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               retries=0, timeout=5.0, strict=False)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_check_site_emits_json_api_profile(self):
        site = {"name": "demoapi", "url_tpl": "https://api.test/users/{u}",
                "url_main": "", "check": "status", "category": "code",
                "presence": [], "absence": []}
        page = Tdox.Page(200, '{"username": "alice", "id": 7}',
                         "https://api.test/users/alice",
                         "application/json")
        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=page)):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(1), stream)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.extra["verify"], "json-value")
        self.assertEqual(hit.url, "https://api.test/users/alice")


class WmnRobustnessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               retries=0, timeout=5.0, strict=False)
        Tdox._CANARY.clear()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def _check(self, site, page, username="alice"):
        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=page)):
            hit = await Tdox.check_site(
                None, site, username, asyncio.Semaphore(1), stream)
        return hit, stream

    async def test_wmn_inconclusive_with_strong_title_becomes_signal_hit(self):
        site = {"name": "wmntest", "url_tpl": "https://w.test/{u}",
                "url_main": "", "check": "wmn", "e_code": 200,
                "m_code": 404, "e_string": "old marker",
                "m_string": "missing", "category": "social",
                "registry": "wmn"}
        page = Tdox.Page(
            200, "<html><head><title>alice profile</title></head>"
                 "<body>new layout</body></html>",
            "https://w.test/alice", "text/html")
        hit, stream = await self._check(site, page)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.extra["verify"], "wmn-signal")
        self.assertEqual(hit.kind, "profile:social")
        self.assertLess(hit.confidence, 65)
        self.assertEqual(stream.site_results["wmntest"], "ok")

    async def test_canonical_url_alone_is_not_handle_proof(self):
        body = ('<html><head><link rel="canonical" '
                'href="https://www.kwai.com/@alice"></head>'
                '<body><title>Kwai</title></body></html>')
        self.assertFalse(Tdox._wmn_handle_proof(body, "alice"))
        self.assertTrue(Tdox._wmn_handle_proof(
            '<html><head><title>alice profile</title></head></html>',
            "alice"))

    async def test_wmn_signal_fallback_is_caught_by_canary_probes(self):
        Tdox.CFG.strict = True
        Tdox._CANARY.clear()
        site = {"name": "wmncatchall", "url_tpl": "https://w.test/{u}",
                "url_main": "", "check": "wmn", "e_code": 200,
                "m_code": 404, "e_string": "old marker",
                "m_string": "missing", "category": "social",
                "registry": "wmn"}

        async def fake_fetch(session, method, url, **kwargs):
            probe = url.rsplit("/", 1)[-1]
            return Tdox.Page(
                200, f"<title>{probe} profile</title>", url, "text/html")

        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "fetch_page", new=fake_fetch):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(1), stream)
        self.assertIsNone(hit)
        self.assertEqual(stream.site_results["wmncatchall"], "catch-all")

    async def test_wmn_home_redirect_is_rejected(self):
        site = {"name": "wmnhome", "url_tpl": "https://w.test/{u}",
                "url_main": "", "check": "wmn", "e_code": 200,
                "m_code": 404, "e_string": "member since",
                "m_string": "missing", "category": "social",
                "registry": "wmn"}
        page = Tdox.Page(200, "member since 2020", "https://w.test/",
                         "text/html")
        hit, stream = await self._check(site, page)
        self.assertIsNone(hit)
        self.assertEqual(stream.site_results["wmnhome"], "redirect-home")

    async def test_wmn_search_endpoint_is_marked_presence_not_profile(self):
        url = "https://www.google.com/search?q=site:example.test+alice"
        site = {"name": "wmngoogle", "url_tpl": url,
                "probe_tpl": "https://example.test/check/{u}",
                "url_main": "", "check": "wmn", "e_code": 200,
                "m_code": 404, "e_string": '"isAvailable":false',
                "m_string": "missing", "category": "other",
                "registry": "wmn"}
        page = Tdox.Page(200, '"isAvailable":false', url, "application/json")
        hit, _ = await self._check(site, page)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.kind, "presence")
        self.assertLessEqual(hit.confidence, 45)
        self.assertTrue(hit.extra["search_only"])
        self.assertTrue(hit.extra["weak_link"])

    async def test_message_site_home_redirect_is_rejected(self):
        site = {"name": "msghome", "url_tpl": "https://m.test/{u}",
                "url_main": "", "check": "message",
                "presence": ["profile here"], "absence": [],
                "category": "social"}
        page = Tdox.Page(200, "profile here", "https://m.test/", "text/html")
        hit, stream = await self._check(site, page)
        self.assertIsNone(hit)
        self.assertEqual(stream.site_results["msghome"], "redirect-home")


class FakeChunks:
    def __init__(self, body):
        self.body = body

    async def iter_chunked(self, size):
        yield self.body


class FakeResponse:
    def __init__(self, status=200, body=b"ok", charset="utf-8"):
        self.status = status
        self.body = body
        self.headers = {"Content-Type": "text/html; charset=utf-8"}
        self.charset = charset
        self.url = "https://x.test/final"
        self.content = FakeChunks(body)


class FakeContext:
    def __init__(self, result):
        self.result = result

    async def __aenter__(self):
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result

    async def __aexit__(self, *exc):
        return False


class ClientConnectorCertificateError(Tdox.aiohttp.ClientError):
    pass


class CertSession:
    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, dict(kwargs)))
        if len(self.calls) == 1:
            return FakeContext(ClientConnectorCertificateError("bad cert"))
        return FakeContext(FakeResponse())


class TlsFallbackTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0,
                               timeout=5.0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_cert_error_retries_anonymous_get_without_verification(self):
        session = CertSession()
        page = await Tdox.fetch_page(session, "GET", "https://x.test/a",
                                     use_cache=False)
        self.assertEqual(page.status, 200)
        self.assertEqual(page.body, "ok")
        self.assertEqual(len(session.calls), 2)
        self.assertNotIn("ssl", session.calls[0][2])
        self.assertIs(session.calls[1][2].get("ssl"), False)

    async def test_generic_ssl_handshake_error_also_retries(self):
        class ClientConnectorSSLError(Tdox.aiohttp.ClientError):
            pass

        class SSLSession(CertSession):
            def request(self, method, url, **kwargs):
                self.calls.append((method, url, dict(kwargs)))
                if len(self.calls) == 1:
                    return FakeContext(ClientConnectorSSLError("handshake"))
                return FakeContext(FakeResponse())

        session = SSLSession()
        page = await Tdox.fetch_page(session, "GET", "https://x.test/a",
                                     use_cache=False)
        self.assertEqual(page.status, 200)
        self.assertEqual(len(session.calls), 2)
        self.assertIs(session.calls[1][2].get("ssl"), False)

    async def test_sensitive_headers_do_not_use_insecure_retry(self):
        session = CertSession()
        with mock.patch.object(
                Tdox, "_urlopen_page",
                return_value=Tdox.Page(error="URLError")) as fallback:
            page = await Tdox.fetch_page(
                session, "GET", "https://x.test/a",
                headers={"Authorization": "Bearer secret"}, use_cache=False)
        self.assertEqual(len(session.calls), 1)
        self.assertEqual(page.error, "ClientConnectorCertificateError")
        self.assertNotIn("insecure", fallback.call_args.kwargs)

    def test_insecure_retry_policy_and_context(self):
        self.assertTrue(Tdox._allows_insecure_retry(None))
        self.assertTrue(Tdox._allows_insecure_retry(Tdox.HEADERS))
        self.assertTrue(Tdox._allows_insecure_retry({"Accept": "*/*"}))
        self.assertFalse(Tdox._allows_insecure_retry(
            {"X-API-Key": "secret"}))
        self.assertFalse(Tdox._allows_insecure_retry(
            {"Cookie": "session=abc"}))

        seen = {}

        class Headers(dict):
            def get_content_charset(self):
                return "utf-8"

        class Response:
            status = 200
            headers = Headers({"Content-Type": "text/html"})

            def geturl(self):
                return "https://x.test/final"

            def read(self, cap):
                return b"hello"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(request, timeout=None, context=None):
            seen["context"] = context
            return Response()

        with mock.patch.object(Tdox.urllib.request, "urlopen",
                               side_effect=fake_urlopen):
            page = Tdox._urlopen_page(
                "GET", "https://x.test/a", insecure=True)
        self.assertEqual(page.body, "hello")
        self.assertIsNotNone(seen["context"])
        self.assertEqual(seen["context"].verify_mode, ssl.CERT_NONE)


class SocialWiringTests(ConfigCase):

    def test_username_scan_calls_direct_social_lookups(self):
        source = inspect.getsource(Tdox.run_case)
        for name in ("instagram_lookup(", "twitter_lookup(",
                     "facebook_lookup(", "telegram_search("):
            self.assertIn(name, source)

    def test_x_alias_and_twitter_tool_exist(self):
        self.assertIn("twitter", Tdox.TOOLKIT)
        self.assertEqual(Tdox.TOOLKIT["twitter"]["kinds"], ("username",))
        self.assertEqual(Tdox._tool_key("x"), "twitter")
        self.assertEqual(Tdox._tool_key("Twitter"), "twitter")
        self.assertEqual(Tdox._tool_key("ig"), "instagram")

    def test_direct_handle_parser_for_x_and_telegram(self):
        for value in ("nasa", "@nasa", "https://x.com/nasa",
                      "https://twitter.com/nasa?lang=en"):
            self.assertEqual(Tdox._menu_direct_handle("twitter", value),
                             "nasa")
        for value in ("https://x.com/i/following", "bad handle", ""):
            self.assertEqual(Tdox._menu_direct_handle("twitter", value), "")
        for value in ("durov", "@durov", "https://t.me/durov"):
            self.assertEqual(Tdox._menu_direct_handle("telegram", value),
                             "durov")
        for value in ("https://t.me/joinchat/abc", "https://t.me/s/durov",
                      "https://example.test/durov", "bad handle", ""):
            self.assertEqual(Tdox._menu_direct_handle("telegram", value), "")
        self.assertEqual(Tdox._menu_direct_handle("instagram", "@nasa"),
                         "nasa")

    def test_facebook_oembed_parser(self):
        data = {
            "provider_url": "https://www.facebook.com/",
            "provider_name": "Facebook",
            "html": ('<div class="fb-page" data-href="https://www.facebook.com/nasa">'
                     '<blockquote cite="https://www.facebook.com/nasa">'
                     '<a href="https://www.facebook.com/nasa">'
                     'NASA - National Aeronautics and Space Administration'
                     '</a></blockquote></div>'),
        }
        info = Tdox.parse_facebook_oembed(data, "nasa")
        self.assertEqual(info["username"], "nasa")
        self.assertEqual(info["name"],
                         "NASA - National Aeronautics and Space Administration")
        self.assertEqual(Tdox.parse_facebook_oembed(data, "bob"), {})
        numeric = {
            "provider_name": "Facebook",
            "html": '<a href="https://www.facebook.com/profile.php?id=123456">'
                    'Alice Smith</a>',
        }
        info = Tdox.parse_facebook_oembed(numeric, "123456")
        self.assertEqual(info["username"], "123456")
        self.assertEqual(info["name"], "Alice Smith")
        login = {"provider_name": "Facebook",
                 "html": '<a href="https://www.facebook.com/nasa">Log in</a>'}
        self.assertEqual(Tdox.parse_facebook_oembed(login, "nasa"), {})
        self.assertEqual(Tdox.parse_facebook_oembed({"error": {}}, "nasa"), {})
        self.assertEqual(Tdox.parse_facebook_oembed(None, "nasa"), {})

    def test_identity_clusters_skip_presence_only_hits(self):
        case = Tdox.Case(case_id="c1", target="milkyway_hood",
                         target_type="username",
                         created="2026-12-18 00:00:00")
        case.hits = [
            Tdox.Hit("Discord (User)", "presence", "milkyway_hood",
                     detail="presence check via API endpoint",
                     confidence=45,
                     extra={"search_only": True,
                            "bio": "same words shared by generic pages"}),
            Tdox.Hit("Roblox", "presence", "milkyway_hood",
                     detail="presence check via search endpoint",
                     confidence=45,
                     extra={"search_only": True,
                            "bio": "same words shared by generic pages"}),
        ]
        self.assertEqual(Tdox.build_clusters(case), [])
        case.hits = [
            Tdox.Hit("twitter", "profile:social", "Alice",
                     url="https://x.com/alice", confidence=84,
                     extra={"display_name": "Alice"}),
            Tdox.Hit("github", "profile:code", "Alice",
                     url="https://github.com/alice", confidence=88,
                     extra={"display_name": "Alice"}),
        ]
        clusters = Tdox.build_clusters(case)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(len(clusters[0]["members"]), 2)

    def test_dedupe_profile_url_keeps_higher_confidence(self):
        weak = Tdox.Hit("Instagram", "profile:social", "nasa",
                        url="https://www.instagram.com/nasa/", confidence=60)
        strong = Tdox.Hit("instagram", "profile:social", "NASA",
                          url="https://www.instagram.com/nasa", confidence=88)
        hits = Tdox.dedupe_hits([weak, strong])
        self.assertEqual(len(hits), 1)
        self.assertIs(hits[0], strong)


class FacebookOembedLookupTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               retries=0, timeout=5.0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_lookup_uses_oembed_when_rate_limited_fallbacks_fail(self):
        login = Tdox.Page(200, "<title>Log in</title>",
                          "https://www.facebook.com/login/", "text/html")
        oembed = {
            "provider_url": "https://www.facebook.com/",
            "provider_name": "Facebook",
            "html": ('<div class="fb-page"><blockquote '
                     'cite="https://www.facebook.com/nasa"><a '
                     'href="https://www.facebook.com/nasa">NASA - '
                     'National Aeronautics and Space Administration</a>'
                     '</blockquote></div>'),
        }
        post_urls = []

        async def fake_post(session, url, body, **kwargs):
            post_urls.append(url)
            return {"success": False, "status": 429}

        async def fake_json(session, url, **kwargs):
            self.assertEqual(url,
                             "https://graph.facebook.com/v20.0/oembed_page")
            self.assertEqual(kwargs["params"],
                             {"url": "https://www.facebook.com/nasa"})
            return oembed

        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=login)), \
                mock.patch.object(Tdox, "_post_json", new=fake_post), \
                mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.facebook_lookup(None, "nasa", stream)
        self.assertEqual(post_urls,
                         [Tdox.TRUESCRAPE_TOOL_URL,
                          Tdox.SCRAPIER_FB_TOOL_URL])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.title,
                         "NASA - National Aeronautics and Space Administration")
        self.assertEqual(hit.url, "https://www.facebook.com/nasa")
        self.assertEqual(hit.confidence, 78)
        self.assertEqual(hit.extra["resolver"], "oembed")

    async def test_lookup_oembed_missing_returns_no_hits(self):
        login = Tdox.Page(200, "<title>Log in</title>",
                          "https://www.facebook.com/login/", "text/html")

        async def fake_post(*args, **kwargs):
            return {"ok": False, "status": 429}

        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=login)), \
                mock.patch.object(Tdox, "_post_json", new=fake_post), \
                mock.patch.object(Tdox, "_json_page",
                                  new=mock.AsyncMock(return_value=None)):
            hits = await Tdox.facebook_lookup(
                None, "zzzz_nomatch_zzzz", Tdox.Stream())
        self.assertEqual(hits, [])


class EmailProviderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               retries=0, timeout=5.0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_provider_detection(self):
        self.assertEqual(Tdox.mail_provider_from_mx(
            ["10 alt1.gmail-smtp-in.l.google.com."], "gmail.com"), "google")
        self.assertEqual(Tdox.mail_provider_from_mx(
            ["10 example-com.mail.protection.outlook.com"],
            "example.com"), "microsoft")
        self.assertEqual(Tdox.mail_provider_from_mx(
            ["10 mail.protonmail.ch"], "proton.me"), "proton")
        self.assertEqual(Tdox.mail_provider_from_mx(
            ["10 mta5.am0.yahoodns.net"], "yahoo.com"), "yahoo")
        self.assertEqual(Tdox.mail_provider_from_mx(
            ["10 mx.custom.test"], "custom.test"), "")

    async def test_gmail_provider_hit_explains_no_personal_ip_or_location(self):
        async def empty(*args, **kwargs):
            return []

        with mock.patch.object(Tdox, "doh_query",
                               new=mock.AsyncMock(return_value=[
                                   "10 gmail-smtp-in.l.google.com."])), \
                mock.patch.object(Tdox, "gravatar_check", new=empty), \
                mock.patch.object(Tdox, "keyserver_email", new=empty), \
                mock.patch.object(Tdox, "proton_pks_check", new=empty), \
                mock.patch.object(Tdox, "orcid_email", new=empty), \
                mock.patch.object(Tdox, "duolingo_email_search", new=empty), \
                mock.patch.object(Tdox, "email_policy", new=empty):
            hits = await Tdox.email_full(None, "someone@gmail.com",
                                         Tdox.Stream())
        provider = next(hit for hit in hits
                        if hit.source == "mail-provider")
        self.assertEqual(provider.title, "Google Gmail")
        self.assertEqual(provider.kind, "provider")
        self.assertTrue(provider.extra["infra"])
        self.assertTrue(provider.extra["free_mail"])
        self.assertIn("free mailbox", provider.detail)
        self.assertIn("no IP or location", provider.detail)
        self.assertIn("not the person", provider.detail)

    async def test_workspace_domain_uses_workspace_label(self):
        async def empty(*args, **kwargs):
            return []

        with mock.patch.object(Tdox, "doh_query",
                               new=mock.AsyncMock(return_value=[
                                   "1 aspmx.l.google.com."])), \
                mock.patch.object(Tdox, "gravatar_check", new=empty), \
                mock.patch.object(Tdox, "keyserver_email", new=empty), \
                mock.patch.object(Tdox, "proton_pks_check", new=empty), \
                mock.patch.object(Tdox, "orcid_email", new=empty), \
                mock.patch.object(Tdox, "duolingo_email_search", new=empty), \
                mock.patch.object(Tdox, "email_policy", new=empty), \
                mock.patch.object(Tdox, "rdap_lookup", new=empty):
            hits = await Tdox.email_full(None, "alice@example.com",
                                         Tdox.Stream())
        provider = next(hit for hit in hits
                        if hit.source == "mail-provider")
        self.assertEqual(provider.title, "Google Workspace")
        self.assertFalse(provider.extra["free_mail"])
        self.assertIn("not the person's device", provider.detail)
        self.assertNotIn("no IP or location", provider.detail)


class DummySession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class DirectMenuTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.COLOR)
        Tdox.OUTDIR = self.dir
        Tdox.CASE_DB = self.dir / "cases.db"
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)
        self.conn = Tdox.db_init()

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.COLOR = self.old
        self.tmp.cleanup()

    @staticmethod
    def _capture(func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            result = func(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()

    def test_menu_shows_and_dispatches_new_direct_entries(self):
        with mock.patch.object(Tdox, "discord_token_source",
                               return_value=""), \
                mock.patch.object(Tdox, "_ask", return_value="q"):
            _, out, _ = self._capture(Tdox.menu, self.conn)
        self.assertIn("1  new investigation", out)
        for text in ("x  x / twitter", "tg telegram", "e  email / gmail"):
            self.assertNotIn(text, out)
        for key, expected in (("x", "twitter"),
                              ("tg", "telegram"),
                              ("e", None)):
            with self.subTest(key=key), \
                    mock.patch.object(Tdox, "_direct_social") as social, \
                    mock.patch.object(Tdox, "_direct_email") as email, \
                    mock.patch.object(Tdox, "discord_token_source",
                                      return_value=""), \
                    mock.patch.object(Tdox, "_ask",
                                      side_effect=[key, "q"]):
                self._capture(Tdox.menu, self.conn)
            if expected is None:
                email.assert_called_once_with(self.conn)
                social.assert_not_called()
            else:
                social.assert_called_once_with(self.conn, expected)
                email.assert_not_called()

    def test_direct_social_dispatches_x_and_telegram(self):
        table = (
            ("twitter", "https://x.com/nasa", "nasa", "twitter_lookup"),
            ("telegram", "https://t.me/durov", "durov", "telegram_full"),
        )
        for platform, raw, expected, func_name in table:
            with self.subTest(platform=platform):
                calls = []

                async def fake(session, value, stream, limiter=None,
                               _calls=calls, _platform=platform):
                    _calls.append(value)
                    return [Tdox.Hit(_platform, "profile:social",
                                     f"{_platform} name", confidence=88,
                                     url=f"https://example.test/{value}",
                                     extra={"username": value})]

                with mock.patch.object(Tdox, func_name, new=fake), \
                        mock.patch.object(
                            Tdox.aiohttp, "ClientSession",
                            return_value=DummySession()), \
                        mock.patch.object(Tdox, "_ask", return_value=raw), \
                        mock.patch.object(Tdox, "_pause"), \
                        mock.patch.object(Tdox, "render_board") as board, \
                        mock.patch.object(Tdox, "_case_actions") as actions:
                    _, out, _ = self._capture(
                        Tdox._direct_social, self.conn, platform)
                self.assertEqual(calls, [expected])
                self.assertIn(f"target   {expected}", out)
                self.assertIn(f"source   {platform} direct", out)
                board.assert_called_once()
                actions.assert_called_once()
                saved = [case for case in Tdox.load_cases(self.conn)
                         if case.target == expected
                         and case.target_type == "username"]
                self.assertTrue(saved)
                self.assertEqual(saved[-1].hits[0].source, platform)

    def test_direct_email_saves_case_and_shows_provider(self):
        calls = []

        async def fake_email(session, email, stream, limiter=None):
            calls.append(email)
            return [Tdox.Hit("mail-provider", "provider", "Google Gmail",
                             detail="mail infrastructure", confidence=90,
                             extra={"provider": "Google Gmail",
                                    "free_mail": True})]

        with mock.patch.object(Tdox, "identity_pass_email",
                               new=fake_email), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=DummySession()), \
                mock.patch.object(Tdox, "_ask",
                                  return_value="Someone@Gmail.com"), \
                mock.patch.object(Tdox, "_pause"), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            _, out, _ = self._capture(Tdox._direct_email, self.conn)
        self.assertEqual(calls, ["someone@gmail.com"])
        self.assertIn("source   email direct", out)
        board.assert_called_once()
        actions.assert_called_once()
        saved = [case for case in Tdox.load_cases(self.conn)
                 if case.target == "someone@gmail.com"]
        self.assertTrue(saved)
        self.assertEqual(saved[-1].target_type, "email")
        self.assertEqual(saved[-1].hits[0].source, "mail-provider")

    def test_direct_email_rejects_invalid_input(self):
        with mock.patch.object(Tdox, "_ask", return_value="not-an-email"), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "identity_pass_email") as lookup:
            _, out, _ = self._capture(Tdox._direct_email, self.conn)
        self.assertIn("error:", out)
        pause.assert_called_once()
        lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
