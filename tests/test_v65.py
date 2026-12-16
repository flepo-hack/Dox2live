"""Hard tests for the HTTP layer, site checks and async lookups (v65)."""

import asyncio
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402

BASE_CFG = dict(quiet=True, cache_ttl=0, retries=0, timeout=5.0)


class FakeContent:
    def __init__(self, body, chunk_size=65536):
        self.body = body
        self.chunk_size = chunk_size

    async def iter_chunked(self, size):
        step = self.chunk_size or size
        for index in range(0, len(self.body), step):
            yield self.body[index:index + step]


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None,
                 url="https://example.test/", charset="utf-8",
                 json_data=None, chunk_size=65536, json_error=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        if json_data is not None and not body:
            body = json.dumps(json_data).encode("utf-8")
        self.status = status
        self.body = body
        self.headers = headers if headers is not None else {
            "Content-Type": "text/html; charset=utf-8"}
        self.url = url
        self.charset = charset
        self.content = FakeContent(body, chunk_size)
        self.json_data = json_data
        self.json_error = json_error

    async def json(self):
        if self.json_error is not None:
            raise self.json_error
        if self.json_data is not None:
            return self.json_data
        return json.loads(self.body.decode("utf-8"))


class FakeContext:
    def __init__(self, result):
        self.result = result

    async def __aenter__(self):
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """Records calls and replays responses. A callable responder is sticky."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def _open(self, method, url, kwargs):
        self.calls.append((method, url, dict(kwargs)))
        if not self.results:
            raise AssertionError("unexpected request: %s %s" % (method, url))
        item = self.results[0]
        if callable(item):
            item = item(method, url, kwargs)
        else:
            self.results.pop(0)
        return FakeContext(item)

    def request(self, method, url, **kwargs):
        return self._open(method, url, kwargs)

    def get(self, url, **kwargs):
        return self._open("GET", url, kwargs)


class FakeStream:
    def __init__(self):
        self.hits = []
        self.phase = ""
        self.total = 0
        self.checked = 0
        self.reject_reasons = {}
        self.site_results = {}
        self.failures = {}

    async def emit(self, hit):
        self.hits.append(hit)

    async def site_done(self, name, reason="ok", elapsed=0.0):
        self.checked += 1
        self.site_results[name] = reason
        if reason != "ok":
            self.reject_reasons[reason] = \
                self.reject_reasons.get(reason, 0) + 1
            self.failures[name] = reason


class CfgCase(unittest.TestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(**BASE_CFG)

    def tearDown(self):
        Tdox.CFG = self.old_cfg


class AsyncCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(**BASE_CFG)
        Tdox._CANARY.clear()
        Tdox._GITHUB_BUDGET.update({"remaining": None, "at": 0.0})

    def tearDown(self):
        Tdox.CFG = self.old_cfg
        Tdox._CANARY.clear()
        Tdox._GITHUB_BUDGET.update({"remaining": None, "at": 0.0})


class FakeUrllibHeaders:
    def __init__(self, content_type, charset=None):
        self._content_type = content_type
        self._charset = charset

    def get(self, name, default=None):
        if str(name).lower() == "content-type":
            return self._content_type
        return default

    def get_content_charset(self):
        return self._charset


class FakeUrllibResponse:
    def __init__(self, body=b"", status=200, url="https://x.test/final",
                 content_type="text/plain; charset=latin-1",
                 charset="latin-1"):
        self._body = body
        self.status = status
        self._url = url
        self.headers = FakeUrllibHeaders(content_type, charset)
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        if size is None or size < 0:
            return self._body
        return self._body[:size]

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class NetworkHelperTests(AsyncCase):

    async def test_read_capped_respects_limit_and_chunks(self):
        content = FakeContent(b"abcdefghij", chunk_size=4)
        self.assertEqual(await Tdox._read_capped(content, 6), b"abcdef")
        content = FakeContent(b"abcdefghij", chunk_size=3)
        self.assertEqual(await Tdox._read_capped(content, 100),
                         b"abcdefghij")
        self.assertEqual(await Tdox._read_capped(content, 0), b"")
        content = FakeContent(b"abcdef", chunk_size=2)
        self.assertEqual(await Tdox._read_capped(content, 4), b"abcd")

    def test_request_log_only_when_verbose(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            Tdox._request_log("GET", "https://x.test/a",
                              Tdox.Page(200, elapsed=0.0123, cached=True))
        self.assertEqual(err.getvalue(), "")
        Tdox.CFG.verbose = True
        with contextlib.redirect_stderr(err):
            Tdox._request_log("GET", "https://x.test/a",
                              Tdox.Page(200, elapsed=0.0123, cached=True))
            Tdox._request_log("GET", "https://x.test/b",
                              Tdox.Page(error="TimeoutError"))
        text = err.getvalue()
        self.assertIn("  GET   https://x.test/a -> 200 12ms cached", text)
        self.assertIn("  GET   https://x.test/b -> TimeoutError 0ms", text)

    def test_urlopen_page_builds_request_and_decodes(self):
        calls = {}

        def fake_urlopen(request, timeout=None):
            calls["request"] = request
            calls["timeout"] = timeout
            return FakeUrllibResponse(b"h\xe9", url="https://x.test/final")

        with mock.patch.object(Tdox.urllib.request, "urlopen",
                               side_effect=fake_urlopen):
            page = Tdox._urlopen_page(
                "POST", "https://x.test/search?x=1",
                params={"q": "\xe5 b"}, json_body={"k": 1})
        request = calls["request"]
        self.assertEqual(calls["timeout"], Tdox.CFG.timeout)
        self.assertEqual(
            request.full_url,
            "https://x.test/search?x=1&q=%C3%A5+b")
        self.assertEqual(request.data, b'{"k": 1}')
        headers = {k.lower(): v for k, v in request.header_items()}
        self.assertEqual(headers["content-type"], "application/json")
        self.assertEqual(page.status, 200)
        self.assertEqual(page.body, "h\xe9")
        self.assertEqual(page.final_url, "https://x.test/final")
        self.assertEqual(page.content_type,
                         "text/plain; charset=latin-1")
        self.assertEqual(page.error, "")

    def test_urlopen_page_http_error_and_network_failure(self):
        headers = FakeUrllibHeaders("application/json; charset=utf-8")
        error = urllib.error.HTTPError(
            "https://x.test/a", 404, "Not Found", headers,
            io.BytesIO(b'{"message":"missing"}'))
        with mock.patch.object(Tdox.urllib.request, "urlopen",
                               side_effect=error):
            page = Tdox._urlopen_page("GET", "https://x.test/a")
        self.assertEqual(page.status, 404)
        self.assertEqual(page.body, '{"message":"missing"}')
        self.assertEqual(page.content_type,
                         "application/json; charset=utf-8")
        self.assertEqual(page.error, "")
        self.assertEqual(page.final_url, "https://x.test/a")

        with mock.patch.object(Tdox.urllib.request, "urlopen",
                               side_effect=TimeoutError("slow")):
            page = Tdox._urlopen_page("GET", "https://x.test/a")
        self.assertEqual(page.status, 0)
        self.assertEqual(page.error, "TimeoutError")
        self.assertEqual(page.body, "")

    def test_urlopen_page_proxy_and_unknown_charset(self):
        opener = mock.Mock()
        opener.open.return_value = FakeUrllibResponse(
            b"h\xc3\xa9", content_type="text/html",
            charset="x-not-a-charset")
        Tdox.CFG.proxy = "http://127.0.0.1:8888"
        with mock.patch.object(Tdox.urllib.request, "build_opener",
                               return_value=opener) as build, \
                mock.patch.object(Tdox.urllib.request, "urlopen",
                                  side_effect=AssertionError("no proxy")):
            page = Tdox._urlopen_page("GET", "https://x.test/a",
                                      timeout=3.0)
        self.assertEqual(page.body, "h\xe9")
        self.assertEqual(page.status, 200)
        self.assertEqual(build.call_count, 1)
        handler = build.call_args.args[0]
        self.assertIsInstance(handler, Tdox.urllib.request.ProxyHandler)
        self.assertEqual(handler.proxies,
                         {"http": "http://127.0.0.1:8888",
                          "https": "http://127.0.0.1:8888"})
        opener.open.assert_called_once()
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 3.0)


class FetchPageTests(AsyncCase):

    async def test_fetch_page_offline_returns_miss_without_request(self):
        Tdox.CFG.offline = True
        session = FakeSession()
        page = await Tdox.fetch_page(session, "GET", "https://x.test/a",
                                     use_cache=False)
        self.assertEqual(page.error, "offline-miss")
        self.assertEqual(page.status, 0)
        self.assertEqual(session.calls, [])

    async def test_fetch_page_caches_get_and_bypasses_post(self):
        store = {}

        def fake_get(key, ttl):
            return store.get(key)

        def fake_put(key, page):
            store[key] = Tdox.Page(page.status, page.body, page.final_url,
                                   page.content_type, "", 0.0, True)

        Tdox.CFG.cache_ttl = 60.0
        session = FakeSession(
            FakeResponse(body=b"one"),
            FakeResponse(body=b"two"),
        )
        with mock.patch.object(Tdox, "cache_get", side_effect=fake_get) as get, \
                mock.patch.object(Tdox, "cache_put",
                                  side_effect=fake_put) as put:
            first = await Tdox.fetch_page(session, "GET",
                                          "https://x.test/a")
            second = await Tdox.fetch_page(session, "GET",
                                           "https://x.test/a")
            posted = await Tdox.fetch_page(
                session, "POST", "https://x.test/a", json_body={"a": 1})
            self.assertEqual(first.body, "one")
            self.assertEqual(second.body, "one")
            self.assertTrue(second.cached)
            self.assertEqual(posted.body, "two")
            self.assertEqual(len(session.calls), 2)
            self.assertEqual(put.call_count, 1)
            self.assertEqual(put.call_args.args[0], "GET https://x.test/a")
            self.assertEqual(get.call_count, 2)
            Tdox.CFG.refresh = True
            session.results.append(FakeResponse(body=b"fresh"))
            refreshed = await Tdox.fetch_page(session, "GET",
                                              "https://x.test/a")
            self.assertEqual(refreshed.body, "fresh")
            self.assertEqual(get.call_count, 2)

    async def test_fetch_page_retries_retry_status_and_retry_after(self):
        Tdox.CFG.retries = 2
        session = FakeSession(
            FakeResponse(status=429, body=b"slow",
                         headers={"Content-Type": "text/plain",
                                  "Retry-After": "0.01"}),
            FakeResponse(status=503, body=b"busy",
                         headers={"Content-Type": "text/plain"}),
            FakeResponse(status=200, body=b"ok"),
        )
        sleep = mock.AsyncMock()
        with mock.patch.object(Tdox.asyncio, "sleep", new=sleep), \
                mock.patch.object(Tdox.random, "uniform", return_value=0.0):
            page = await Tdox.fetch_page(
                session, "GET", "https://x.test/a", use_cache=False)
        self.assertEqual(page.status, 200)
        self.assertEqual(page.body, "ok")
        self.assertEqual(len(session.calls), 3)
        self.assertEqual(
            [c.args[0] for c in sleep.await_args_list], [0.01, 0.8])
        self.assertEqual(Tdox.CFG.retries, 2)

    async def test_fetch_page_post_is_not_retried(self):
        Tdox.CFG.retries = 4
        session = FakeSession(
            FakeResponse(status=500, body=b"boom",
                         headers={"Content-Type": "text/plain"}),
        )
        sleep = mock.AsyncMock()
        with mock.patch.object(Tdox.asyncio, "sleep", new=sleep):
            page = await Tdox.fetch_page(
                session, "POST", "https://x.test/a",
                json_body={"a": 1}, use_cache=False)
        self.assertEqual(page.status, 500)
        self.assertEqual(page.body, "boom")
        self.assertEqual(len(session.calls), 1)
        sleep.assert_not_awaited()
        call = session.calls[0]
        self.assertEqual(call[0], "POST")
        self.assertEqual(call[2]["json"], {"a": 1})
        self.assertTrue(call[2]["allow_redirects"])
        self.assertEqual(call[2]["max_redirects"], 5)

    async def test_fetch_page_falls_back_to_urllib_after_network_error(self):
        session = FakeSession(OSError("network down"))
        fallback = Tdox.Page(200, "fallback body", "https://x.test/final",
                             "text/plain", "", 0.0)
        with mock.patch.object(Tdox, "_urlopen_page",
                               return_value=fallback) as sync:
            page = await Tdox.fetch_page(
                session, "GET", "https://x.test/a?x=1", params={"q": "a"},
                use_cache=False)
        self.assertEqual(page.body, "fallback body")
        self.assertEqual(page.status, 200)
        self.assertEqual(len(session.calls), 1)
        sync.assert_called_once_with(
            "GET", "https://x.test/a?x=1", headers=None, data=None,
            params={"q": "a"}, json_body=None, timeout=5.0)

    async def test_fetch_page_fallback_failure_returns_original_error(self):
        session = FakeSession(OSError("network down"))
        with mock.patch.object(
                Tdox, "_urlopen_page",
                return_value=Tdox.Page(error="URLError")):
            page = await Tdox.fetch_page(
                session, "GET", "https://x.test/a", use_cache=False)
        self.assertEqual(page.status, 0)
        self.assertEqual(page.body, "")
        self.assertEqual(page.error, "OSError")

    async def test_fetch_page_propagates_cancelled_error(self):
        session = FakeSession(asyncio.CancelledError())
        with mock.patch.object(
                Tdox, "_urlopen_page",
                side_effect=AssertionError("no fallback")):
            with self.assertRaises(asyncio.CancelledError):
                await Tdox.fetch_page(session, "GET", "https://x.test/a",
                                      use_cache=False)

    async def test_json_page_parses_and_swallows_bad_responses(self):
        page = mock.AsyncMock(return_value=Tdox.Page(200, '{"a": 1}'))
        with mock.patch.object(Tdox, "fetch_page", new=page):
            got = await Tdox._json_page(None, "https://x.test/api",
                                        params={"user": "alice"})
        self.assertEqual(got, {"a": 1})
        kwargs = page.await_args.kwargs
        self.assertEqual(kwargs["params"], {"user": "alice"})
        self.assertEqual(page.await_args.args[:3],
                         (None, "GET", "https://x.test/api"))
        for result in (
                Tdox.Page(200, "not json"),
                Tdox.Page(500, '{"error": "boom"}'),
                Tdox.Page(error="TimeoutError")):
            with self.subTest(result=result):
                with mock.patch.object(
                        Tdox, "fetch_page",
                        new=mock.AsyncMock(return_value=result)):
                    self.assertIsNone(
                        await Tdox._json_page(None, "https://x.test/api"))

    async def test_post_json_sends_json_body_and_rejects_errors(self):
        page = mock.AsyncMock(return_value=Tdox.Page(200, '{"ok": true}'))
        with mock.patch.object(Tdox, "fetch_page", new=page):
            got = await Tdox._post_json(
                None, "https://x.test/gql", {"query": "q"},
                headers={"X-Test": "1"})
        self.assertEqual(got, {"ok": True})
        self.assertEqual(page.await_args.args[:3],
                         (None, "POST", "https://x.test/gql"))
        kwargs = page.await_args.kwargs
        self.assertEqual(kwargs["json_body"], {"query": "q"})
        self.assertNotIn("data", kwargs)
        self.assertEqual(kwargs["headers"], {"X-Test": "1"})
        for result in (
                Tdox.Page(200, "broken"),
                Tdox.Page(403, "{}"),
                Tdox.Page(error="offline-miss")):
            with self.subTest(result=result):
                with mock.patch.object(
                        Tdox, "fetch_page",
                        new=mock.AsyncMock(return_value=result)):
                    self.assertIsNone(await Tdox._post_json(
                        None, "https://x.test/gql", {"q": 1}))

    async def test_fetch_image_hash_validates_scheme_type_and_size(self):
        Tdox.CFG.offline = True
        session = FakeSession()
        self.assertEqual(await Tdox.fetch_image_hash(session,
                                                     "https://x.test/a.png"),
                         ("", 0))
        self.assertEqual(session.calls, [])
        Tdox.CFG.offline = False
        self.assertEqual(await Tdox.fetch_image_hash(session,
                                                     "http://x.test/a.png"),
                         ("", 0))
        for response in (
                FakeResponse(status=404, body=b"x" * 300,
                             headers={"Content-Type": "image/png"}),
                FakeResponse(status=200, body=b"x" * 300,
                             headers={"Content-Type": "text/html"}),
                FakeResponse(status=200, body=b"x" * 10,
                             headers={"Content-Type": "image/png"})):
            with self.subTest(status=response.status,
                              headers=response.headers):
                self.assertEqual(await Tdox.fetch_image_hash(
                    FakeSession(response), "https://x.test/a.png"), ("", 0))
        payload = b"\x89PNG" + b"a" * 400
        ok_session = FakeSession(FakeResponse(
            status=200, body=payload,
            headers={"Content-Type": "image/png"}))
        digest, size = await Tdox.fetch_image_hash(
            ok_session, "https://x.test/a.png")
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(size, len(payload))
        self.assertEqual(len(ok_session.calls), 1)
        self.assertTrue(ok_session.calls[0][1].startswith("https://"))

    async def test_fetch_image_hash_caps_body_at_two_megabytes(self):
        limit = 2 * 1024 * 1024
        payload = b"\x01" * (limit + 500)
        session = FakeSession(FakeResponse(
            status=200, body=payload,
            headers={"Content-Type": "image/jpeg"}))
        digest, size = await Tdox.fetch_image_hash(
            session, "https://x.test/big.jpg")
        self.assertEqual(size, limit)
        self.assertEqual(digest, hashlib.sha256(payload[:limit]).hexdigest())

    async def test_host_limiter_paces_same_host_only(self):
        limiter = Tdox.HostLimiter(per_host=1, rate=0.5)
        self.assertIs(limiter.slot("https://a.test/x"),
                      limiter.slot("https://a.test/y"))
        self.assertIsNot(limiter.slot("https://a.test/x"),
                         limiter.slot("https://b.test/x"))
        sleep = mock.AsyncMock()
        with mock.patch.object(Tdox.asyncio, "sleep", new=sleep):
            await limiter.wait("https://a.test/x")
            sleep.assert_not_awaited()
            await limiter.wait("https://a.test/y")
            self.assertEqual(sleep.await_count, 1)
            delay = sleep.await_args.args[0]
            self.assertGreater(delay, 1.5)
            self.assertLessEqual(delay, 2.0)
            await limiter.wait("https://b.test/x")
            self.assertEqual(sleep.await_count, 1)
            await limiter.wait("https://a.test/z")
            self.assertEqual(sleep.await_count, 2)


class SiteCheckTests(AsyncCase):

    def test_page_verdict_status_and_error_codes(self):
        site = {"name": "x", "check": "status"}
        cases = [
            (Tdox.Page(error="TimeoutError"), "TimeoutError"),
            (Tdox.Page(404, "missing"), "not-found"),
            (Tdox.Page(410, "gone"), "not-found"),
            (Tdox.Page(401, "login"), "http-401"),
            (Tdox.Page(403, "blocked"), "http-403"),
            (Tdox.Page(500, "err"), "http-500"),
            (Tdox.Page(302, "move"), "http-302"),
        ]
        for page, reason in cases:
            with self.subTest(status=page.status, error=page.error):
                found, got, confidence = Tdox._page_verdict(
                    page, site, "alice", "https://x.test/alice")
                self.assertFalse(found)
                self.assertEqual(got, reason)
                self.assertEqual(confidence, 0)

    def test_page_verdict_message_rules_are_case_insensitive(self):
        site = {"name": "x", "check": "message",
                "presence": ["Member since"], "absence": ["Not found"]}
        target = "https://x.test/alice"
        page = Tdox.Page(200, "Welcome MEMBER SINCE 2020", target)
        self.assertEqual(Tdox._page_verdict(page, site, "alice", target),
                         (True, "message", 72))
        page = Tdox.Page(200, "Profile NOT FOUND", target)
        self.assertEqual(Tdox._page_verdict(page, site, "alice", target),
                         (False, "absence-match", 0))
        page = Tdox.Page(200, "hello world", target)
        self.assertEqual(Tdox._page_verdict(page, site, "alice", target),
                         (False, "no-presence", 0))
        only_presence = {"name": "x", "check": "message",
                         "presence": ["member"], "absence": []}
        page = Tdox.Page(200, "MEMBER here", target)
        self.assertEqual(
            Tdox._page_verdict(page, only_presence, "alice", target),
            (True, "message", 72))

    def test_page_verdict_response_url_detects_redirect(self):
        site = {"name": "x", "check": "response_url"}
        page = Tdox.Page(200, "<html></html>", "https://x.test/other")
        self.assertEqual(
            Tdox._page_verdict(page, site, "alice",
                               "https://x.test/alice"),
            (False, "redirect", 0))

    def test_wmn_verdict_confidence_absent_and_bot_wall(self):
        site = {"e_code": 200, "m_code": 404,
                "e_string": "unique-marker-123", "m_string": ""}
        body = "profile unique-marker-123"
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(200, body, "https://x.test/a"),
                             site, "alice"),
            (True, "wmn-match", 85))
        protected = dict(site, protection=["cloudflare"])
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(200, body, "https://x.test/a"),
                             protected, "alice"),
            (True, "wmn-match", 80))
        no_404_rule = dict(site, m_code=0)
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(200, body, "https://x.test/a"),
                             no_404_rule, "alice"),
            (True, "wmn-match", 75))
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(404, body, "https://x.test/a"),
                             site, "alice"),
            (False, "wmn-absent", 0))
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(200, "nothing here",
                                       "https://x.test/a"),
                             site, "alice"),
            (False, "wmn-inconclusive", 0))
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(200, body, "https://x.test/a"),
                             dict(site, e_string=""), "alice"),
            (False, "wmn-no-marker", 0))
        self.assertEqual(
            Tdox.wmn_verdict(
                Tdox.Page(200, "Just a moment... " + body,
                          "https://x.test/a"), site, "alice"),
            (False, "bot-wall", 0))
        self.assertEqual(
            Tdox.wmn_verdict(Tdox.Page(500, body, "https://x.test/a"),
                             site, "alice"),
            (False, "wmn-inconclusive", 0))

    async def test_wmn_verdict_delegates_from_page_verdict(self):
        site = {"name": "wmntest", "check": "wmn", "e_code": 200,
                "m_code": 404, "e_string": "unique-marker-123",
                "m_string": ""}
        page = Tdox.Page(200, "unique-marker-123",
                         "https://w.test/alice")
        self.assertEqual(
            Tdox._page_verdict(page, site, "alice", "https://w.test/alice"),
            (True, "wmn-match", 85))

    async def test_site_catch_all_caches_first_hit(self):
        Tdox._CANARY.clear()
        site = {"name": "catchme", "url_tpl": "https://x.test/{u}",
                "url_main": "", "check": "message",
                "presence": ["ok"], "absence": []}
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, "ok", "https://x.test/probe", "text/html"))
        sem = asyncio.Semaphore(2)
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            first = await Tdox.site_catch_all(
                None, site, "alice", None, sem)
            second = await Tdox.site_catch_all(
                None, site, "alice", None, sem)
        self.assertTrue(first)
        self.assertTrue(second)
        self.assertEqual(fetch.await_count, 1)
        self.assertIs(Tdox._CANARY["catchme"], True)

    async def test_site_catch_all_false_probes_both_and_invalid_url_skips(self):
        Tdox._CANARY.clear()
        site = {"name": "falsecanary", "url_tpl": "https://x.test/{u}",
                "url_main": "", "check": "message",
                "presence": ["MAGIC-TOKEN"], "absence": []}
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, "hello", "https://x.test/probe", "text/html"))
        sem = asyncio.Semaphore(2)
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            first = await Tdox.site_catch_all(
                None, site, "alice", None, sem)
            second = await Tdox.site_catch_all(
                None, site, "alice", None, sem)
        self.assertFalse(first)
        self.assertFalse(second)
        self.assertEqual(fetch.await_count, 2)
        self.assertIs(Tdox._CANARY["falsecanary"], False)

        bad = {"name": "badcanary", "url_tpl": "ftp://x.test/{u}",
               "url_main": ""}
        fetch_bad = mock.AsyncMock()
        with mock.patch.object(Tdox, "fetch_page", new=fetch_bad):
            self.assertFalse(await Tdox.site_catch_all(
                None, bad, "alice", None, sem))
        fetch_bad.assert_not_awaited()
        self.assertNotIn("badcanary", Tdox._CANARY)

    async def test_check_site_bad_url_and_error_status(self):
        stream = FakeStream()
        fetch = mock.AsyncMock()
        bad = {"name": "badsite", "url_tpl": "ftp://x.test/{u}",
               "url_main": ""}
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            hit = await Tdox.check_site(
                None, bad, "alice", asyncio.Semaphore(2), stream)
        self.assertIsNone(hit)
        self.assertEqual(stream.site_results["badsite"], "bad-url")
        fetch.assert_not_awaited()

        for page, reason in (
                (Tdox.Page(error="TimeoutError"), "TimeoutError"),
                (Tdox.Page(302, "move", "https://s.test/alice",
                           "text/html"), "http-302"),
                (Tdox.Page(429, "slow", "https://s.test/alice",
                           "text/html"), "http-429")):
            with self.subTest(reason=reason):
                stream = FakeStream()
                site = {"name": "s", "url_tpl": "https://s.test/{u}",
                        "url_main": ""}
                fetch = mock.AsyncMock(return_value=page)
                with mock.patch.object(Tdox, "fetch_page", new=fetch):
                    hit = await Tdox.check_site(
                        None, site, "alice", asyncio.Semaphore(2), stream)
                self.assertIsNone(hit)
                self.assertEqual(stream.site_results["s"], reason)
                self.assertEqual(stream.hits, [])

    async def test_check_site_posts_payload_and_builds_hit(self):
        Tdox.CFG.strict = False
        stream = FakeStream()
        site = {"name": "postsite",
                "url_tpl": "https://x.test/profile/{u}",
                "url_main": "", "method": "POST",
                "payload": {"username": "{username}", "alt": "{u}",
                            "fixed": 1},
                "check": "message", "presence": ["ok"], "absence": [],
                "category": "social"}
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, "ok", "https://x.test/profile/alice", "text/html"))
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(2), stream)
        self.assertIsNotNone(hit)
        self.assertEqual(fetch.await_args.args[:3],
                         (None, "POST",
                          "https://x.test/profile/alice"))
        kwargs = fetch.await_args.kwargs
        self.assertEqual(kwargs["data"],
                         {"username": "alice", "alt": "alice", "fixed": 1})
        self.assertNotIn("json", kwargs)
        self.assertEqual(hit.source, "postsite")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "alice")
        self.assertEqual(hit.url, "https://x.test/profile/alice")
        self.assertEqual(hit.confidence, 72)
        self.assertEqual(hit.extra["verify"], "message")
        self.assertEqual(hit.extra["evidence"]["status"], 200)
        self.assertEqual(len(hit.extra["evidence"]["sha256"]), 16)
        self.assertEqual(stream.site_results["postsite"], "ok")
        self.assertEqual(stream.hits, [hit])

    async def test_check_site_wmn_hit_has_registry_and_evidence(self):
        Tdox.CFG.strict = False
        stream = FakeStream()
        site = {"name": "wmnsite", "url_tpl": "https://w.test/{u}",
                "url_main": "", "check": "wmn", "e_code": 200,
                "m_code": 404, "e_string": "unique-marker-123",
                "m_string": "", "category": "social",
                "registry": "wmn"}
        body = ("<html><head><title>alice</title></head>"
                "<body>unique-marker-123</body></html>")
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, body, "https://w.test/alice", "text/html"))
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(2), stream)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.source, "wmnsite")
        self.assertEqual(hit.confidence, 85)
        self.assertEqual(hit.extra["registry"], "wmn")
        self.assertEqual(hit.extra["verify"], "wmn-match")
        self.assertEqual(hit.extra["evidence"]["verify"], "wmn-match")
        self.assertEqual(hit.extra["evidence"]["status"], 200)
        self.assertEqual(hit.extra["evidence"]["final_url"],
                         "https://w.test/alice")
        self.assertFalse(hit.extra["evidence"]["cached"])
        self.assertTrue(hit.extra["evidence"]["retrieved_at"].endswith("Z"))
        self.assertEqual(stream.site_results["wmnsite"], "ok")
        self.assertEqual(stream.hits, [hit])

    async def test_username_grid_counts_internal_errors_and_filters(self):
        sites = [
            {"name": "alpha", "url_tpl": "https://a.test/{u}",
             "url_main": "", "category": "social"},
            {"name": "beta", "url_tpl": "https://b.test/{u}",
             "url_main": "", "category": "social"},
            {"name": "gamma", "url_tpl": "https://g.test/{u}",
             "url_main": "", "category": "social"},
        ]
        hit = Tdox.Hit("alpha", "profile", "alice")
        check = mock.AsyncMock(side_effect=[hit, RuntimeError("boom")])
        load = mock.AsyncMock(return_value=sites)
        stream = FakeStream()
        with mock.patch.object(Tdox, "load_sites", new=load), \
                mock.patch.object(Tdox, "check_site", new=check):
            hits = await Tdox.username_grid(
                None, "alice", asyncio.Semaphore(2), stream,
                only={"alpha", "beta"})
        self.assertEqual(hits, [hit])
        self.assertEqual(stream.total, 2)
        self.assertEqual(stream.reject_reasons.get("internal-error"), 1)
        self.assertEqual(stream.site_results.get("beta"), "internal-error")
        self.assertEqual(
            [call.args[1]["name"] for call in check.await_args_list],
            ["alpha", "beta"])
        self.assertNotIn("gamma", stream.site_results)

    async def test_username_grid_propagates_cancellation(self):
        sites = [{"name": "alpha", "url_tpl": "https://a.test/{u}",
                  "url_main": "", "category": "social"}]
        check = mock.AsyncMock(side_effect=asyncio.CancelledError())
        with mock.patch.object(Tdox, "load_sites",
                               new=mock.AsyncMock(return_value=sites)), \
                mock.patch.object(Tdox, "check_site", new=check):
            with self.assertRaises(asyncio.CancelledError):
                await Tdox.username_grid(
                    None, "alice", asyncio.Semaphore(2), FakeStream())


class WmnCacheTests(AsyncCase):

    async def test_wmn_cache_serves_fresh_copy_and_offline_does_not_fetch(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "wmn.json"
            cache.write_text(json.dumps({"sites": [{"name": "cached"}]}),
                             encoding="utf-8")
            with mock.patch.object(Tdox, "WMN_CACHE", cache):
                session = FakeSession()
                data = await Tdox.fetch_wmn_data(session, FakeStream())
                self.assertEqual(data["sites"][0]["name"], "cached")
                self.assertEqual(session.calls, [])
                Tdox.CFG.refresh = True
                Tdox.CFG.offline = True
                data = await Tdox.fetch_wmn_data(FakeSession(),
                                                 FakeStream())
                self.assertEqual(data["sites"][0]["name"], "cached")
                cache.unlink()
                self.assertIsNone(await Tdox.fetch_wmn_data(
                    FakeSession(), FakeStream()))
                self.assertIsNone(await Tdox.fetch_wmn_data(
                    None, FakeStream()))

    async def test_wmn_download_writes_cache_and_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "wmn.json"
            payload = b'{"sites": [{"name": "fresh"}]}'
            session = FakeSession(FakeResponse(
                status=200, body=payload, charset="utf-8",
                headers={"Content-Type": "application/json"}))
            with mock.patch.object(Tdox, "WMN_CACHE", cache):
                data = await Tdox.fetch_wmn_data(session, FakeStream())
                self.assertEqual(data["sites"][0]["name"], "fresh")
                self.assertTrue(cache.exists())
                self.assertEqual(cache.read_text(encoding="utf-8"),
                                 payload.decode("utf-8"))
                self.assertEqual(len(session.calls), 1)
                self.assertEqual(session.calls[0][1], Tdox.WMN_URL)
                cached = await Tdox.fetch_wmn_data(
                    FakeSession(), FakeStream())
                self.assertEqual(cached["sites"][0]["name"], "fresh")

                broken = FakeSession(FakeResponse(
                    status=200, body=b"not json", charset="utf-8",
                    headers={"Content-Type": "application/json"}))
                self.assertEqual(
                    (await Tdox.fetch_wmn_data(broken, FakeStream()))
                    ["sites"][0]["name"], "fresh")

                cache.unlink()
                failed = FakeSession(FakeResponse(status=500, body=b"no"))
                self.assertIsNone(
                    await Tdox.fetch_wmn_data(failed, FakeStream()))
                self.assertFalse(cache.exists())


class AsyncLookupTests(AsyncCase):

    async def test_gitlab_full_matches_login_case_insensitively(self):
        data = [
            {"username": "bob"},
            {"username": "Alice", "name": "Alice A", "bio": "bio",
             "location": "Helsinki", "organization": "ACME",
             "created_at": "2020-01-02T03:04:05Z",
             "avatar_url": "https://a.test/a.png", "id": 7,
             "web_url": "https://gitlab.com/Alice"},
        ]
        page = mock.AsyncMock(return_value=data)
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.gitlab_full(None, "alice", FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "gitlab")
        self.assertEqual(hit.kind, "enriched")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://gitlab.com/Alice")
        self.assertEqual(hit.confidence, 92)
        self.assertIn("name=Alice A", hit.detail)
        self.assertIn("bio=bio", hit.detail)
        self.assertIn("location=Helsinki", hit.detail)
        self.assertIn("company=ACME", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertEqual(hit.extra["id"], 7)
        self.assertEqual(hit.extra["avatar"], "https://a.test/a.png")
        self.assertEqual(page.await_args.kwargs["params"],
                         {"username": "alice"})
        with mock.patch.object(Tdox, "_json_page",
                               new=mock.AsyncMock(return_value={"bad": 1})):
            self.assertEqual(
                await Tdox.gitlab_full(None, "alice", FakeStream()), [])

    async def test_gitlab_full_ignores_malformed_entries(self):
        with mock.patch.object(Tdox, "_json_page",
                               new=mock.AsyncMock(return_value=[
                                   "not-a-dict", None, 5])):
            hits = await Tdox.gitlab_full(None, "alice", FakeStream())
        self.assertEqual(hits, [])

    async def test_gitea_and_codeberg_quote_username_and_reject_other_login(self):
        calls = []

        def fake_json(session, url, **kwargs):
            calls.append(url)
            return {"login": "Alice Smith", "full_name": "Alice Smith",
                    "description": "bio", "location": "Turku",
                    "website": "https://alice.test",
                    "email": "alice@users.noreply.github.com",
                    "created": "2021-02-03T04:05:06Z", "id": 9,
                    "avatar_url": "https://a.test/a.png"}

        page = mock.AsyncMock(side_effect=fake_json)
        with mock.patch.object(Tdox, "_json_page", new=page):
            gitea_hits = await Tdox.gitea_full(
                None, "alice smith", FakeStream())
            codeberg_hits = await Tdox.codeberg_full(
                None, "alice smith", FakeStream())
        self.assertEqual(calls[0],
                         "https://gitea.com/api/v1/users/alice%20smith")
        self.assertEqual(calls[1],
                         "https://codeberg.org/api/v1/users/alice%20smith")
        self.assertEqual(gitea_hits[0].source, "gitea")
        self.assertEqual(gitea_hits[0].kind, "profile:code")
        self.assertEqual(gitea_hits[0].confidence, 92)
        self.assertNotIn("noreply", gitea_hits[0].detail)
        self.assertEqual(gitea_hits[0].extra["email"], "")
        self.assertEqual(codeberg_hits[0].source, "codeberg")
        self.assertEqual(codeberg_hits[0].confidence, 92)
        self.assertIn("joined=2021-02-03", codeberg_hits[0].detail)
        self.assertIsNone(codeberg_hits[0].extra["email"])

        with mock.patch.object(Tdox, "_json_page", new=mock.AsyncMock(
                return_value={"login": "bob", "full_name": "Bob"})):
            self.assertEqual(
                await Tdox.gitea_full(None, "alice", FakeStream()), [])
            self.assertEqual(
                await Tdox.codeberg_full(None, "alice", FakeStream()), [])

    async def test_hackernews_full_emits_profile(self):
        payload = {"username": "alice", "karma": 123,
                   "created_at": "2020-01-02T03:04:05Z",
                   "submitted": [1, 2, 3], "about": "hello world"}
        page = mock.AsyncMock(return_value=payload)
        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.hackernews_full(None, "alice", stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "hackernews")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "alice")
        self.assertEqual(hit.url, "https://news.ycombinator.com/user?id=alice")
        self.assertEqual(hit.confidence, 92)
        self.assertIn("karma=123", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertIn("submitted=3", hit.detail)
        self.assertIn("about=hello world", hit.detail)
        self.assertEqual(hit.extra["karma"], 123)
        self.assertEqual(hit.extra["bio"], "hello world")
        self.assertEqual(stream.hits, [hit])
        self.assertEqual(page.await_args.args[1],
                         "https://hn.algolia.com/api/v1/users/alice")
        with mock.patch.object(Tdox, "_json_page",
                               new=mock.AsyncMock(return_value={})):
            self.assertEqual(
                await Tdox.hackernews_full(None, "alice", FakeStream()), [])

    async def test_stackexchange_full_emits_weak_handle_hit(self):
        payload = {"items": [
            {"display_name": "bob", "reputation": 999999},
            {"display_name": "Alice", "reputation": 42,
             "badge_counts": {"gold": 1}, "location": "Helsinki",
             "website_url": "https://alice.test", "user_id": 7,
             "creation_date": 1577923200,
             "profile_image": "https://x.test/a.png",
             "link": "https://stackoverflow.com/users/7/alice"},
        ]}
        page = mock.AsyncMock(return_value=payload)
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.stackexchange_full(
                None, "alice", FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "stackoverflow")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.confidence, 68)
        self.assertEqual(hit.scope, "handle")
        self.assertIn("display name match, not proof", hit.detail)
        self.assertIn("rep=42", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertEqual(hit.extra["id"], 7)
        self.assertEqual(hit.extra["username"], "alice")
        self.assertEqual(hit.extra["avatar"], "https://x.test/a.png")
        self.assertEqual(hit.url, "https://stackoverflow.com/users/7/alice")

        bad_date = {"items": [{"display_name": "alice",
                               "creation_date": "not-a-number"}]}
        with mock.patch.object(Tdox, "_json_page",
                               new=mock.AsyncMock(return_value=bad_date)):
            hit = (await Tdox.stackexchange_full(
                None, "alice", FakeStream()))[0]
        self.assertNotIn("joined=", hit.detail)
        with mock.patch.object(Tdox, "_json_page", new=mock.AsyncMock(
                return_value={"items": [{"display_name": "bob"}]})):
            self.assertEqual(await Tdox.stackexchange_full(
                None, "alice", FakeStream()), [])

    async def test_stackexchange_full_ignores_malformed_items(self):
        payload = {"items": [
            "not-a-dict", None,
            {"display_name": "alice", "reputation": 1},
        ]}
        with mock.patch.object(Tdox, "_json_page",
                               new=mock.AsyncMock(return_value=payload)):
            hits = await Tdox.stackexchange_full(
                None, "alice", FakeStream())
        self.assertEqual([hit.title for hit in hits], ["alice"])

    async def test_chesscom_full_parses_profile_fields(self):
        page = mock.AsyncMock(return_value={
            "username": "alice", "name": "Alice", "followers": 5,
            "country": "https://api.chess.com/pub/country/FI",
            "joined": 1577836800, "player_id": 1,
            "avatar": "https://x.test/a.png",
            "url": "https://www.chess.com/member/alice"})
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.chesscom_full(
                None, "Alice", FakeStream())
        self.assertEqual(page.await_args.args[1],
                         "https://api.chess.com/pub/player/alice")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "chesscom")
        self.assertEqual(hit.kind, "profile:gaming")
        self.assertEqual(hit.confidence, 88)
        self.assertIn("name=Alice", hit.detail)
        self.assertIn("followers=5", hit.detail)
        self.assertIn("joined=2020-01-01", hit.detail)
        self.assertEqual(hit.extra["avatar"], "https://x.test/a.png")
        self.assertEqual(hit.url, "https://www.chess.com/member/alice")
        with mock.patch.object(Tdox, "_json_page", new=mock.AsyncMock(
                return_value={"username": "alice", "joined": "bad"})):
            hit = (await Tdox.chesscom_full(
                None, "alice", FakeStream()))[0]
        self.assertNotIn("joined=", hit.detail)

    async def test_lichess_full_parses_profile_fields(self):
        page = mock.AsyncMock(return_value={
            "username": "Alice", "title": "GM",
            "createdAt": "2020-01-02T03:04:05Z",
            "seenAt": "2026-01-01T00:00:00Z",
            "perfs": {"blitz": {"rating": 2500},
                      "rapid": {"rating": 2400}},
            "profile": {"bio": "hi", "country": "FI"}})
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.lichess_full(None, "alice", FakeStream())
        self.assertEqual(page.await_args.args[1],
                         "https://lichess.org/api/user/alice")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "lichess")
        self.assertEqual(hit.kind, "profile:gaming")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.confidence, 90)
        self.assertIn("title=GM", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertIn("blitz=2500", hit.detail)
        self.assertIn("rapid=2400", hit.detail)
        self.assertIn("bio=hi", hit.detail)
        self.assertEqual(hit.extra["country"], "FI")

    async def test_profile_lookups_reject_other_usernames(self):
        cases = []

        async def run(name, func, payload, patch_name="_json_page"):
            stream = FakeStream()
            patcher = mock.patch.object(
                Tdox, patch_name,
                new=mock.AsyncMock(return_value=payload))
            with patcher:
                hits = await func(None, "alice", stream)
            self.assertEqual(
                hits, [], "%s emitted a hit for wrong user: %r"
                % (name, [hit.title for hit in hits]))

        cases = [
            ("hackernews_full", Tdox.hackernews_full,
             {"username": "bob", "karma": 1}, "_json_page"),
            ("lichess_full", Tdox.lichess_full,
             {"username": "bob", "perfs": {}}, "_json_page"),
            ("chesscom_full", Tdox.chesscom_full,
             {"username": "bob"}, "_json_page"),
            ("reddit_full", Tdox.reddit_full,
             {"data": {"name": "bob"}}, "_json_page"),
            ("dockerhub_full", Tdox.dockerhub_full,
             {"username": "bob"}, "_json_page"),
            ("crates_full", Tdox.crates_full,
             {"user": {"login": "bob"}}, "_json_page"),
            ("devto_full", Tdox.devto_full,
             {"username": "bob"}, "_json_page"),
            ("codeforces_full", Tdox.codeforces_full,
             {"status": "OK", "result": [{"handle": "bob"}]}, "_json_page"),
            ("leetcode_full", Tdox.leetcode_full,
             {"data": {"matchedUser": {"username": "bob"}}}, "_post_json"),
            ("twitch_full", Tdox.twitch_full,
             {"data": {"user": {"login": "bob"}}}, "_post_json"),
        ]
        for name, func, payload, patch_name in cases:
            with self.subTest(func=name):
                await run(name, func, payload, patch_name)

        with self.subTest(func="huggingface_full"):
            page = mock.AsyncMock(side_effect=[{"user": "bob"}, {}])
            with mock.patch.object(Tdox, "_json_page", new=page):
                hits = await Tdox.huggingface_full(
                    None, "alice", FakeStream())
            self.assertEqual(hits, [])

    async def test_malformed_api_shapes_do_not_crash(self):
        stream = FakeStream()
        with self.subTest(func="leetcode_full"):
            page = mock.AsyncMock(return_value={"data": ["unexpected"]})
            with mock.patch.object(Tdox, "_post_json", new=page):
                hits = await Tdox.leetcode_full(None, "alice", stream)
            self.assertEqual(hits, [])
        with self.subTest(func="twitch_full"):
            page = mock.AsyncMock(return_value={"data": ["unexpected"]})
            with mock.patch.object(Tdox, "_post_json", new=page):
                hits = await Tdox.twitch_full(None, "alice", stream)
            self.assertEqual(hits, [])
        with self.subTest(func="reddit_full"):
            page = mock.AsyncMock(return_value={"data": ["unexpected"]})
            with mock.patch.object(Tdox, "_json_page", new=page):
                hits = await Tdox.reddit_full(None, "alice", stream)
            self.assertEqual(hits, [])
        with self.subTest(func="github_budget"):
            Tdox._GITHUB_BUDGET.update({"remaining": None, "at": 0.0})
            page = mock.AsyncMock(return_value={"resources": ["unexpected"]})
            with mock.patch.object(Tdox, "_json_page", new=page):
                budget = await Tdox.github_budget(None, {})
            self.assertEqual(budget, 60)

    async def test_twitch_full_posts_gql_with_client_id(self):
        payload = {"data": {"user": {
            "login": "alice", "displayName": "Alice",
            "description": "bio", "createdAt": "2020-01-02T00:00:00Z",
            "followers": {"totalCount": 42},
            "profileImageURL": "https://x.test/p.png"}}}
        page = mock.AsyncMock(return_value=payload)
        with mock.patch.object(Tdox, "_post_json", new=page):
            hits = await Tdox.twitch_full(None, "alice", FakeStream())
        self.assertEqual(page.await_args.args[1],
                         "https://gql.twitch.tv/gql")
        self.assertEqual(page.await_args.args[2],
                         {"query": Tdox.TWITCH_QUERY,
                          "variables": {"l": "alice"}})
        self.assertEqual(
            page.await_args.kwargs["headers"]["Client-ID"],
            Tdox.TWITCH_CLIENT_ID)
        hit = hits[0]
        self.assertEqual(hit.source, "twitch")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://www.twitch.tv/alice")
        self.assertEqual(hit.confidence, 90)
        self.assertIn("followers=42", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertIn("bio=bio", hit.detail)
        self.assertEqual(hit.extra["login"], "alice")
        self.assertEqual(hit.extra["display_name"], "Alice")
        self.assertEqual(hit.extra["avatar"], "https://x.test/p.png")

    async def test_crates_full_emits_profile_and_social_link(self):
        page = mock.AsyncMock(return_value={
            "user": {"login": "alice", "name": "Alice",
                     "url": "https://github.com/alice",
                     "created_at": "2020-01-02T03:04:05Z"}})
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.crates_full(None, "alice", FakeStream())
        self.assertEqual(page.await_args.args[1],
                         "https://crates.io/api/v1/users/alice")
        hit = hits[0]
        self.assertEqual(hit.source, "crates")
        self.assertEqual(hit.kind, "profile:code")
        self.assertEqual(hit.confidence, 90)
        self.assertIn("name=Alice", hit.detail)
        self.assertIn("github=https://github.com/alice", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertIn("https://github.com/alice", hit.extra["links"])

    async def test_dockerhub_full_emits_profile_and_quotes_username(self):
        payload = {"username": "alice smith", "full_name": "Alice A",
                   "company": "ACME", "location": "Helsinki",
                   "date_joined": "2020-01-02T03:04:05Z"}
        page = mock.AsyncMock(return_value=payload)
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.dockerhub_full(
                None, "alice smith", FakeStream())
        self.assertEqual(
            page.await_args.args[1],
            "https://hub.docker.com/v2/users/alice%20smith/")
        hit = hits[0]
        self.assertEqual(hit.source, "dockerhub")
        self.assertEqual(hit.kind, "profile:code")
        self.assertEqual(hit.title, "alice smith")
        self.assertEqual(hit.confidence, 90)
        self.assertIn("name=Alice A", hit.detail)
        self.assertIn("company=ACME", hit.detail)
        self.assertIn("location=Helsinki", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertEqual(hit.extra["company"], "ACME")

    async def test_emailrep_is_skipped_without_key_and_sends_key_header(self):
        page = mock.AsyncMock(side_effect=AssertionError("no call"))
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page):
            self.assertEqual(await Tdox.emailrep_check(
                None, "a@b.co", FakeStream()), [])
        page.assert_not_awaited()
        page = mock.AsyncMock(return_value={"status": "fail"})
        with mock.patch.dict(os.environ, {"EMAILREP_API_KEY": "k"},
                             clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page):
            self.assertEqual(await Tdox.emailrep_check(
                None, "a@b.co", FakeStream()), [])
        self.assertEqual(page.await_args.args[1],
                         "https://emailrep.io/a%40b.co")
        headers = page.await_args.kwargs["headers"]
        self.assertEqual(headers["Key"], "k")
        self.assertEqual(headers["Accept"], "application/json")

    async def test_emailrep_maps_reputation_and_details(self):
        payload = {"reputation": "high", "suspicious": False,
                   "references": 3,
                   "details": {"profiles": ["github", "x"],
                               "data_breach": True, "domain_exists": True,
                               "disposable": False}}
        page = mock.AsyncMock(return_value=payload)
        with mock.patch.dict(os.environ, {"EMAILREP_API_KEY": "k"},
                             clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.emailrep_check(
                None, "a@b.co", FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "emailrep")
        self.assertEqual(hit.kind, "reputation")
        self.assertEqual(hit.title, "a@b.co")
        self.assertEqual(hit.confidence, 80)
        self.assertIn("reputation=high", hit.detail)
        self.assertIn("suspicious=False", hit.detail)
        self.assertIn("profiles=github,x", hit.detail)
        self.assertIn("breach=True", hit.detail)
        self.assertIn("disposable=False", hit.detail)
        self.assertEqual(hit.extra["references"], 3)
        self.assertEqual(hit.url, "https://emailrep.io/a@b.co")

        page = mock.AsyncMock(return_value={
            "reputation": "unknown", "suspicious": True, "details": {}})
        with mock.patch.dict(os.environ, {"EMAILREP_API_KEY": "k"},
                             clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page):
            hit = (await Tdox.emailrep_check(
                None, "a@b.co", FakeStream()))[0]
        self.assertEqual(hit.confidence, 60)

    async def test_username_leaks_downgrades_and_marks_same_handle(self):
        one = Tdox.Hit("hudsonrock", "infostealer", "PC",
                       detail="ip=1.2.3.4", confidence=92)
        two = Tdox.Hit("leakcheck", "breach", "Breach",
                       detail="breach date 2020", confidence=50)
        three = Tdox.Hit("leakcheck", "breach", "Other",
                         detail="x  same handle, not proof", confidence=70)
        with mock.patch.object(
                Tdox, "hudson_rock_username",
                new=mock.AsyncMock(return_value=[one])), \
                mock.patch.object(
                    Tdox, "leakcheck",
                    new=mock.AsyncMock(return_value=[two, three])):
            hits = await Tdox.username_leaks(
                None, "alice", FakeStream())
        self.assertEqual(len(hits), 3)
        self.assertEqual(one.confidence, 65)
        self.assertEqual(two.confidence, 50)
        self.assertEqual(three.confidence, 65)
        for hit in hits:
            self.assertIs(hit.extra["same_handle"], True)
            self.assertEqual(hit.extra["attribution"], "weak")
            self.assertIn("same handle, not proof", hit.detail)
        self.assertEqual(one.detail.count("same handle, not proof"), 1)
        self.assertEqual(three.detail.count("same handle, not proof"), 1)

    async def test_leaks_pass_routes_target_types_and_drops_exceptions(self):
        email_hit = Tdox.Hit("xposedornot", "exposure", "1", confidence=80)
        breach_hit = Tdox.Hit("leakcheck", "breach", "B", confidence=70)

        async def failing(*args, **kwargs):
            raise RuntimeError("boom")

        xposed = mock.AsyncMock(return_value=[email_hit])
        leak = mock.AsyncMock(side_effect=failing)
        hudson = mock.AsyncMock(return_value="not-a-list")
        hibp = mock.AsyncMock(return_value=[breach_hit, "junk"])
        with mock.patch.object(Tdox, "xposedornot", new=xposed), \
                mock.patch.object(Tdox, "leakcheck", new=leak), \
                mock.patch.object(Tdox, "hudson_rock", new=hudson), \
                mock.patch.object(Tdox, "hibp_check", new=hibp):
            hits = await Tdox.leaks_pass(
                None, "a@b.co", FakeStream())
        self.assertEqual(hits, [email_hit, breach_hit])
        xposed.assert_awaited_once()
        leak.assert_awaited_once()
        hudson.assert_awaited_once()
        hibp.assert_awaited_once()

        leak = mock.AsyncMock(return_value=[breach_hit])
        with mock.patch.object(Tdox, "leakcheck", new=leak):
            self.assertEqual(await Tdox.leaks_pass(
                None, "example.com", FakeStream()), [breach_hit])
        leak.assert_awaited_once_with(
            None, "example.com", mock.ANY)

        username_result = Tdox.Hit("hudsonrock", "infostealer", "PC")
        user_leaks = mock.AsyncMock(return_value=[username_result])
        with mock.patch.object(Tdox, "username_leaks", new=user_leaks):
            self.assertEqual(await Tdox.leaks_pass(
                None, "alice", FakeStream()), [username_result])
        user_leaks.assert_awaited_once_with(None, "alice", mock.ANY)

    async def test_dnsbl_check_queries_all_zones_and_ignores_refusals(self):
        calls = []

        async def fake_doh(session, name, rtype, limiter=None):
            calls.append((name, rtype))
            if name.endswith("zen.spamhaus.org"):
                return ["127.0.0.2"]
            if name.endswith("bl.spamcop.net"):
                return ["127.0.0.4"]
            if name.endswith("dnsbl-1.uceprotect.net"):
                return ["127.255.255.254"]
            return []

        stream = FakeStream()
        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh):
            hits = await Tdox.dnsbl_check(None, "8.8.4.4", stream)
        self.assertEqual([call[0] for call in calls], [
            "4.4.8.8.zen.spamhaus.org", "4.4.8.8.bl.spamcop.net",
            "4.4.8.8.dnsbl-1.uceprotect.net", "4.4.8.8.all.s5h.net"])
        self.assertTrue(all(call[1] == "A" for call in calls))
        self.assertEqual(len(hits), 2)
        first, second = hits
        self.assertEqual(first.source, "dnsbl")
        self.assertEqual(first.kind, "reputation")
        self.assertEqual(first.title, "Spamhaus ZEN")
        self.assertEqual(first.detail, "listed on Spamhaus ZEN (SBL)")
        self.assertEqual(first.confidence, 80)
        self.assertEqual(first.extra["reason"], "SBL")
        self.assertEqual(first.extra["zone"], "zen.spamhaus.org")
        self.assertEqual(second.title, "SpamCop")
        self.assertEqual(second.detail, "listed on SpamCop (listed)")
        self.assertEqual(second.extra["reason"], "listed")
        self.assertEqual(stream.hits, hits)

        calls.clear()
        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh):
            self.assertEqual(await Tdox.dnsbl_check(
                None, "2001:db8::1", FakeStream()), [])
            self.assertEqual(await Tdox.dnsbl_check(
                None, "1.2.3.4/24", FakeStream()), [])
        self.assertEqual(calls, [])

    async def test_wallet_full_reports_bitcoin_address(self):
        address = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
        page = mock.AsyncMock(return_value={
            "chain_stats": {"funded_txo_sum": 150000000,
                            "spent_txo_sum": 50000000, "tx_count": 3},
            "mempool_stats": {"tx_count": 1}})
        peers = mock.AsyncMock(return_value=[])
        with mock.patch.object(Tdox, "_json_page", new=page), \
                mock.patch.object(Tdox, "bitcoin_peers", new=peers):
            hits = await Tdox.wallet_full(None, address, FakeStream())
        self.assertEqual(page.await_args.args[1],
                         "https://mempool.space/api/address/" + address)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "bitcoin")
        self.assertEqual(hit.kind, "wallet")
        self.assertEqual(hit.confidence, 92)
        self.assertEqual(hit.title, address[:24] + "\u2026")
        self.assertIn("balance=1.00000000 BTC", hit.detail)
        self.assertIn("txs=4", hit.detail)
        self.assertIn("received=1.50000000 BTC", hit.detail)
        self.assertEqual(hit.extra["chain"], "btc")
        self.assertEqual(hit.extra["balance"], 1.0)
        self.assertEqual(hit.extra["tx_count"], 4)
        self.assertEqual(hit.url,
                         "https://mempool.space/address/" + address)
        peers.assert_awaited_once()

    async def test_wallet_full_ethereum_blockscout_and_ethplorer_fallback(self):
        address = "0x" + "a" * 40

        async def fake_json(session, url, **kwargs):
            if url.endswith("/counters"):
                return {"transactions_count": 7}
            if "getAddressHistory" in url:
                return {"operations": []}
            if url.endswith("/addresses/" + address):
                return {"hash": address,
                        "coin_balance": "2000000000000000000",
                        "transaction_count": 5, "exchange_rate": "2000.5",
                        "ens_domain_name": "alice.eth",
                        "is_contract": False}
            raise AssertionError(url)

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.wallet_full(None, address, FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "ethereum")
        self.assertEqual(hit.confidence, 92)
        self.assertEqual(hit.title, address[:10] + "\u2026" + address[-6:])
        self.assertIn("balance=2.000000 ETH", hit.detail)
        self.assertIn("txs=7", hit.detail)
        self.assertIn("~$4,001", hit.detail)
        self.assertIn("ens=alice.eth", hit.detail)
        self.assertEqual(hit.extra["balance"], 2.0)
        self.assertEqual(hit.extra["tx_count"], 7)
        self.assertEqual(hit.extra["ens"], "alice.eth")
        self.assertAlmostEqual(hit.extra["usd"], 4001.0)

        async def fallback_json(session, url, **kwargs):
            if "getAddressHistory" in url:
                return {"operations": []}
            if "getAddressInfo" in url:
                return {"ETH": {"balance": 0.5}, "countTxs": 2,
                        "tokens": [{"tokenInfo": {"symbol": "USDC"}},
                                   "junk"]}
            return {}

        with mock.patch.object(Tdox, "_json_page",
                               side_effect=fallback_json):
            hits = await Tdox.wallet_full(None, address, FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.confidence, 85)
        self.assertIn("balance=0.500000 ETH", hit.detail)
        self.assertIn("txs=2", hit.detail)
        self.assertIn("tokens=USDC", hit.detail)
        self.assertEqual(hit.extra["tokens"], ["USDC"])
        self.assertTrue(hit.url.startswith("https://etherscan.io/address/"))

    async def test_mastodon_webfinger_probes_instances_and_emits_hit(self):
        def responder(method, url, kwargs):
            if "mastodon.social" in url:
                return FakeResponse(
                    status=200,
                    json_data={"links": [{
                        "rel": "http://webfinger.net/rel/profile-page",
                        "href": "https://mastodon.social/@alice"}]})
            return FakeResponse(status=404, json_data={"error": "not found"})

        session = FakeSession(responder)
        stream = FakeStream()
        hits = await Tdox.mastodon_webfinger(session, "alice", stream)
        self.assertEqual(len(session.calls), len(Tdox.MASTODON_INSTANCES))
        for index, instance in enumerate(Tdox.MASTODON_INSTANCES):
            call = session.calls[index]
            self.assertIn("https://%s/.well-known/webfinger" % instance,
                          call[1])
            self.assertEqual(call[2]["params"]["resource"],
                             "acct:alice@" + instance)
            self.assertEqual(call[2]["headers"]["Accept"],
                             "application/jrd+json")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "mastodon")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "@alice@mastodon.social")
        self.assertEqual(hit.detail, "instance=mastodon.social")
        self.assertEqual(hit.url, "https://mastodon.social/@alice")
        self.assertEqual(hit.confidence, 85)
        self.assertEqual(stream.hits, hits)

    async def test_mastodon_webfinger_ignores_malformed_links(self):
        def responder(method, url, kwargs):
            return FakeResponse(status=200, json_data={"links": ["bad"]})

        hits = await Tdox.mastodon_webfinger(
            FakeSession(responder), "alice", FakeStream())
        self.assertEqual(hits, [])

    async def test_mastodon_profile_fields_links_and_first_hit_wins(self):
        account = {
            "id": "42", "display_name": "Alice",
            "note": '<p>Hello <a href="https://alice.test">site</a></p>',
            "url": "https://mastodon.online/@alice",
            "fields": [
                {"name": "Location", "value": "Helsinki"},
                {"name": "Website", "value": "https://alice.test"},
                {"name": "Duplicate", "value": "https://alice.test"},
                "bad", {"name": "Empty", "value": ""},
            ]}
        page = mock.AsyncMock(side_effect=[None, account, {"id": "99"}])
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.mastodon_profile(
                None, "alice", FakeStream())
        self.assertEqual(page.await_count, 2)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "mastodon")
        self.assertEqual(hit.kind, "identity")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://mastodon.online/@alice")
        self.assertEqual(hit.confidence, 88)
        self.assertIn("name=Alice", hit.detail)
        self.assertIn("location=Helsinki", hit.detail)
        self.assertIn("bio=Hello site", hit.detail)
        self.assertIn("links=1", hit.detail)
        self.assertEqual(hit.extra["links"], ["https://alice.test"])
        self.assertEqual(hit.extra["instance"], "mastodon.online")

    async def test_wayback_username_limits_rows_and_handles_errors(self):
        rows = [["original", "timestamp"], ["bad"], "not-a-row"]
        for index in range(12):
            rows.append(["https://x.test/p%d" % index,
                         "20200101120000"])
        session = FakeSession(lambda method, url, kwargs: FakeResponse(
            status=200, json_data=rows))
        hits = await Tdox.wayback_username(session, "alice", FakeStream())
        self.assertEqual(len(hits), 7)
        first = hits[0]
        self.assertEqual(first.source, "wayback")
        self.assertEqual(first.kind, "archive")
        self.assertEqual(first.title, "https://x.test/p0")
        self.assertEqual(first.detail, "archived 20200101")
        self.assertEqual(
            first.url,
            "https://web.archive.org/web/20200101120000/https://x.test/p0")
        self.assertEqual(first.confidence, 70)
        params = session.calls[0][2]["params"]
        self.assertEqual(params["url"], "*alice*")

        for response_or_error in (
                FakeResponse(status=404, json_data={}),
                FakeResponse(status=200, json_data={"rows": []}),
                ValueError("broken json")):
            with self.subTest(item=response_or_error):
                if isinstance(response_or_error, BaseException):
                    sess = FakeSession(response_or_error)
                else:
                    sess = FakeSession(
                        lambda method, url, kwargs,
                        r=response_or_error: r)
                self.assertEqual(await Tdox.wayback_username(
                    sess, "alice", FakeStream()), [])

    async def test_hudson_rock_skips_bad_rows_and_caps_results(self):
        rows = [None, "bad"]
        for index in range(12):
            rows.append({
                "computer_name": "PC%d" % index,
                "stealer_family": "RedLine",
                "operating_system": "Windows 10",
                "ip": "1.2.3.%d" % index,
                "date_compromised": "2024-01-02T03:04:05Z",
                "malware_path": "C:\\Users\\Alice\\Documents\\file",
                "total_user_services": 4,
                "top_logins": ["a"]})
        page = mock.AsyncMock(return_value={"stealers": rows})
        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=page):
            hits = await Tdox.hudson_rock(
                None, "a@b.co", stream)
        self.assertEqual(len(hits), 8)
        self.assertEqual(len(stream.hits), 8)
        first = hits[0]
        self.assertEqual(first.source, "hudsonrock")
        self.assertEqual(first.kind, "infostealer")
        self.assertEqual(first.title, "PC0")
        self.assertEqual(first.confidence, 92)
        self.assertIn("family=RedLine", first.detail)
        self.assertIn("os=Windows 10", first.detail)
        self.assertIn("windows-user=Alice", first.detail)
        self.assertIn("ip=1.2.3.0", first.detail)
        self.assertIn("saved-logins=4", first.detail)
        self.assertIn("date=2024-01-02", first.detail)
        self.assertEqual(first.extra["email"], "a@b.co")
        self.assertEqual(page.await_args.kwargs["params"],
                         {"email": "a@b.co"})
        self.assertTrue(page.await_args.args[1].endswith(
            "search-by-email"))
        with mock.patch.object(Tdox, "_json_page", new=mock.AsyncMock(
                return_value={"stealers": "nope"})):
            self.assertEqual(await Tdox.hudson_rock(
                None, "a@b.co", FakeStream()), [])

    async def test_github_budget_caches_and_handles_bad_values(self):
        Tdox._GITHUB_BUDGET.update({"remaining": None, "at": 0.0})
        page = mock.AsyncMock(return_value={
            "resources": {"core": {"remaining": 7}}})
        with mock.patch.object(Tdox, "_json_page", new=page):
            self.assertEqual(await Tdox.github_budget(None, {}), 7)
            page.side_effect = AssertionError("should use cached budget")
            self.assertEqual(await Tdox.github_budget(None, {}), 7)
        self.assertEqual(page.await_count, 1)
        for payload in ([], {"resources": {}},
                        {"resources": {"core": {"remaining": "abc"}}}):
            Tdox._GITHUB_BUDGET.update({"remaining": None, "at": 0.0})
            with self.subTest(payload=payload):
                with mock.patch.object(
                        Tdox, "_json_page",
                        new=mock.AsyncMock(return_value=payload)):
                    self.assertEqual(
                        await Tdox.github_budget(None, {}), 60)

    async def test_github_budget_zero_remaining_is_not_replaced(self):
        Tdox._GITHUB_BUDGET.update({"remaining": None, "at": 0.0})
        page = mock.AsyncMock(return_value={
            "resources": {"core": {"remaining": 0}}})
        with mock.patch.object(Tdox, "_json_page", new=page):
            self.assertEqual(await Tdox.github_budget(None, {}), 0)

    async def test_github_full_uses_token_and_profile_fields(self):
        payload = {
            "login": "alice", "name": "Alice", "company": "ACME",
            "blog": "https://alice.test", "public_repos": 3,
            "followers": 4, "following": 1,
            "created_at": "2020-01-02T03:04:05Z",
            "email": "a@x.test", "avatar_url": "https://x.test/a.png",
            "html_url": "https://github.com/alice"}
        page = mock.AsyncMock(return_value=payload)
        html = mock.AsyncMock(side_effect=AssertionError("no html fallback"))
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok123"},
                             clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page), \
                mock.patch.object(Tdox, "fetch_page", new=html):
            hits = await Tdox.github_full(None, "alice", FakeStream())
        headers = page.await_args.kwargs["headers"]
        self.assertEqual(headers["Authorization"], "Bearer tok123")
        self.assertEqual(headers["Accept"], "application/vnd.github+json")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "github")
        self.assertEqual(hit.kind, "enriched")
        self.assertEqual(hit.title, "alice")
        self.assertEqual(hit.url, "https://github.com/alice")
        self.assertEqual(hit.confidence, 95)
        self.assertIn("name=Alice", hit.detail)
        self.assertIn("company=ACME", hit.detail)
        self.assertIn("repos=3", hit.detail)
        self.assertIn("followers=4", hit.detail)
        self.assertIn("joined=2020-01-02", hit.detail)
        self.assertIn("email=a@x.test", hit.detail)
        self.assertEqual(hit.extra["avatar"], "https://x.test/a.png")

    async def test_github_full_falls_back_to_html_when_api_refuses(self):
        html_body = (
            '<div class="p-note user-profile-bio">Hello bio</div>'
            '<ul><li itemprop="name">Alice A</li>'
            '<li itemprop="worksFor">ACME</li>'
            '<li itemprop="homeLocation">Helsinki</li>'
            '<li itemprop="url"><a href="https://alice.test">blog</a></li>'
            '</ul>')
        page = mock.AsyncMock(return_value={"message": "API rate limit"})
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, html_body, "https://github.com/alice", "text/html"))
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page), \
                mock.patch.object(Tdox, "fetch_page", new=fetch):
            hits = await Tdox.github_full(None, "alice", FakeStream())
        self.assertNotIn("Authorization", page.await_args.kwargs["headers"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "github")
        self.assertEqual(hit.kind, "enriched")
        self.assertEqual(hit.title, "alice")
        self.assertEqual(hit.confidence, 88)
        self.assertIn("name=Alice A", hit.detail)
        self.assertIn("company=ACME", hit.detail)
        self.assertIn("location=Helsinki", hit.detail)
        self.assertIn("blog=https://alice.test", hit.detail)
        self.assertEqual(hit.extra["bio"], "Hello bio")
        self.assertEqual(fetch.await_args.args[2],
                         "https://github.com/alice")

        empty = mock.AsyncMock(return_value=Tdox.Page(
            200, "<html><body>no marker</body></html>",
            "https://github.com/alice", "text/html"))
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page), \
                mock.patch.object(Tdox, "fetch_page", new=empty):
            self.assertEqual(await Tdox.github_full(
                None, "alice", FakeStream()), [])

    async def test_github_identity_collects_social_gpg_ssh_and_commits(self):
        urls = []

        def fake_json(session, url, **kwargs):
            urls.append(url)
            if url.endswith("/social_accounts"):
                return [{"url": "https://x.test/a"}, "bad", {"url": ""},
                        {"url": "https://x.test/a"}]
            if url.endswith("/gpg_keys"):
                return [{"emails": [{"email": "Alice@Example.org"},
                                    {"email": "ALICE@example.org"},
                                    {"email": "not-an-email"}]}, "bad"]
            if url.endswith("/events/public"):
                return [{"payload": {"commits": [
                    {"author": {"name": "Alice",
                                "email": "alice@example.org"}},
                    {"author": {"name": "Alice",
                                "email": "alice@example.org"}},
                    {"author": {"name": "Noreply",
                                "email":
                                "1+alice@users.noreply.github.com"}}]}}]
            if url.endswith("/rate_limit"):
                return {"resources": {"core": {"remaining": 3}}}
            raise AssertionError(url)

        key_line = ("ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5"
                    "C9okWi0dh2l9GKJl alice@host")
        page = mock.AsyncMock(side_effect=fake_json)
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, key_line, "https://github.com/alice.keys", "text/plain"))
        stream = FakeStream()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok123"},
                             clear=True), \
                mock.patch.object(Tdox, "_json_page", new=page), \
                mock.patch.object(Tdox, "fetch_page", new=fetch):
            hits = await Tdox.github_identity(
                None, "alice", stream, None)
        self.assertEqual(
            [hit.source for hit in hits],
            ["github-social", "github-gpg", "github-ssh", "github-commits"])
        social = hits[0]
        self.assertEqual(social.extra["links"], ["https://x.test/a"])
        gpg = hits[1]
        self.assertEqual(gpg.kind, "identity")
        self.assertEqual(gpg.title, "alice@example.org")
        self.assertEqual(gpg.confidence, 92)
        ssh = hits[2]
        self.assertIn("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
                      ssh.detail)
        self.assertEqual(
            ssh.extra["ssh_keys"],
            ["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"])
        commit = hits[3]
        self.assertEqual(commit.title, "alice@example.org")
        self.assertIn("author email in public commits", commit.detail)
        self.assertIn("name=Alice", commit.detail)
        self.assertEqual(fetch.await_count, 1)
        self.assertTrue(fetch.await_args.args[2].endswith(
            "/alice.keys"))
        self.assertEqual(len(urls), 4)
        self.assertFalse(any("/repos" in url or "/commits" in url
                             for url in urls))
        for call in page.await_args_list:
            headers = call.kwargs["headers"]
            self.assertEqual(headers["Authorization"], "Bearer tok123")
            self.assertEqual(headers["Accept"],
                             "application/vnd.github+json")

    async def test_tiktok_check_builds_hit_and_rejects_wrong_user(self):
        payload = {"__DEFAULT_SCOPE__": {"webapp.user-detail": {
            "userInfo": {
                "user": {"uniqueId": "alice", "nickname": "Alice",
                         "signature": "bio", "verified": True},
                "stats": {"followerCount": 12, "followingCount": 3,
                          "videoCount": 4, "heartCount": 5}}}}}
        body = ('<html><head><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"'
                ' type="application/json">' + json.dumps(payload)
                + "</script></head></html>")
        fetch = mock.AsyncMock(return_value=Tdox.Page(
            200, body, "https://www.tiktok.com/@alice", "text/html"))
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            hit = await Tdox.tiktok_check(None, "alice")
        self.assertIsNotNone(hit)
        self.assertEqual(hit.source, "tiktok")
        self.assertEqual(hit.kind, "profile:video")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://www.tiktok.com/@alice")
        self.assertEqual(hit.confidence, 90)
        self.assertIn("followers=12", hit.detail)
        self.assertIn("following=3", hit.detail)
        self.assertIn("videos=4", hit.detail)
        self.assertIn("likes=5", hit.detail)
        self.assertIn("verified", hit.detail)
        self.assertIn("bio=bio", hit.detail)
        self.assertEqual(hit.extra["followers"], 12)
        self.assertEqual(fetch.await_args.args[2],
                         "https://www.tiktok.com/@alice")
        self.assertEqual(fetch.await_args.kwargs["timeout"], 20)

        with mock.patch.object(Tdox, "fetch_page", new=mock.AsyncMock(
                return_value=Tdox.Page(200, body,
                                       "https://www.tiktok.com/@alice",
                                       "text/html"))):
            self.assertIsNone(await Tdox.tiktok_check(None, "bob"))
        with mock.patch.object(Tdox, "fetch_page", new=mock.AsyncMock(
                return_value=Tdox.Page(404, "", "https://www.tiktok.com/x",
                                       "text/html"))):
            self.assertIsNone(await Tdox.tiktok_check(None, "alice"))


if __name__ == "__main__":
    unittest.main()
