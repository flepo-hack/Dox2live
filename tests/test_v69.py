"""Dense tests for Spotify and Discord lookups, tokens and routing (v69)."""

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402

PROFILE_UID = "155149108183695360"


async def _fail_async(*args, **kwargs):
    raise AssertionError("unexpected async call")


def state_body(payload, padding=True):
    raw = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    if not padding:
        raw = raw.rstrip("=")
    return ('<script id="initialState" type="text/plain">' + raw
            + "</script>")


def minimal_profile(**extra):
    payload = {
        "user": {
            "id": PROFILE_UID,
            "username": "alice_gg",
            "global_name": "Alice",
            "avatar": "hash",
        },
        "connected_accounts": [],
    }
    payload.update(extra)
    return payload


class FakeResponse:
    def __init__(self, status=200, json_data=None, text="", headers=None,
                 json_error=None, text_error=None):
        self.status = status
        self.json_data = json_data
        self.text_body = text
        self.headers = headers if headers is not None else {}
        self.json_error = json_error
        self.text_error = text_error

    async def json(self, *args, **kwargs):
        if self.json_error is not None:
            raise self.json_error
        return self.json_data

    async def text(self, *args, **kwargs):
        if self.text_error is not None:
            raise self.text_error
        return self.text_body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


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
    def __init__(self, responder=None, responses=None):
        self.responder = responder
        self.responses = list(responses or [])
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, dict(kwargs)))
        if self.responder is not None:
            result = self.responder(url, kwargs)
        elif self.responses:
            result = self.responses.pop(0)
        else:
            raise AssertionError("unexpected request: %s" % url)
        return FakeContext(result)


class FakeStream:
    def __init__(self):
        self.hits = []
        self.notes = []

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, text, color=""):
        self.notes.append((text, color))


class BaseCase:
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self._old = (Tdox.CFG, Tdox.OUTDIR, Tdox.TOKEN_FILE,
                    Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE)
        Tdox.OUTDIR = self.dir
        Tdox.TOKEN_FILE = self.dir / "discord_token"
        Tdox.SPOTIFY_KEY_FILE = self.dir / "spotify_key.json"
        Tdox.SPOTIFY_TOKEN_FILE = self.dir / "spotify_token.json"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        self._env = mock.patch.dict(
            os.environ, {"SPOTIFY_TOKEN": "", "DISCORD_USER_TOKEN": ""},
            clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.addCleanup(self._restore)

    def _restore(self):
        (Tdox.CFG, Tdox.OUTDIR, Tdox.TOKEN_FILE,
         Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE) = self._old


class SpotifyParsingTests(BaseCase, unittest.TestCase):

    def test_initial_state_rejects_non_dict_json_and_nested_types(self):
        cases = [
            [],
            None,
            "text",
            5,
            {"entities": [1]},
            {"entities": {"items": [1]}},
            {"entities": {"items": {"spotify:user:alice": {"name": "x"}}}},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                if payload == {"entities": {"items": {
                        "spotify:user:alice": {"name": "x"}}}}:
                    self.assertEqual(
                        Tdox.spotify_initial_state(
                            state_body(payload), "alice"),
                        {"name": "x"})
                else:
                    self.assertEqual(
                        Tdox.spotify_initial_state(
                            state_body(payload), "alice"), {})

    def test_initial_state_accepts_unpadded_and_rejects_broken_blobs(self):
        payload = {"entities": {"items": {
            "spotify:user:alice": {"name": "Alice"}}}}
        self.assertEqual(
            Tdox.spotify_initial_state(state_body(payload, padding=False),
                                       "alice"),
            {"name": "Alice"})
        for body in ("<html>nothing</html>",
                     '<script id="initialState">not base64!</script>',
                     '<script id="initialState">%%%</script>'):
            with self.subTest(body=body):
                self.assertEqual(
                    Tdox.spotify_initial_state(body, "alice"), {})

    def test_parse_profile_filters_and_truncates_fields(self):
        rows = [{"name": "A"}, {"name": "B" * 70}]
        rows.extend({"name": "P%d" % index} for index in range(12))
        info = Tdox.spotify_parse_profile({
            "name": "N" * 100,
            "public_playlists": rows,
            "image_url": "http://insecure.test/image.jpg",
            "allow_follows": False,
            "has_spotify_image": "yes",
            "uri": None,
            "account_id": None,
        })
        self.assertEqual(len(info["name"]), 80)
        self.assertEqual(len(info["playlist_names"]), 10)
        self.assertEqual(info["playlist_names"][0], "A")
        self.assertEqual(len(info["playlist_names"][1]), 60)
        self.assertEqual(info["image"], "")
        self.assertFalse(info["allows_follow"])
        self.assertTrue(info["has_image"])
        self.assertEqual(info["uri"], "")
        self.assertEqual(info["account_id"], "")
        weird = Tdox.spotify_parse_profile({
            "public_playlists": [None, "x", {}, {"name": "Good"}],
            "image_url": "spotify:image:abc123",
        })
        self.assertEqual(weird["playlist_names"], ["Good"])
        self.assertEqual(weird["image"], "https://i.scdn.co/image/abc123")
        self.assertTrue(weird["allows_follow"])
        https = Tdox.spotify_parse_profile({
            "image_url": "https://i.scdn.co/image/keep"})
        self.assertEqual(https["image"], "https://i.scdn.co/image/keep")

    def test_spotify_detail_and_counts_edges(self):
        text = Tdox.spotify_detail({
            "name": "Alice",
            "verified": False,
            "followers": 12146713,
            "following": 0,
            "playlists": "1,519",
            "playlist_names": ["P1", "P2", "P3", "P4"],
            "artists": ["A1", "A2", "A3", "A4", "A5", "A6"],
            "country": "FI",
        })
        self.assertIn("name=Alice", text)
        self.assertIn("followers=12,146,713", text)
        self.assertIn("following=0", text)
        self.assertIn("playlists=1,519", text)
        self.assertIn("P3", text)
        self.assertNotIn("P4", text)
        self.assertIn("A5", text)
        self.assertNotIn("A6", text)
        self.assertIn("country=FI", text)
        self.assertNotIn("verified", text)
        self.assertEqual(Tdox.spotify_detail({}), "")
        counts = Tdox.spotify_counts(
            "3 public playlists · 1,234 followers")
        self.assertEqual(counts, {"playlists": "3", "followers": "1,234"})
        self.assertEqual(Tdox.spotify_counts("nothing here"), {})

    def test_cached_spotify_key_and_token_checks(self):
        now = time.time()
        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "sek", "version": 4, "fetched": now})
        self.assertEqual(Tdox._spotify_cached_key(), ("sek", 4))
        for bad in (
                {"secret": "sek", "version": 4,
                 "fetched": now - Tdox.SPOTIFY_KEY_TTL - 1},
                {"secret": "sek", "version": "bad", "fetched": now},
                {"secret": "", "version": 4, "fetched": now}):
            Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, bad)
            self.assertIsNone(Tdox._spotify_cached_key())
        Tdox.SPOTIFY_KEY_FILE.write_text("{broken", encoding="utf-8")
        self.assertIsNone(Tdox._spotify_cached_key())

        Tdox._write_private_json(Tdox.SPOTIFY_TOKEN_FILE, {
            "access_token": "tok", "expires_at": now + 3600})
        self.assertEqual(Tdox._spotify_cached_token(), "tok")
        for bad in (
                {"access_token": "tok", "expires_at": now + 30},
                {"access_token": "tok", "expires_at": "bad"},
                {"access_token": 123, "expires_at": now + 3600}):
            Tdox._write_private_json(Tdox.SPOTIFY_TOKEN_FILE, bad)
            self.assertIsNone(Tdox._spotify_cached_token())
        Tdox.SPOTIFY_TOKEN_FILE.write_text("not-json", encoding="utf-8")
        self.assertIsNone(Tdox._spotify_cached_token())


class SpotifyAsyncTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_profile_json_success_builds_url_headers_and_params(self):
        seen = {}

        def responder(url, kwargs):
            seen["url"] = url
            seen["kwargs"] = kwargs
            return FakeResponse(200, json_data={"name": "Alice"})

        status, data = await Tdox._spotify_profile_json(
            FakeSession(responder=responder), "alice/bob", "tok")
        self.assertEqual((status, data), (200, {"name": "Alice"}))
        self.assertEqual(seen["url"],
                         Tdox.SPOTIFY_PROFILE_URL + "alice%2Fbob")
        self.assertEqual(seen["kwargs"]["params"], {
            "playlist_limit": "10", "artist_limit": "10",
            "episode_limit": "0", "market": "US"})
        self.assertEqual(seen["kwargs"]["headers"]["Authorization"],
                         "Bearer tok")
        self.assertEqual(seen["kwargs"]["headers"]["app-platform"],
                         "WebPlayer")
        self.assertEqual(seen["kwargs"]["headers"]["Accept"],
                         "application/json")
        self.assertEqual(seen["kwargs"]["timeout"], Tdox.NORMAL)

    async def test_profile_json_errors_return_status_and_none(self):
        cases = [
            (FakeResponse(404, json_data={"error": "missing"}), 404),
            (FakeResponse(200, json_data=["not", "a", "dict"]), 200),
            (FakeResponse(200, json_error=ValueError("bad json")), 0),
            (OSError("offline"), 0),
        ]
        for response, status in cases:
            with self.subTest(response=response):
                session = FakeSession(responses=[response])
                self.assertEqual(
                    await Tdox._spotify_profile_json(session, "alice", "tok"),
                    (status, None))

    async def test_token_request_builds_totp_params_and_headers(self):
        seen = {}

        def responder(url, kwargs):
            seen["url"] = url
            seen["kwargs"] = kwargs
            return FakeResponse(200, json_data={
                "accessToken": "tok",
                "accessTokenExpirationTimestampMs": "9000000"})

        data = await Tdox._spotify_token_request(
            FakeSession(responder=responder),
            b"12345678901234567890", 7, 59)
        self.assertEqual(data["accessToken"], "tok")
        self.assertEqual(seen["url"], Tdox.SPOTIFY_TOKEN_URL)
        params = seen["kwargs"]["params"]
        self.assertEqual(params["totp"], "287082")
        self.assertEqual(params["totpServer"], "287082")
        self.assertEqual(params["totpVer"], "7")
        self.assertEqual(params["reason"], "transport")
        self.assertEqual(params["productType"], "web-player")
        headers = seen["kwargs"]["headers"]
        self.assertEqual(headers["Accept"], "application/json")
        self.assertEqual(headers["Referer"], "https://open.spotify.com/")
        self.assertEqual(headers["App-Platform"], "WebPlayer")
        self.assertEqual(seen["kwargs"]["timeout"], Tdox.NORMAL)

    async def test_token_request_rejects_bad_responses(self):
        cases = [
            FakeResponse(500, json_data={"accessToken": "tok"}),
            FakeResponse(200, json_data=["list"]),
            FakeResponse(200, json_data={}),
            FakeResponse(200, json_error=ValueError("bad json")),
            OSError("offline"),
        ]
        for response in cases:
            with self.subTest(response=response):
                self.assertIsNone(await Tdox._spotify_token_request(
                    FakeSession(responses=[response]), b"key", 1, 59))

    async def test_fetch_sync_uses_proxy_headers_and_limit(self):
        captured = {}

        class SyncResponse:
            status = 200
            headers = {"Date": "Wed, 21 Oct 2015 07:28:00 GMT"}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size):
                captured["read_size"] = size
                return b"0123456789ABCDEF"

        class Opener:
            def open(self, request, timeout=None):
                captured["request"] = request
                captured["timeout"] = timeout
                return SyncResponse()

        proxy_handler = mock.Mock(return_value="proxy-handler")
        build_opener = mock.Mock(return_value=Opener())
        Tdox.CFG = Tdox.Config(quiet=True, proxy="http://proxy.test:8080")
        with mock.patch.object(Tdox.urllib.request, "ProxyHandler",
                               proxy_handler), \
                mock.patch.object(Tdox.urllib.request, "build_opener",
                                  build_opener):
            result = Tdox._spotify_fetch_sync(
                "https://open.spotify.com/", limit=8, timeout=12.0)
        self.assertEqual(result, (
            200, b"01234567", "Wed, 21 Oct 2015 07:28:00 GMT"))
        proxy_handler.assert_called_once_with({
            "http": "http://proxy.test:8080",
            "https": "http://proxy.test:8080"})
        build_opener.assert_called_once_with("proxy-handler")
        self.assertEqual(captured["request"].full_url,
                         "https://open.spotify.com/")
        self.assertEqual(captured["timeout"], 12.0)
        headers = {key.lower(): value for key, value
                   in captured["request"].header_items()}
        self.assertEqual(headers["user-agent"], Tdox.UA)
        self.assertIn("accept-language", headers)
        self.assertEqual(captured["read_size"], 9)

    async def test_home_parses_date_and_handles_failures(self):
        results = [
            (200, b"<html>home</html>",
             "Wed, 21 Oct 2015 07:28:00 GMT"),
            (503, b"error", "Wed, 21 Oct 2015 07:28:00 GMT"),
            (200, b"<html>bad date</html>", "not a date"),
            OSError("offline"),
        ]

        def fake_fetch(url, size=0, timeout=0.0):
            item = results.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

        with mock.patch.object(Tdox, "_spotify_fetch_sync",
                               new=fake_fetch):
            body, stamp = await Tdox._spotify_home(None)
            self.assertEqual(body, "<html>home</html>")
            self.assertEqual(stamp, 1445412480.0)
            for expected_body in ("", "<html>bad date</html>", ""):
                before = time.time()
                body, stamp = await Tdox._spotify_home(None)
                after = time.time()
                self.assertEqual(body, expected_body)
                self.assertGreaterEqual(stamp, before)
                self.assertLessEqual(stamp, after)

    async def test_bundle_secret_picks_highest_version_and_caches(self):
        captured = []

        def fake_fetch(url, size, timeout):
            captured.append((url, size, timeout))
            return (200,
                    b'x secret:"old",version:2 y '
                    b'z secret:"new",version:10 q', "")

        with mock.patch.object(Tdox, "_spotify_fetch_sync",
                               new=fake_fetch):
            result = await Tdox._spotify_bundle_secret(
                None, "https://cdn.test/bundle.js")
        self.assertEqual(result, ("new", 10))
        self.assertEqual(captured, [(
            "https://cdn.test/bundle.js", 8 * 1024 * 1024, 60.0)])
        data = json.loads(Tdox.SPOTIFY_KEY_FILE.read_text(encoding="utf-8"))
        self.assertEqual(data["secret"], "new")
        self.assertEqual(data["version"], 10)
        self.assertAlmostEqual(data["fetched"], time.time(), delta=30)

    async def test_bundle_secret_failures_return_none(self):
        cases = [
            (503, b"secret:\"x\",version:1", ""),
            (200, b"no secret here", ""),
            (200, b"", ""),
            OSError("offline"),
        ]

        def make_fetch(item):
            if isinstance(item, BaseException):
                def fail(url, size=0, timeout=0.0):
                    raise item
                return fail
            return lambda url, size=0, timeout=0.0: item

        for item in cases:
            with self.subTest(item=item):
                with mock.patch.object(Tdox, "_spotify_fetch_sync",
                                       new=make_fetch(item)):
                    self.assertIsNone(
                        await Tdox._spotify_bundle_secret(None, "u"))
                self.assertFalse(Tdox.SPOTIFY_KEY_FILE.exists())

    async def test_anonymous_token_returns_cached_token_without_network(self):
        Tdox._write_private_json(Tdox.SPOTIFY_TOKEN_FILE, {
            "access_token": "cached", "expires_at": time.time() + 3600})
        with mock.patch.object(Tdox, "_spotify_home",
                               new=_fail_async):
            got = await Tdox.spotify_anonymous_token(FakeSession())
        self.assertEqual(got, {"accessToken": "cached"})

    async def test_anonymous_token_force_uses_bundle_and_writes_cache(self):
        Tdox._write_private_json(Tdox.SPOTIFY_TOKEN_FILE, {
            "access_token": "old", "expires_at": time.time() + 3600})
        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "oldkey", "version": 1, "fetched": time.time()})
        bundle = ("https://open.spotifycdn.com/cdn/build/web-player/"
                  "web-player.abc123.js")
        requests = []
        bundle_calls = []

        async def fake_home(session):
            return ("<script src=%s></script>" % bundle, 5000.0)

        async def fake_bundle(session, url):
            bundle_calls.append((session, url))
            return "newsecret", 12

        async def fake_request(session, key, version, server_time):
            requests.append((session, key, version, server_time))
            return {"accessToken": "fresh",
                    "accessTokenExpirationTimestampMs": "9000000"}

        session = object()
        with mock.patch.object(Tdox, "_spotify_home", new=fake_home), \
                mock.patch.object(Tdox, "_spotify_bundle_secret",
                                  new=fake_bundle), \
                mock.patch.object(Tdox, "_spotify_token_request",
                                  new=fake_request):
            got = await Tdox.spotify_anonymous_token(session, force=True)
        self.assertEqual(got["accessToken"], "fresh")
        self.assertEqual(bundle_calls, [(session, bundle)])
        self.assertEqual(len(requests), 1)
        self.assertIs(requests[0][0], session)
        self.assertEqual(requests[0][1],
                         Tdox._spotify_key_bytes("newsecret"))
        self.assertEqual(requests[0][2], 12)
        self.assertEqual(requests[0][3], 5000.0)
        data = json.loads(Tdox.SPOTIFY_TOKEN_FILE.read_text(encoding="utf-8"))
        self.assertEqual(data, {"access_token": "fresh",
                                "expires_at": 9000.0})

    async def test_anonymous_token_falls_back_to_cached_key(self):
        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "cachedsec", "version": 3, "fetched": time.time()})
        calls = []

        async def fake_home(session):
            return "", 123.0

        async def fake_request(session, key, version, server_time):
            calls.append((key, version, server_time))
            return {"accessToken": "tok2"}

        before = time.time()
        with mock.patch.object(Tdox, "_spotify_home", new=fake_home), \
                mock.patch.object(Tdox, "_spotify_bundle_secret",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "_spotify_token_request",
                                  new=fake_request):
            got = await Tdox.spotify_anonymous_token(FakeSession())
        after = time.time()
        self.assertEqual(got, {"accessToken": "tok2"})
        self.assertEqual(calls[0][0],
                         Tdox._spotify_key_bytes("cachedsec"))
        self.assertEqual(calls[0][1], 3)
        self.assertGreaterEqual(calls[0][2], before)
        self.assertLessEqual(calls[0][2], after)
        data = json.loads(Tdox.SPOTIFY_TOKEN_FILE.read_text(encoding="utf-8"))
        self.assertEqual(data["access_token"], "tok2")
        self.assertGreaterEqual(data["expires_at"], before + 1790)
        self.assertLessEqual(data["expires_at"], after + 1810)

    async def test_anonymous_token_ignores_expired_key_and_failed_request(self):
        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "old", "version": 1, "fetched": 0})

        async def empty_home(session):
            return "<html></html>", 10.0

        with mock.patch.object(Tdox, "_spotify_home", new=empty_home), \
                mock.patch.object(Tdox, "_spotify_token_request",
                                  new=_fail_async):
            self.assertIsNone(
                await Tdox.spotify_anonymous_token(FakeSession()))
        self.assertFalse(Tdox.SPOTIFY_TOKEN_FILE.exists())

        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "valid", "version": 2, "fetched": time.time()})

        async def no_token(session, key, version, server_time):
            return None

        with mock.patch.object(Tdox, "_spotify_home", new=empty_home), \
                mock.patch.object(Tdox, "_spotify_token_request",
                                  new=no_token):
            self.assertIsNone(
                await Tdox.spotify_anonymous_token(FakeSession()))
        self.assertFalse(Tdox.SPOTIFY_TOKEN_FILE.exists())

    async def test_anonymous_token_dedupes_identical_candidates(self):
        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "same", "version": 1, "fetched": time.time()})
        bundle = ("https://open.spotifycdn.com/cdn/build/web-player/"
                  "web-player.abc123.js")
        requests = []

        async def fake_home(session):
            return bundle, 100.0

        async def fake_bundle(session, url):
            return "same", 1

        async def fake_request(session, key, version, server_time):
            requests.append((key, version))
            return {"accessToken": "tok",
                    "accessTokenExpirationTimestampMs": "1000000"}

        with mock.patch.object(Tdox, "_spotify_home", new=fake_home), \
                mock.patch.object(Tdox, "_spotify_bundle_secret",
                                  new=fake_bundle), \
                mock.patch.object(Tdox, "_spotify_token_request",
                                  new=fake_request):
            got = await Tdox.spotify_anonymous_token(FakeSession())
        self.assertEqual(got["accessToken"], "tok")
        self.assertEqual(requests, [(Tdox._spotify_key_bytes("same"), 1)])

    async def test_anonymous_token_tries_second_candidate_after_failure(self):
        Tdox._write_private_json(Tdox.SPOTIFY_KEY_FILE, {
            "secret": "one", "version": 1, "fetched": time.time()})
        bundle = ("https://open.spotifycdn.com/cdn/build/web-player/"
                  "web-player.abc123.js")
        requests = []

        async def fake_home(session):
            return bundle, 100.0

        async def fake_bundle(session, url):
            return "two", 2

        async def fake_request(session, key, version, server_time):
            requests.append((key, version))
            if len(requests) == 1:
                return None
            return {"accessToken": "ok",
                    "accessTokenExpirationTimestampMs": "1234000"}

        with mock.patch.object(Tdox, "_spotify_home", new=fake_home), \
                mock.patch.object(Tdox, "_spotify_bundle_secret",
                                  new=fake_bundle), \
                mock.patch.object(Tdox, "_spotify_token_request",
                                  new=fake_request):
            got = await Tdox.spotify_anonymous_token(FakeSession())
        self.assertEqual(got["accessToken"], "ok")
        self.assertEqual(requests, [
            (Tdox._spotify_key_bytes("one"), 1),
            (Tdox._spotify_key_bytes("two"), 2)])
        data = json.loads(Tdox.SPOTIFY_TOKEN_FILE.read_text(encoding="utf-8"))
        self.assertEqual(data, {"access_token": "ok", "expires_at": 1234.0})

    async def test_lookup_env_token_success_and_empty_id(self):
        session = FakeSession(responses=[])
        stream = FakeStream()
        profile_calls = []

        async def fake_profile(sess, userid, token):
            profile_calls.append((sess, userid, token))
            return 200, {
                "name": "Alice",
                "image_url": "spotify:image:pic",
                "followers_count": 10,
                "following_count": 2,
                "total_public_playlists_count": 3,
                "is_verified": True,
                "public_playlists": [{"name": "Mix"}],
                "uri": "spotify:user:Alice_99",
                "account_id": "ACC1",
            }

        with mock.patch.dict(os.environ, {"SPOTIFY_TOKEN": " Bearer secret "},
                             clear=False), \
                mock.patch.object(Tdox, "spotify_anonymous_token",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "_spotify_profile_json",
                                  new=fake_profile):
            self.assertEqual(
                await Tdox.spotify_lookup(session, "   ", stream), [])
            self.assertEqual(session.calls, [])
            hits = await Tdox.spotify_lookup(
                session, "https://open.spotify.com/user/Alice_99?si=abc",
                stream)
        self.assertEqual(profile_calls[0][1:], ("Alice_99", "secret"))
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "spotify-pivot")
        self.assertEqual(hit.kind, "profile:music")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://open.spotify.com/user/Alice_99")
        self.assertEqual(hit.confidence, 95)
        self.assertIn("name=Alice", hit.detail)
        self.assertIn("followers=10", hit.detail)
        self.assertIn("playlists: Mix", hit.detail)
        self.assertEqual(hit.extra["image"], "https://i.scdn.co/image/pic")
        self.assertEqual(hit.extra["source"], "web-player")
        self.assertIn("private", hit.extra["note"])
        self.assertEqual(stream.hits, hits)

    async def test_lookup_token_401_then_anonymous_success(self):
        profile_calls = []

        async def fake_profile(session, userid, token):
            profile_calls.append((userid, token))
            if token == "bad":
                return 401, None
            return 200, {"name": "Alice"}

        anon_calls = []

        async def fake_anon(session, force=False):
            anon_calls.append(force)
            return {"accessToken": "anon-tok"}

        stream = FakeStream()
        session = FakeSession(responses=[])
        with mock.patch.dict(os.environ, {"SPOTIFY_TOKEN": "bad"},
                             clear=False), \
                mock.patch.object(Tdox, "spotify_anonymous_token",
                                  new=fake_anon), \
                mock.patch.object(Tdox, "_spotify_profile_json",
                                  new=fake_profile):
            hits = await Tdox.spotify_lookup(session, "alice", stream)
        self.assertEqual(profile_calls, [
            ("alice", "bad"), ("alice", "anon-tok")])
        self.assertEqual(anon_calls, [False])
        self.assertEqual([hit.title for hit in hits], ["Alice"])
        self.assertEqual(session.calls, [])

    async def test_lookup_anonymous_retries_with_force_then_succeeds(self):
        anon_calls = []
        profile_calls = []

        async def fake_anon(session, force=False):
            anon_calls.append(force)
            return {"accessToken": "first" if not force else "second"}

        async def fake_profile(session, userid, token):
            profile_calls.append(token)
            if token == "first":
                return 500, None
            return 200, {"name": "Alice"}

        stream = FakeStream()
        with mock.patch.object(Tdox, "spotify_anonymous_token",
                               new=fake_anon), \
                mock.patch.object(Tdox, "_spotify_profile_json",
                                  new=fake_profile):
            hits = await Tdox.spotify_lookup(
                FakeSession(responses=[]), "alice", stream)
        self.assertEqual(anon_calls, [False, True])
        self.assertEqual(profile_calls, ["first", "second"])
        self.assertEqual([hit.title for hit in hits], ["Alice"])
        self.assertEqual(stream.hits, hits)

    async def test_lookup_env_token_404_is_clean_miss(self):
        async def fake_profile(session, userid, token):
            return 404, None

        stream = FakeStream()
        session = FakeSession(responses=[])
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, verbose=True)
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SPOTIFY_TOKEN": "bad"},
                             clear=False), \
                mock.patch.object(Tdox, "spotify_anonymous_token",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "_spotify_profile_json",
                                  new=fake_profile), \
                contextlib.redirect_stderr(err):
            hits = await Tdox.spotify_lookup(session, "alice", stream)
        self.assertEqual(hits, [])
        self.assertEqual(stream.hits, [])
        self.assertEqual(session.calls, [])
        self.assertIn("spotify: no public profile", err.getvalue())
        self.assertIn("404", err.getvalue())

    async def test_lookup_page_fallback_from_state_and_counts(self):
        payload = {"entities": {"items": {"spotify:user:alice": {
            "name": "Alice SSR",
            "publicPlaylistsV2": {"totalCount": 7},
        }}}}
        body = state_body(payload) + "<div>12 Followers 4 Following</div>"
        session = FakeSession(responses=[FakeResponse(200, text=body)])
        stream = FakeStream()

        async def no_auth(session, force=False):
            return None

        with mock.patch.object(Tdox, "spotify_anonymous_token",
                               new=no_auth):
            hits = await Tdox.spotify_lookup(session, "alice", stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.title, "Alice SSR")
        self.assertEqual(hit.url, "https://open.spotify.com/user/alice")
        self.assertEqual(hit.confidence, 95)
        self.assertEqual(hit.extra["source"], "page")
        self.assertEqual(hit.extra["followers"], "12")
        self.assertEqual(hit.extra["following"], "4")
        self.assertEqual(hit.extra["playlists"], 7)
        self.assertIn("followers=12", hit.detail)
        self.assertEqual(stream.hits, hits)
        self.assertEqual(len(session.calls), 1)
        url, kwargs = session.calls[0]
        self.assertEqual(url, "https://open.spotify.com/user/alice")
        self.assertEqual(kwargs["params"], {"locale": "en-US"})
        self.assertEqual(kwargs["headers"], Tdox.SPOTIFY_BROWSER_HEADERS)
        self.assertEqual(kwargs["timeout"], Tdox.NORMAL)

    async def test_lookup_page_bad_playlist_entity_does_not_crash(self):
        payload = {"entities": {"items": {"spotify:user:alice": {
            "name": "Alice SSR",
            "publicPlaylistsV2": ["not-a-dict"],
        }}}}
        body = state_body(payload) + "<div>2 Followers</div>"
        session = FakeSession(responses=[FakeResponse(200, text=body)])
        stream = FakeStream()

        async def no_auth(session, force=False):
            return None

        with mock.patch.object(Tdox, "spotify_anonymous_token",
                               new=no_auth):
            hits = await Tdox.spotify_lookup(session, "alice", stream)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].title, "Alice SSR")
        self.assertEqual(hits[0].extra["followers"], "2")
        self.assertEqual(hits[0].extra["playlists"], "")

    async def test_lookup_page_errors_are_misses(self):
        async def no_auth(session, force=False):
            return None

        cases = [
            [FakeResponse(500, text="bad")],
            [FakeResponse(200, text_error=OSError("reset"))],
            [OSError("offline")],
        ]
        for responses in cases:
            with self.subTest(responses=responses):
                session = FakeSession(responses=list(responses))
                stream = FakeStream()
                with mock.patch.object(Tdox, "spotify_anonymous_token",
                                       new=no_auth):
                    self.assertEqual(
                        await Tdox.spotify_lookup(session, "alice", stream),
                        [])
                self.assertEqual(stream.hits, [])
                self.assertEqual(len(session.calls), 1)

    async def test_lookup_empty_profile_json_is_a_miss(self):
        async def empty_profile(session, userid, token):
            return 200, {}

        stream = FakeStream()
        session = FakeSession(responses=[FakeResponse(200, text="")])
        with mock.patch.dict(os.environ, {"SPOTIFY_TOKEN": "tok"},
                             clear=False), \
                mock.patch.object(Tdox, "spotify_anonymous_token",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "_spotify_profile_json",
                                  new=empty_profile):
            hits = await Tdox.spotify_lookup(session, "alice", stream)
        self.assertEqual(hits, [])
        self.assertEqual(stream.hits, [])


class DiscordHelperTests(BaseCase, unittest.TestCase):

    def test_connection_url_domains_and_validation(self):
        self.assertEqual(Tdox.connection_url("domain", "example.com", ""),
                         "https://example.com")
        self.assertEqual(
            Tdox.connection_url("unknown", "", "example.org/path"),
            "https://example.org/path")
        self.assertEqual(
            Tdox.connection_url("unknown", "javascript:alert(1)"), "")
        self.assertEqual(
            Tdox.connection_url("domain", "ftp://example.com"), "")
        self.assertEqual(Tdox.connection_url("github", "bad name"), "")
        self.assertEqual(Tdox.connection_url("steam", "alice", "123"), "")
        self.assertEqual(
            Tdox.connection_url("steam", "alice", "76561197960287930"),
            "https://steamcommunity.com/profiles/76561197960287930")
        self.assertEqual(Tdox.connection_url("github", " @alice "),
                         "https://github.com/alice")

    def test_discord_risk_flags_boundaries_and_weights(self):
        now = datetime.now(timezone.utc)

        def names(days):
            flags = Tdox.discord_risk_flags(
                {"avatar": "a", "global_name": "A"},
                [{"verified": True}], now - timedelta(days=days))
            return {name: weight for name, weight, _detail in flags}

        self.assertEqual(names(29), {"new-account": 25})
        self.assertEqual(names(30), {"young-account": 10})
        self.assertEqual(names(179), {"young-account": 10})
        self.assertEqual(names(180), {})
        future = Tdox.discord_risk_flags(
            {"avatar": "a", "global_name": "A"},
            [{"verified": True}], now + timedelta(days=2))
        self.assertEqual({name: weight for name, weight, _ in future},
                         {"new-account": 25})
        flags = Tdox.discord_risk_flags(
            {"username": "x", "avatar": "", "global_name": "", "bot": True},
            [{"verified": False}, {"verified": True},
             {"verified": False}, "bad"],
            now - timedelta(days=5))
        weights = {name: weight for name, weight, _detail in flags}
        self.assertEqual(weights, {
            "unverified-links": 10,
            "new-account": 25,
            "bot-account": 15,
            "default-avatar": 10,
            "no-display-name": 5,
        })
        self.assertNotIn("no-links", weights)

    def test_discord_risk_flags_handle_malformed_inputs(self):
        self.assertEqual(Tdox.discord_risk_flags(None, None, None), [])
        self.assertEqual(Tdox.discord_risk_flags("bad", "bad", None), [])
        flags = Tdox.discord_risk_flags(
            {}, [None, "bad", {"verified": False}], None)
        self.assertEqual([(name, weight) for name, weight, _ in flags],
                         [("unverified-links", 5)])
        flags = Tdox.discord_risk_flags(
            {"avatar": "a", "global_name": "A"}, {"verified": True}, None)
        self.assertEqual([(name, weight) for name, weight, _ in flags],
                         [("no-links", 5)])


class DiscordPublicTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_public_lookup_details_and_links(self):
        data = {
            "id": " 123 ",
            "username": "alice_gg",
            "global_name": "Alice",
            "bot": False,
            "createdAt": "2020-01-02T03:04:05Z",
            "tag": "0001",
            "public_flags_array": ["Hype", "Early"],
            "bio": "site https://guns.lol/alice",
            "avatar": "hash",
            "clan": "CLAN",
            "public_flags": 64,
        }
        calls = []

        async def fake_json(session, url):
            calls.append(url)
            return {"data": data}

        session = object()
        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            user, hits = await Tdox.discord_public_lookup(
                session, "123", stream)
        self.assertEqual(calls, ["https://japi.rest/discord/v1/user/123"])
        self.assertIs(user, data)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "discord-lookup")
        self.assertEqual(hit.kind, "discord")
        self.assertEqual(hit.title, "alice_gg")
        self.assertEqual(hit.url, "https://discord.com/users/123")
        self.assertEqual(hit.confidence, 90)
        for part in ("global_name=Alice", "created=2020-01-02",
                     "tag=0001", "badges=Hype, Early"):
            self.assertIn(part, hit.detail)
        self.assertNotIn("bot=", hit.detail)
        self.assertEqual(hit.extra["id"], "123")
        self.assertEqual(hit.extra["username"], "alice_gg")
        self.assertEqual(hit.extra["usernames"], ["alice_gg"])
        self.assertEqual(hit.extra["links"], ["https://guns.lol/alice"])
        self.assertFalse(hit.extra["bot"])
        self.assertEqual(hit.extra["created_at"], data["createdAt"])
        self.assertEqual(hit.extra["flags"], data["public_flags_array"])
        self.assertEqual(hit.extra["tag"], "0001")
        self.assertEqual(hit.extra["clan"], "CLAN")
        self.assertEqual(hit.extra["avatar"], "hash")
        self.assertEqual(hit.extra["public_flags"], 64)
        self.assertEqual(stream.hits, hits)

    async def test_public_lookup_minimal_invalid_and_mismatch(self):
        async def call(payload):
            async def fake_json(session, url):
                return payload
            stream = FakeStream()
            with mock.patch.object(Tdox, "_json_page", new=fake_json):
                user, hits = await Tdox.discord_public_lookup(
                    None, "123", stream)
            return user, hits

        user, hits = await call({"data": {"id": "123"}})
        self.assertEqual(user, {"id": "123"})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].title, "123")
        self.assertEqual(hits[0].detail, "public discord user")
        self.assertEqual(hits[0].extra["usernames"], [])
        self.assertEqual(hits[0].extra["links"], [])

        user, hits = await call({"data": {
            "id": "123", "username": "bad name"}})
        self.assertEqual(user["username"], "bad name")
        self.assertEqual(hits[0].title, "bad name")
        self.assertEqual(hits[0].extra["usernames"], [])

        for payload in (None, [], {"data": None}, {"data": []},
                        {"data": {"id": "999", "username": "other"}},
                        {"data": {"username": "missing-id"}}):
            with self.subTest(payload=payload):
                user, hits = await call(payload)
                self.assertEqual((user, hits), ({}, []))

    async def test_public_connections_filters_owner_and_malformed(self):
        rows = [
            {"type": "github", "name": "alice", "id": "42",
             "verified": True},
            {"type": "steam", "name": "SteamName",
             "id": "76561197960287930", "verified": False},
            {"type": "twitter", "name": "wrongowner", "id": "1",
             "verified": True, "owner": {"id": "999"}},
            {"type": "twitter", "name": "wronguser", "id": "2",
             "verified": True, "user": "999"},
            "not-a-dict",
            None,
            {"type": "roblox", "name": "bob", "id": "7",
             "verified": False, "owner": {"id": "123"},
             "user": " 123 "},
            {"verified": False},
        ]
        session = FakeSession(responses=[FakeResponse(
            200, json_data={"data": rows})])
        stream = FakeStream()
        connections, hits = await Tdox.discord_public_connections(
            session, "123", stream)
        self.assertEqual(len(connections), 4)
        self.assertEqual([hit.title for hit in hits], [
            "github: alice", "steam: SteamName", "roblox: bob", "?: ?"])
        self.assertEqual([hit.confidence for hit in hits],
                         [95, 85, 85, 85])
        self.assertEqual([hit.url for hit in hits], [
            "https://github.com/alice",
            "https://steamcommunity.com/profiles/76561197960287930",
            "",
            "",
        ])
        self.assertEqual(hits[-1].detail, "verified=False  id=?")
        self.assertEqual(hits[-1].extra["links"], [])
        self.assertEqual(stream.hits, hits)
        self.assertEqual(session.calls[0][0],
                         "https://japi.rest/discord/v1/user/123/connections")
        self.assertEqual(session.calls[0][1]["timeout"], Tdox.NORMAL)
        self.assertEqual(session.calls[0][1]["headers"], Tdox.HEADERS)

    async def test_public_connections_errors_are_empty(self):
        cases = [
            [FakeResponse(500)],
            [FakeResponse(200, json_data=[])],
            [FakeResponse(200, json_data={"data": "no"})],
            [FakeResponse(200, json_error=ValueError("bad"))],
            [OSError("offline")],
        ]
        for responses in cases:
            with self.subTest(responses=responses):
                session = FakeSession(responses=list(responses))
                stream = FakeStream()
                got = await Tdox.discord_public_connections(
                    session, "123", stream)
                self.assertEqual(got, ([], []))
                self.assertEqual(stream.hits, [])

    async def test_public_connections_verified_strings(self):
        rows = [
            {"type": "github", "name": "alice", "id": "1",
             "verified": "false"},
            {"type": "steam", "name": "x", "id": "76561197960287930",
             "verified": "true"},
        ]
        session = FakeSession(responses=[FakeResponse(
            200, json_data={"data": rows})])
        connections, hits = await Tdox.discord_public_connections(
            session, "123", FakeStream())
        self.assertEqual(len(connections), 2)
        self.assertEqual(hits[0].confidence, 85)
        self.assertEqual(hits[0].detail, "verified=False  id=1")
        self.assertEqual(hits[1].confidence, 95)
        self.assertEqual(hits[1].detail, "verified=True  id=76561197960287930")


class DiscordRiskPassTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_risk_pass_weak_attribution_and_linked_names(self):
        calls = []

        async def fake_hudson(session, username, stream):
            calls.append(("hudson", username))
            if username == "alice_dev":
                return [Tdox.Hit("hudsonrock", "breach", "breach1",
                                 detail="d1", confidence=92, extra={})]
            if username == "bob_link":
                return [Tdox.Hit("hudsonrock", "infostealer", "stealer",
                                 detail="s1", confidence=95, extra={})]
            return []

        async def fake_leak(session, username, stream):
            calls.append(("leak", username))
            return [Tdox.Hit("leakcheck", "breach", "leak1",
                             detail="leak same handle", confidence=70,
                             extra={})]

        stream = FakeStream()
        connections = [
            {"name": "bob_link", "verified": True},
            {"name": "ALICE_DEV", "verified": True},
        ]
        with mock.patch.object(Tdox, "hudson_rock_username",
                               new=fake_hudson), \
                mock.patch.object(Tdox, "leakcheck", new=fake_leak):
            hits = await Tdox.discord_risk_pass(
                None, "1",
                {"username": "alice_dev", "avatar": "a",
                 "global_name": "Alice"},
                connections, None, stream)
        self.assertEqual(calls, [
            ("hudson", "alice_dev"), ("leak", "alice_dev"),
            ("hudson", "bob_link")])
        self.assertEqual(len(hits), 4)
        for hit in hits[:3]:
            self.assertEqual(hit.confidence, 65)
            self.assertEqual(hit.extra["attribution"], "weak")
            self.assertTrue(hit.extra["same_handle"])
        self.assertEqual(hits[0].detail, "d1  same handle, not proof")
        self.assertEqual(hits[1].detail, "leak same handle")
        self.assertEqual(hits[2].detail, "s1  same handle, not proof")
        summary = hits[-1]
        self.assertEqual(summary.source, "discord-audit")
        self.assertEqual(summary.title, "risk score 36/100")
        self.assertEqual(
            summary.detail,
            "0 flags · 2 breach sources · stealer=yes · "
            "weak username match")
        self.assertEqual(summary.extra["score"], 36)
        self.assertEqual(summary.extra["breaches"], 2)
        self.assertTrue(summary.extra["infostealer"])
        self.assertTrue(summary.extra["username_match_only"])
        self.assertEqual(summary.extra["id"], "1")
        self.assertIn("not a verdict", summary.extra["note"])
        self.assertEqual(stream.hits, [summary])

    async def test_risk_pass_short_username_flags_and_severity(self):
        stream = FakeStream()
        created = datetime.now(timezone.utc) - timedelta(days=2)
        connections = [{"verified": False} for _ in range(4)]
        with mock.patch.object(Tdox, "hudson_rock_username",
                               new=_fail_async), \
                mock.patch.object(Tdox, "leakcheck", new=_fail_async):
            hits = await Tdox.discord_risk_pass(
                None, "42",
                {"username": "abcd", "avatar": "", "global_name": ""},
                connections, created, stream)
        risk_hits = hits[:-1]
        self.assertEqual([hit.title for hit in risk_hits], [
            "unverified-links", "new-account", "default-avatar",
            "no-display-name"])
        self.assertEqual([hit.extra["severity"] for hit in risk_hits],
                         ["medium", "medium", "low", "low"])
        summary = hits[-1]
        self.assertEqual(summary.title, "risk score 60/100")
        self.assertEqual(summary.extra["score"], 60)
        self.assertFalse(summary.extra["username_match_only"])
        self.assertEqual(summary.extra["breaches"], 0)
        self.assertFalse(summary.extra["infostealer"])
        self.assertIn("stealer=no", summary.detail)
        self.assertNotIn("weak username", summary.detail)

    async def test_risk_pass_malformed_connections_do_not_crash(self):
        async def no_hits(session, username, stream):
            return []

        for connections in ([None], {"name": "bob"}, "abc"):
            with self.subTest(connections=connections):
                stream = FakeStream()
                with mock.patch.object(Tdox, "hudson_rock_username",
                                       new=no_hits), \
                        mock.patch.object(Tdox, "leakcheck", new=no_hits):
                    hits = await Tdox.discord_risk_pass(
                        None, "1",
                        {"username": "alice", "avatar": "a",
                         "global_name": "A"},
                        connections, None, stream)
                self.assertTrue(hits)
                self.assertEqual(hits[-1].source, "discord-audit")


class DiscordProfileFullTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_profile_full_without_token_does_nothing(self):
        session = FakeSession(responses=[])
        stream = FakeStream()
        state = {}
        with mock.patch.object(Tdox, "discord_token", return_value=None):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream, state)
        self.assertEqual((hits, stream.hits, session.calls, state),
                         ([], [], [], {}))

    async def test_profile_full_success_fields_state_and_connections(self):
        bio = "hello https://guns.lol/alice"
        connections = [
            {"type": "github", "name": "alice_gg", "id": "42",
             "verified": True},
            {"type": "steam", "name": "ignored",
             "id": "76561197960287930", "verified": False},
            {"type": "mystery", "name": "site.example", "id": "",
             "verified": False},
        ]
        payload = {
            "user": {
                "id": PROFILE_UID,
                "username": "alice_gg",
                "global_name": "Alice",
                "avatar": "hash",
                "avatar_decoration_data": {"asset": "deco"},
            },
            "user_profile": {"bio": bio, "pronouns": "she/her"},
            "badges": [{"description": "Early Supporter"},
                       {"description": "Server Booster"}],
            "mutual_guilds": [{"id": "1"}, {"id": "2"}],
            "mutual_friends_count": 3,
            "premium_since": "2020-01-01",
            "connected_accounts": connections,
        }
        session = FakeSession(responses=[FakeResponse(200,
                                                       json_data=payload)])
        stream = FakeStream()
        state = {}
        lookup_calls = []

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            lookup_calls.append((ctype, name, cid, stream_arg is stream))
            return [Tdox.Hit("linked-" + ctype, "profile", name)]

        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream, state)
        self.assertEqual(session.calls[0][0],
                         "https://discord.com/api/v9/users/%s/profile"
                         % PROFILE_UID)
        self.assertEqual(session.calls[0][1]["headers"]["Authorization"],
                         "tok")
        self.assertEqual(session.calls[0][1]["headers"]["User-Agent"],
                         Tdox.UA)
        self.assertEqual(session.calls[0][1]["timeout"], Tdox.NORMAL)
        self.assertEqual(state["profile"], payload)
        self.assertEqual(state["user"], payload["user"])
        self.assertEqual(state["connections"], connections)
        sources = [hit.source for hit in hits]
        self.assertEqual(sources, [
            "snowflake", "discord-profile", "discord-connection",
            "discord-connection", "discord-connection",
            "linked-github", "linked-steam", "linked-mystery"])
        snow = hits[0]
        self.assertEqual(snow.title, "account created")
        self.assertEqual(snow.confidence, 100)
        self.assertTrue(snow.detail.endswith("UTC"))
        self.assertTrue(snow.extra["iso"].startswith("2016-03-04"))
        self.assertIsInstance(snow.extra["age_days"], int)
        profile_hit = hits[1]
        self.assertEqual(profile_hit.title, "alice_gg")
        self.assertEqual(profile_hit.url,
                         "https://discord.com/users/" + PROFILE_UID)
        self.assertEqual(profile_hit.confidence, 95)
        self.assertIn("global_name=Alice", profile_hit.detail)
        self.assertIn("bio=" + bio, profile_hit.detail)
        self.assertIn("pronouns=she/her", profile_hit.detail)
        self.assertIn("badges=Early Supporter, Server Booster",
                      profile_hit.detail)
        self.assertEqual(profile_hit.extra["id"], PROFILE_UID)
        self.assertEqual(profile_hit.extra["username"], "alice_gg")
        self.assertEqual(profile_hit.extra["usernames"], ["alice_gg"])
        self.assertEqual(profile_hit.extra["links"],
                         ["https://guns.lol/alice"])
        self.assertEqual(profile_hit.extra["badges"],
                         ["Early Supporter", "Server Booster"])
        self.assertEqual(profile_hit.extra["mutual_guilds"], 2)
        self.assertEqual(profile_hit.extra["mutual_friends"], 3)
        self.assertEqual(profile_hit.extra["premium_since"], "2020-01-01")
        self.assertTrue(profile_hit.extra["avatar_decoration"])
        conn_hits = hits[2:5]
        self.assertEqual(conn_hits[0].confidence, 95)
        self.assertEqual(conn_hits[0].url, "https://github.com/alice_gg")
        self.assertEqual(conn_hits[0].detail,
                         "verified=True  id=42")
        self.assertEqual(conn_hits[1].confidence, 85)
        self.assertEqual(
            conn_hits[1].url,
            "https://steamcommunity.com/profiles/76561197960287930")
        self.assertEqual(conn_hits[2].url, "https://site.example")
        self.assertEqual(lookup_calls, [
            ("github", "alice_gg", "42", True),
            ("steam", "ignored", "76561197960287930", True),
            ("mystery", "site.example", "", True),
        ])
        self.assertIn(profile_hit, stream.hits)
        for conn_hit in conn_hits:
            self.assertIn(conn_hit, stream.hits)
        self.assertEqual(stream.notes, [])

    async def test_profile_full_falls_back_to_v10_on_404_or_error(self):
        cases = [
            [FakeResponse(404), FakeResponse(
                200, json_data=minimal_profile())],
            [OSError("offline"), FakeResponse(
                200, json_data=minimal_profile())],
        ]
        for responses in cases:
            with self.subTest(responses=responses):
                session = FakeSession(responses=list(responses))
                stream = FakeStream()
                with mock.patch.object(Tdox, "discord_token",
                                       return_value="tok"), \
                        mock.patch.object(Tdox, "_lookup_connection",
                                          new=_fail_async):
                    hits = await Tdox.discord_profile_full(
                        session, PROFILE_UID, stream)
                self.assertEqual([hit.source for hit in hits],
                                 ["snowflake", "discord-profile"])
                self.assertEqual(len(session.calls), 2)
                self.assertTrue(session.calls[0][0].endswith("/v9/users/%s/profile"
                                                           % PROFILE_UID))
                self.assertTrue(session.calls[1][0].endswith("/v10/users/%s/profile"
                                                           % PROFILE_UID))

    async def test_profile_full_401_notes_invalid_token_and_stops(self):
        session = FakeSession(responses=[FakeResponse(401)])
        stream = FakeStream()
        state = {}
        with mock.patch.object(Tdox, "discord_token", return_value="tok"):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream, state)
        self.assertEqual([hit.source for hit in hits], ["snowflake"])
        self.assertEqual(stream.notes, [("! discord token invalid", "33")])
        self.assertEqual(len(session.calls), 1)
        self.assertEqual(state, {})

    async def test_profile_full_429_sleeps_then_uses_v10(self):
        session = FakeSession(responses=[
            FakeResponse(429),
            FakeResponse(200, json_data=minimal_profile()),
        ])
        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)

        stream = FakeStream()
        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox.asyncio, "sleep", new=fake_sleep), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=_fail_async):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream)
        self.assertEqual(sleeps, [2])
        self.assertEqual([hit.source for hit in hits],
                         ["snowflake", "discord-profile"])
        self.assertEqual(len(session.calls), 2)

    async def test_profile_full_malformed_payloads_are_safe(self):
        payloads = [
            [1],
            "bad",
            {"user": []},
            {"user": {"username": None}},
            {"user": {"username": "alice_gg"}, "mutual_guilds": 5},
            {"user": {"username": "alice_gg"},
             "connected_accounts": {"github": "alice"}},
            {"user": {"username": "alice_gg"},
             "connected_accounts": [None, "bad"]},
            {"user": {"username": "alice_gg"}, "badges": {"bad": 1}},
        ]
        for payload in payloads:
            with self.subTest(payload=payload):
                session = FakeSession(responses=[FakeResponse(
                    200, json_data=payload)])
                stream = FakeStream()
                state = {}
                with mock.patch.object(Tdox, "discord_token",
                                       return_value="tok"), \
                        mock.patch.object(Tdox, "_lookup_connection",
                                          new=_fail_async):
                    hits = await Tdox.discord_profile_full(
                        session, PROFILE_UID, stream, state)
                self.assertIsInstance(hits, list)
                self.assertTrue(all(isinstance(hit, Tdox.Hit)
                                    for hit in hits))

    async def test_profile_full_filters_bad_connections_and_badges(self):
        payload = minimal_profile(
            connected_accounts=[
                None, "bad",
                {"type": "github", "name": "alice_gg", "id": "42",
                 "verified": True},
            ],
            badges=[{"description": "Good"}, {}, {"description": ""},
                    "bad"],
        )
        session = FakeSession(responses=[FakeResponse(200,
                                                       json_data=payload)])
        stream = FakeStream()
        lookup_calls = []

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            lookup_calls.append((ctype, name, cid))
            return []

        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream)
        profile_hit = next(hit for hit in hits
                           if hit.source == "discord-profile")
        self.assertEqual(profile_hit.extra["badges"], ["Good"])
        self.assertIn("badges=Good", profile_hit.detail)
        conn_hits = [hit for hit in hits
                     if hit.source == "discord-connection"]
        self.assertEqual([hit.title for hit in conn_hits],
                         ["github: alice_gg"])
        self.assertEqual(lookup_calls,
                         [("github", "alice_gg", "42")])

    async def test_profile_full_dedupes_and_survives_lookup_error(self):
        payload = minimal_profile(connected_accounts=[
            {"type": "first", "name": "x", "id": "1", "verified": True},
            {"type": "second", "name": "y", "id": "2", "verified": True},
        ])
        session = FakeSession(responses=[FakeResponse(200,
                                                       json_data=payload)])
        stream = FakeStream()
        calls = []

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            calls.append(ctype)
            if ctype == "first":
                raise RuntimeError("boom")
            return [
                Tdox.Hit("discord-profile", "discord", "alice_gg"),
                Tdox.Hit("unique", "profile", "y"),
            ]

        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream)
        self.assertEqual(calls, ["first", "second"])
        self.assertEqual([hit.source for hit in hits], [
            "snowflake", "discord-profile", "discord-connection",
            "discord-connection", "unique"])
        self.assertEqual(
            sum(1 for hit in hits
                if hit.source == "discord-profile"
                and hit.title == "alice_gg"), 1)

    async def test_profile_full_emits_snowflake_to_stream(self):
        session = FakeSession(responses=[FakeResponse(
            200, json_data=minimal_profile())])
        stream = FakeStream()
        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=_fail_async):
            hits = await Tdox.discord_profile_full(
                session, PROFILE_UID, stream)
        snowflake = next(hit for hit in hits
                         if hit.source == "snowflake")
        self.assertIn(snowflake, stream.hits)


class DiscordUsernameSearchTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_username_search_requires_token_and_ignores_errors(self):
        session = FakeSession(responses=[])
        stream = FakeStream()
        with mock.patch.object(Tdox, "discord_token", return_value=None), \
                mock.patch.object(Tdox, "discord_profile_full",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=_fail_async):
            self.assertEqual(await Tdox.discord_username_search(
                session, "alice", stream), [])
        self.assertEqual(session.calls, [])

        cases = [
            [FakeResponse(401)],
            [FakeResponse(200, json_data={"not": "list"})],
            [FakeResponse(200, json_error=ValueError("bad json"))],
            [OSError("offline")],
            [FakeResponse(200, json_data=[])],
        ]
        for responses in cases:
            with self.subTest(responses=responses):
                session = FakeSession(responses=list(responses))
                stream = FakeStream()
                with mock.patch.object(Tdox, "discord_token",
                                       return_value="tok"), \
                        mock.patch.object(Tdox, "discord_profile_full",
                                          new=_fail_async), \
                        mock.patch.object(Tdox, "discord_risk_pass",
                                          new=_fail_async):
                    self.assertEqual(
                        await Tdox.discord_username_search(
                            session, "alice", stream), [])
                self.assertEqual(len(session.calls), 1)
                self.assertEqual(stream.hits, [])

    async def test_username_search_finds_case_insensitive_and_uses_state(self):
        responses = [
            FakeResponse(200, json_data=[{"id": "g1"}, {"id": "g2"}]),
            FakeResponse(200, json_data=[
                {"user": {"id": "u0", "username": "notalice"}},
                {"user": {"id": "u1", "username": "AlIcE"}},
            ]),
        ]
        session = FakeSession(responses=responses)
        stream = FakeStream()
        profile_calls = []
        risk_calls = []
        profile_hit = Tdox.Hit("discord-profile", "discord", "AlIcE")
        risk_hit = Tdox.Hit("discord-audit", "risk", "risk score 0/100")

        async def fake_profile(sess, user_id, stream_arg, state=None):
            profile_calls.append((user_id, state is not None))
            if state is not None:
                state["user"] = {
                    "id": user_id, "username": "AlIcE",
                    "avatar": "hash", "global_name": "Alice",
                }
                state["connections"] = [
                    {"type": "github", "name": "alice",
                     "id": "1", "verified": True}]
            await stream_arg.emit(profile_hit)
            return [profile_hit]

        async def fake_risk(sess, user_id, user, connections, created,
                            stream_arg):
            risk_calls.append((user_id, user, connections, created))
            return [risk_hit]

        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "discord_profile_full",
                                  new=fake_profile), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk):
            hits = await Tdox.discord_username_search(
                session, "alice", stream)
        self.assertEqual(profile_calls, [("u1", True)])
        self.assertEqual(len(risk_calls), 1)
        uid, user, connections, created = risk_calls[0]
        self.assertEqual(uid, "u1")
        self.assertEqual(user["username"], "AlIcE")
        self.assertEqual(user["global_name"], "Alice")
        self.assertEqual(connections[0]["name"], "alice")
        self.assertEqual(created, Tdox.snowflake_created("u1"))
        self.assertEqual(hits, [profile_hit, risk_hit])
        self.assertEqual(stream.hits, [profile_hit])
        self.assertEqual(len(session.calls), 2)
        guild_url, guild_kwargs = session.calls[0]
        self.assertEqual(guild_url,
                         "https://discord.com/api/v10/users/@me/guilds")
        self.assertEqual(guild_kwargs["headers"]["Authorization"], "tok")
        self.assertEqual(guild_kwargs["timeout"], Tdox.NORMAL)
        members_url, members_kwargs = session.calls[1]
        self.assertEqual(
            members_url,
            "https://discord.com/api/v10/guilds/g1/members/search")
        self.assertEqual(members_kwargs["params"],
                         {"query": "alice", "limit": 10})
        self.assertEqual(members_kwargs["timeout"], Tdox.FAST)

    async def test_username_search_skips_guild_without_id(self):
        responses = [
            FakeResponse(200, json_data=[
                None, "bad", {"name": "no id"}, {"id": "g2"}]),
            FakeResponse(200, json_data=[
                {"user": {"id": "u1", "username": "bob"}}]),
        ]
        session = FakeSession(responses=responses)
        stream = FakeStream()
        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "discord_profile_full",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=_fail_async):
            hits = await Tdox.discord_username_search(
                session, "alice", stream)
        self.assertEqual(hits, [])
        self.assertEqual(len(session.calls), 2)
        self.assertEqual(session.calls[1][0],
                         "https://discord.com/api/v10/guilds/g2/members/search")

    async def test_username_search_handles_429_and_bad_members(self):
        responses = [
            FakeResponse(200, json_data=[{"id": "g1"}, {"id": "g2"}]),
            FakeResponse(429, headers={"Retry-After": "1.5"}),
            FakeResponse(200, json_data=[
                "bad",
                {"user": []},
                {"user": {"id": "u9", "username": "ALICE"}},
            ]),
        ]
        session = FakeSession(responses=responses)
        stream = FakeStream()
        sleeps = []
        profile_calls = []
        profile_hit = Tdox.Hit("discord-profile", "discord", "ALICE")
        risk_hit = Tdox.Hit("discord-audit", "risk", "risk score 0/100")

        async def fake_sleep(delay):
            sleeps.append(delay)

        async def fake_profile(sess, user_id, stream_arg, state=None):
            profile_calls.append(user_id)
            if state is not None:
                state["user"] = {"id": user_id, "username": "ALICE"}
                state["connections"] = []
            return [profile_hit]

        async def fake_risk(sess, user_id, user, connections, created,
                            stream_arg):
            return [risk_hit]

        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox.asyncio, "sleep", new=fake_sleep), \
                mock.patch.object(Tdox, "discord_profile_full",
                                  new=fake_profile), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk):
            hits = await Tdox.discord_username_search(
                session, "alice", stream)
        self.assertEqual(sleeps, [1.5])
        self.assertEqual(profile_calls, ["u9"])
        self.assertEqual(hits, [profile_hit, risk_hit])
        self.assertEqual(len(session.calls), 3)
        self.assertEqual(session.calls[2][0],
                         "https://discord.com/api/v10/guilds/g2/members/search")


class DiscordConnectionTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_lookup_connection_spotify_uses_id_or_name(self):
        calls = []

        async def fake_spotify(session, userid, stream):
            calls.append((session, userid, stream))
            hit = Tdox.Hit("spotify-pivot", "profile:music", "Alice")
            await stream.emit(hit)
            return [hit]

        session = object()
        stream = FakeStream()
        with mock.patch.object(Tdox, "spotify_lookup",
                               new=fake_spotify):
            hits = await Tdox._lookup_connection(
                session, "SPOTIFY", "Display Name", "spot123", stream)
            self.assertEqual(calls, [(session, "spot123", stream)])
            self.assertEqual([hit.source for hit in hits],
                             ["spotify-pivot"])
            hits2 = await Tdox._lookup_connection(
                session, "spotify", "Display Name", "", stream)
        self.assertEqual(calls[1], (session, "Display Name", stream))
        self.assertEqual(hits2[0].source, "spotify-pivot")

    async def test_lookup_connection_social_branches_emit_links(self):
        cases = [
            ("twitter", "alice", "twitter: @alice",
             ["https://twitter.com/alice", "https://x.com/alice"]),
            ("twitch", "streamer", "twitch: streamer",
             ["https://twitch.tv/streamer"]),
            ("bluesky", "alice.bsky.social", "bluesky: alice.bsky.social",
             ["https://bsky.app/profile/alice.bsky.social"]),
        ]
        async def no_twitter(*args, **kwargs):
            return []

        with mock.patch.object(Tdox, "twitter_lookup", new=no_twitter):
            for ctype, name, title, urls in cases:
                with self.subTest(ctype=ctype):
                    stream = FakeStream()
                    hits = await Tdox._lookup_connection(
                        None, ctype, name, "", stream)
                    self.assertEqual(len(hits), 1)
                    hit = hits[0]
                    self.assertEqual(hit.source, "discord-link")
                    self.assertEqual(hit.kind, "social")
                    self.assertEqual(hit.title, title)
                    self.assertIn(hit.url, urls)
                    self.assertEqual(hit.confidence, 85)
                    if ctype == "bluesky":
                        self.assertEqual(hit.extra["type"], ctype)
                        self.assertEqual(hit.extra["name"], name)
                        self.assertEqual(hit.extra["links"], [hit.url])
                    self.assertEqual(stream.hits, hits)

    async def test_lookup_connection_rejects_invalid_handles(self):
        cases = [
            ("twitter", "bad name"),
            ("twitter", ""),
            ("x", "a/b"),
            ("twitch", "bad name"),
            ("bluesky", "bad name"),
        ]
        for ctype, name in cases:
            with self.subTest(ctype=ctype, name=name):
                stream = FakeStream()
                hits = await Tdox._lookup_connection(
                    None, ctype, name, "", stream)
                self.assertEqual(hits, [])
                self.assertEqual(stream.hits, [])

    async def test_lookup_connection_routes_youtube_and_handled_services(self):
        targets = []

        async def fake_youtube(session, target, stream):
            targets.append(target)
            hit = Tdox.Hit("youtube", "profile:video", target)
            await stream.emit(hit)
            return [hit]

        stream = FakeStream()
        with mock.patch.object(Tdox, "youtube_about",
                               new=fake_youtube):
            hits = await Tdox._lookup_connection(
                None, "youtube", "Display", "UC123", stream)
            self.assertEqual(targets, ["UC123"])
            self.assertEqual([hit.source for hit in hits], ["youtube"])
            await Tdox._lookup_connection(
                None, "youtube", "Display", "other", stream)
        self.assertEqual(targets, ["UC123", "Display"])

        stream = FakeStream()
        hits = await Tdox._lookup_connection(
            None, "xbox", "gamertag123", "", stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "discord-link")
        self.assertEqual(hit.title, "xbox: gamertag123")
        self.assertEqual(hit.detail, "linked via discord  id=")
        self.assertEqual(hit.url, "")
        self.assertEqual(hit.extra["links"], [])
        self.assertEqual(hit.confidence, 80)
        self.assertEqual(stream.hits, hits)
        stream = FakeStream()
        self.assertEqual(
            await Tdox._lookup_connection(
                None, "unknown", "plainword", "", stream), [])
        self.assertEqual(stream.hits, [])

    async def test_lookup_connection_unknown_domain_runs_bio_lookup(self):
        calls = []

        async def fake_bio(session, url, stream, limiter=None):
            calls.append(url)
            hit = Tdox.Hit("bio-link", "profile:social", "Alice")
            await stream.emit(hit)
            return [hit]

        stream = FakeStream()
        with mock.patch.object(Tdox, "bio_link_lookup",
                               new=fake_bio):
            hits = await Tdox._lookup_connection(
                None, "unknown", "example.org", "", stream)
        self.assertEqual(calls, ["https://example.org"])
        self.assertEqual([hit.source for hit in hits],
                         ["discord-link", "bio-link"])
        self.assertEqual(hits[0].url, "https://example.org")
        self.assertEqual(hits[1].via,
                         "discord connection unknown: example.org")
        self.assertEqual(hits[1].scope, "linked")
        self.assertEqual(stream.hits[-1].source, "bio-link")
        self.assertEqual(stream.hits[-1].via,
                         "discord connection unknown: example.org")


class DiscordIdFullTests(BaseCase, unittest.IsolatedAsyncioTestCase):

    async def test_id_full_public_flow_follows_and_dedupes(self):
        session = object()
        stream = FakeStream()
        public_hit = Tdox.Hit("discord-lookup", "discord", "alice_gg")
        conn_hits = [
            Tdox.Hit("discord-connection", "connection", "broken: x"),
            Tdox.Hit("discord-connection", "connection", "github: alice"),
        ]
        risk_hit = Tdox.Hit("discord-audit", "risk", "risk score 0/100")
        connections = [
            {"type": "broken", "name": "x", "id": "1"},
            {"type": "github", "name": "alice", "id": "42"},
        ]
        calls = {"profile": [], "public": [], "risk": [], "lookup": [],
                 "logs": []}

        async def fake_profile(sess, user_id, stream_arg, state=None):
            calls["profile"].append((user_id, state))
            return []

        async def fake_public_lookup(sess, user_id, stream_arg):
            calls["public"].append(("lookup", user_id))
            await stream_arg.emit(public_hit)
            return {"id": user_id, "username": "alice_gg"}, [public_hit]

        async def fake_public_connections(sess, user_id, stream_arg):
            calls["public"].append(("connections", user_id))
            for hit in conn_hits:
                await stream_arg.emit(hit)
            return connections, list(conn_hits)

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            calls["lookup"].append((ctype, name, cid))
            if ctype == "broken":
                raise RuntimeError("boom")
            hit = Tdox.Hit("github", "profile", "alice")
            await stream_arg.emit(hit)
            return [hit, Tdox.Hit("github", "profile", "alice")]

        async def fake_risk(sess, user_id, user, conns, created, stream_arg):
            calls["risk"].append((user_id, user, conns, created))
            return [risk_hit]

        def fake_debug(context, exc):
            calls["logs"].append((context, str(exc)))

        with mock.patch.object(Tdox, "discord_profile_full",
                               new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public_lookup), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_public_connections), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk), \
                mock.patch.object(Tdox, "debug_log", new=fake_debug):
            hits = await Tdox.discord_id_full(
                session, PROFILE_UID, stream)
        self.assertEqual(calls["profile"], [(PROFILE_UID, mock.ANY)])
        self.assertEqual(calls["public"], [
            ("lookup", PROFILE_UID), ("connections", PROFILE_UID)])
        self.assertEqual(calls["lookup"], [
            ("broken", "x", "1"), ("github", "alice", "42")])
        self.assertEqual(len(calls["risk"]), 1)
        risk_uid, risk_user, risk_conns, risk_created = calls["risk"][0]
        self.assertEqual(risk_uid, PROFILE_UID)
        self.assertEqual(risk_user["username"], "alice_gg")
        self.assertEqual(risk_conns, connections)
        self.assertEqual(risk_created, Tdox.snowflake_created(PROFILE_UID))
        self.assertEqual([hit.source for hit in hits], [
            "discord-lookup", "discord-connection", "discord-connection",
            "github", "discord-audit"])
        self.assertEqual(
            sum(1 for hit in hits
                if hit.source == "github" and hit.title == "alice"), 1)
        self.assertTrue(any("boom" in message
                            for _context, message in calls["logs"]))
        self.assertEqual(stream.hits, [public_hit] + conn_hits + [
            hit for hit in hits if hit.source == "github"])

    async def test_id_full_token_profile_skips_public_and_connections(self):
        session = object()
        stream = FakeStream()
        profile_hit = Tdox.Hit("discord-profile", "discord", "alice_gg")
        risk_hit = Tdox.Hit("discord-audit", "risk", "risk score 5/100")
        connections = [{"type": "github", "name": "alice", "id": "42"}]
        risk_calls = []

        async def fake_profile(sess, user_id, stream_arg, state=None):
            state["user"] = {"id": user_id, "username": "alice_gg"}
            state["connections"] = connections
            return [profile_hit]

        async def fake_risk(sess, user_id, user, conns, created, stream_arg):
            risk_calls.append((user_id, user, conns))
            return [risk_hit]

        with mock.patch.object(Tdox, "discord_profile_full",
                               new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk):
            hits = await Tdox.discord_id_full(
                session, PROFILE_UID, stream)
        self.assertEqual(hits, [profile_hit, risk_hit])
        self.assertEqual(risk_calls[0][0], PROFILE_UID)
        self.assertEqual(risk_calls[0][1]["username"], "alice_gg")
        self.assertEqual(risk_calls[0][2], connections)

    async def test_id_full_follows_public_connections_after_token_profile(self):
        session = object()
        stream = FakeStream()
        profile_hit = Tdox.Hit("discord-profile", "discord", "alice_gg")
        link_hit = Tdox.Hit("discord-connection", "connection",
                             "github: alice")
        github_hit = Tdox.Hit("github", "profile", "alice")
        connections = [{"type": "github", "name": "alice", "id": "42"}]
        lookup_calls = []

        async def fake_profile(sess, user_id, stream_arg, state=None):
            state["user"] = {"id": user_id, "username": "alice_gg"}
            state["connections"] = []
            return [profile_hit]

        async def fake_public_connections(sess, user_id, stream_arg):
            return connections, [link_hit]

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            lookup_calls.append((ctype, name, cid))
            return [github_hit]

        async def fake_risk(sess, user_id, user, conns, created, stream_arg):
            return []

        with mock.patch.object(Tdox, "discord_profile_full",
                               new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=_fail_async), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_public_connections), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk):
            hits = await Tdox.discord_id_full(
                session, PROFILE_UID, stream)
        self.assertEqual(lookup_calls, [("github", "alice", "42")])
        self.assertEqual([hit.source for hit in hits], [
            "discord-profile", "discord-connection", "github"])

    async def test_id_full_missing_profile_and_connections_writes_hint(self):
        session = object()
        stream = FakeStream()
        risk = _fail_async

        async def fake_profile(sess, user_id, stream_arg, state=None):
            return []

        async def fake_public_lookup(sess, user_id, stream_arg):
            return {}, []

        async def fake_public_connections(sess, user_id, stream_arg):
            return [], []

        err = io.StringIO()
        with mock.patch.object(Tdox, "discord_profile_full",
                               new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public_lookup), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_public_connections), \
                mock.patch.object(Tdox, "discord_risk_pass", new=risk), \
                contextlib.redirect_stderr(err):
            hits = await Tdox.discord_id_full(
                session, PROFILE_UID, stream)
        self.assertEqual(hits, [])
        self.assertEqual(stream.hits, [])
        self.assertIn("no public profile visible", err.getvalue())
        self.assertIn("--save-token", err.getvalue())


if __name__ == "__main__":
    unittest.main()
