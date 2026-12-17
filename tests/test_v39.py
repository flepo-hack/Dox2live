"""Checks for v39: token handling, false-hit filters, Discord risk, Spotify."""

import base64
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


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        self.tmp = tempfile.TemporaryDirectory()
        self.old_token_file = Tdox.TOKEN_FILE
        self.old_outdir = Tdox.OUTDIR
        Tdox.TOKEN_FILE = Path(self.tmp.name) / "discord_token"
        Tdox.OUTDIR = Path(self.tmp.name)
        self.env = mock.patch.dict(
            os.environ, {"DISCORD_USER_TOKEN": ""}, clear=False)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        Tdox.TOKEN_FILE = self.old_token_file
        Tdox.OUTDIR = self.old_outdir
        Tdox.CFG = self.old_cfg
        self.tmp.cleanup()

    def test_clean_token(self):
        self.assertEqual(Tdox._clean_token('  "MTIz.abc.def"  '),
                         "MTIz.abc.def")
        self.assertEqual(Tdox._clean_token("Bot MTIz.abc.def"),
                         "MTIz.abc.def")
        self.assertEqual(Tdox._clean_token("Bearer MTIz.abc.def"),
                         "MTIz.abc.def")
        self.assertIsNone(Tdox._clean_token("two words"))
        self.assertIsNone(Tdox._clean_token(""))

    def test_save_and_read_file(self):
        Tdox.save_discord_token("MTIz.abc.def")
        self.assertEqual(Tdox.discord_token(), "MTIz.abc.def")
        self.assertEqual(Tdox.discord_token_source(), "file")

    def test_flag_beats_env_and_file(self):
        Tdox.save_discord_token("file.token.value")
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, token="flag.token.one")
        with mock.patch.dict(os.environ,
                             {"DISCORD_USER_TOKEN": "env.token.value"}):
            self.assertEqual(Tdox.discord_token(), "flag.token.one")
            self.assertEqual(Tdox.discord_token_source(), "flag")
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
            self.assertEqual(Tdox.discord_token(), "env.token.value")
            self.assertEqual(Tdox.discord_token_source(), "env")

    def test_forget(self):
        Tdox.save_discord_token("MTIz.abc.def")
        self.assertTrue(Tdox.forget_discord_token())
        self.assertFalse(Tdox.forget_discord_token())
        self.assertIsNone(Tdox.discord_token())

    def test_mask(self):
        masked = Tdox.mask_token("abcdefghijklmnopqrstuvwxyz")
        self.assertTrue(masked.startswith("abcdefghij"))
        self.assertTrue(masked.endswith("wxyz"))
        self.assertNotIn("klmnop", masked)


class CacheKeyTests(unittest.TestCase):
    def test_params_are_part_of_the_key(self):
        first = Tdox.http_cache_key(
            "GET", "https://api.test/x", {"handle": "alice"})
        second = Tdox.http_cache_key(
            "GET", "https://api.test/x", {"handle": "bob"})
        self.assertNotEqual(first, second)
        self.assertEqual(
            first,
            Tdox.http_cache_key("get", "https://api.test/x",
                                {"handle": "alice"}))
        self.assertEqual(Tdox.http_cache_key("GET", "https://api.test/x"),
                         "GET https://api.test/x")


class VerificationTests(unittest.TestCase):
    def test_bot_wall_blocks_200(self):
        found, reason, _confidence = Tdox.verify_profile(
            "<html><title>Client Challenge</title></html>", "alice",
            "https://pypi.org/user/alice/", "https://pypi.org/user/alice/",
            "pypi", "text/html")
        self.assertFalse(found)
        self.assertEqual(reason, "bot-wall")

    def test_bot_wall_weak_needs_small_page(self):
        big = "captcha " + "x" * 25000
        self.assertEqual(Tdox.bot_wall(big), "")
        self.assertTrue(Tdox.bot_wall("<p>Please solve the captcha</p>"))

    def test_trust_site_needs_echo(self):
        found, reason, _confidence = Tdox.verify_profile(
            "<title>Profile · Example</title>", "alice",
            "https://github.com/alice", "https://github.com/alice",
            "github", "text/html")
        self.assertFalse(found)
        self.assertEqual(reason, "no-echo")
        found, reason, confidence = Tdox.verify_profile(
            "<title>alice · GitHub</title>", "alice",
            "https://github.com/alice", "https://github.com/alice",
            "github", "text/html")
        self.assertTrue(found)
        self.assertEqual(reason, "trust-404")
        self.assertEqual(confidence, 88)

    def test_wmn_short_marker_refused(self):
        site = {"e_code": 200, "e_string": '"id":', "m_code": 404,
                "m_string": "not found"}
        found, reason, _confidence = Tdox.wmn_verdict(
            Tdox.Page(200, '{"id": 5}', "", "application/json"), site)
        self.assertFalse(found)
        self.assertEqual(reason, "wmn-weak-marker")

    def test_wmn_unique_marker_accepted(self):
        site = {"e_code": 200, "e_string": "member since", "m_code": 404,
                "m_string": "not found"}
        found, reason, confidence = Tdox.wmn_verdict(
            Tdox.Page(200, "member since 2019", "", "text/html"), site)
        self.assertTrue(found)
        self.assertEqual(reason, "wmn-match")
        self.assertGreaterEqual(confidence, 60)

    def test_canary_names_are_valid_and_unknown(self):
        first, second = Tdox.canary_usernames("alice")
        self.assertNotEqual(first, second)
        self.assertRegex(first, Tdox.USERNAME_RE)
        self.assertRegex(second, Tdox.USERNAME_RE)
        self.assertNotIn("alice", first)


class CatchAllTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, strict=True)
        Tdox._CANARY.clear()
        self.site = {"name": "demo", "url_tpl": "https://x.test/{u}",
                     "url_main": "", "probe_tpl": "", "check": "status",
                     "presence": [], "absence": [], "category": "other",
                     "method": "GET", "headers": {}, "payload": {}}

    def tearDown(self):
        Tdox.CFG = self.old_cfg
        Tdox._CANARY.clear()

    async def test_catch_all_is_detected(self):
        async def fake_fetch(session, method, url, **kwargs):
            probe = url.rsplit("/", 1)[-1]
            return Tdox.Page(200, f"<title>{probe} on Example</title>"
                                  f"<h1>{probe}</h1>", url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            caught = await Tdox.site_catch_all(
                None, self.site, "alice", None, __import__("asyncio").Semaphore(2))
        self.assertTrue(caught)

    async def test_clean_site_is_not_catch_all(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, "<title>Example</title><h1>Profile</h1>",
                             url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            caught = await Tdox.site_catch_all(
                None, self.site, "alice", None, __import__("asyncio").Semaphore(2))
        self.assertFalse(caught)

    async def test_catch_all_result_is_cached(self):
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            return Tdox.Page(200, "<title>Example</title>", url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            await Tdox.site_catch_all(
                None, self.site, "alice", None, __import__("asyncio").Semaphore(2))
            await Tdox.site_catch_all(
                None, self.site, "alice", None, __import__("asyncio").Semaphore(2))
        self.assertEqual(len(calls), 2)


class DiscordTests(unittest.TestCase):
    def test_snowflake_created(self):
        created = Tdox.snowflake_created("155149108183695360")
        self.assertIsNotNone(created)
        self.assertEqual(created.year, 2016)
        self.assertIsNone(Tdox.snowflake_created("abc"))

    def test_new_account_flags(self):
        created = datetime.now(timezone.utc) - timedelta(days=5)
        flags = Tdox.discord_risk_flags(
            {"global_name": "Alice", "avatar": "hash"},
            [{"verified": True}], created)
        names = [flag[0] for flag in flags]
        self.assertIn("new-account", names)
        self.assertNotIn("default-avatar", names)
        self.assertNotIn("no-links", names)

    def test_unverified_and_default_avatar(self):
        flags = Tdox.discord_risk_flags(
            {"username": "alice", "avatar": "", "global_name": ""},
            [{"verified": False}],
            datetime.now(timezone.utc) - timedelta(days=400))
        names = {flag[0]: flag[1] for flag in flags}
        self.assertIn("default-avatar", names)
        self.assertIn("unverified-links", names)
        self.assertIn("no-display-name", names)
        self.assertNotIn("new-account", names)
        # An unknown profile ({}) must not invent avatar or display-name flags.
        empty = Tdox.discord_risk_flags(
            {}, [{"verified": False}],
            datetime.now(timezone.utc) - timedelta(days=400))
        self.assertEqual([flag[0] for flag in empty], ["unverified-links"])

    def test_risk_pass_skips_leaks_for_bots(self):
        async def run():
            stream = Tdox.Stream()

            async def boom(*args, **kwargs):
                raise AssertionError("leak lookup must not run for bots")

            with mock.patch.object(Tdox, "hudson_rock_username",
                                   side_effect=boom), \
                    mock.patch.object(Tdox, "leakcheck", side_effect=boom):
                hits = await Tdox.discord_risk_pass(
                    None, "1", {"username": "Dyno", "bot": True}, [],
                    Tdox.snowflake_created("155149108183695360"), stream)
            return hits

        import asyncio
        hits = asyncio.run(run())
        self.assertTrue(any(hit.kind == "risk" for hit in hits))
        self.assertFalse(any(hit.kind in ("breach", "infostealer")
                             for hit in hits))


class SpotifyTests(unittest.TestCase):
    def state_body(self):
        state = {"entities": {"items": {
            "spotify:user:alice": {
                "name": "Alice",
                "publicPlaylistsV2": {"totalCount": 7},
            }}}}
        raw = base64.b64encode(json.dumps(state).encode()).decode()
        return f'<script id="initialState" type="text/plain">{raw}</script>'

    def test_initial_state_parse(self):
        entity = Tdox.spotify_initial_state(self.state_body(), "alice")
        self.assertEqual(entity["name"], "Alice")
        self.assertEqual(entity["publicPlaylistsV2"]["totalCount"], 7)
        self.assertEqual(Tdox.spotify_initial_state(self.state_body(), "bob"),
                         {})
        self.assertEqual(Tdox.spotify_initial_state("<html></html>", "alice"),
                         {})

    def test_counts(self):
        counts = Tdox.spotify_counts(
            "1,519 Public Playlists · 12,146,713 Followers · 327 Following")
        self.assertEqual(counts["playlists"], "1,519")
        self.assertEqual(counts["followers"], "12,146,713")
        self.assertEqual(counts["following"], "327")

    def test_detail(self):
        text = Tdox.spotify_detail(
            {"name": "Alice", "followers": "10", "playlists": 3,
             "verified": True})
        self.assertIn("name=Alice", text)
        self.assertIn("followers=10", text)
        self.assertIn("verified", text)
        self.assertNotIn("country", text)

    def test_userid_forms(self):
        self.assertEqual(
            Tdox.spotify_userid(
                "https://open.spotify.com/user/alice?si=abc"), "alice")
        self.assertEqual(Tdox.spotify_userid("spotify:user:bob"), "bob")
        self.assertEqual(Tdox.spotify_userid("  carol/ "), "carol")
        self.assertEqual(Tdox.spotify_userid(""), "")

    def test_parse_profile(self):
        data = {
            "uri": "spotify:user:alice", "name": "Alice",
            "image_url": "spotify:image:abc123",
            "followers_count": 10, "following_count": 2,
            "total_public_playlists_count": 3, "is_verified": True,
            "allow_follows": True, "has_spotify_image": True,
            "public_playlists": [{"name": "Mix"}],
            "account_id": "ACC1",
        }
        info = Tdox.spotify_parse_profile(data)
        self.assertEqual(info["name"], "Alice")
        self.assertEqual(info["followers"], 10)
        self.assertEqual(info["following"], 2)
        self.assertEqual(info["playlists"], 3)
        self.assertEqual(info["playlist_names"], ["Mix"])
        self.assertTrue(info["verified"])
        self.assertEqual(info["image"], "https://i.scdn.co/image/abc123")

    def test_totp_rfc_vector(self):
        code = Tdox._spotify_totp(b"12345678901234567890", 59)
        self.assertEqual(code, "287082")

    def test_totp_key_transform(self):
        key = Tdox._spotify_key_bytes("{iOFn")
        self.assertEqual(key.decode("ascii"), "11499687499")

    def test_token_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Tdox.SPOTIFY_TOKEN_FILE
            Tdox.SPOTIFY_TOKEN_FILE = Path(tmp) / "spotify_token.json"
            try:
                Tdox._write_private_json(
                    Tdox.SPOTIFY_TOKEN_FILE,
                    {"access_token": "abc",
                     "expires_at": time.time() + 3600})
                self.assertEqual(Tdox._spotify_cached_token(), "abc")
                Tdox._write_private_json(
                    Tdox.SPOTIFY_TOKEN_FILE,
                    {"access_token": "abc",
                     "expires_at": time.time() - 10})
                self.assertIsNone(Tdox._spotify_cached_token())
                Tdox._clear_spotify_token()
                self.assertFalse(Tdox.SPOTIFY_TOKEN_FILE.exists())
            finally:
                Tdox.SPOTIFY_TOKEN_FILE = old

    def test_tool_registered(self):
        self.assertIn("spotify", Tdox.TOOLKIT)
        self.assertIn("username", Tdox.TOOLKIT["spotify"]["kinds"])
        self.assertIn("url", Tdox.TOOLKIT["spotify"]["kinds"])


class InstallerTests(unittest.TestCase):
    def test_branch_fallback(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("FALLBACK_BRANCH", text)
        self.assertIn("TDOX_FALLBACK_BRANCH", text)
        self.assertIn("switch_branch", text)
        self.assertIn("has_code", text)

    def test_venv_fallback_has_no_user_install(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("IN_VENV", text)
        self.assertIn('if [ "$IN_VENV" = "1" ]; then', text)

    def test_version(self):
        self.assertEqual(Tdox.VERSION, "44.0")


if __name__ == "__main__":
    unittest.main()
