"""Checks for v60: reliability fixes, signed updates, new sources, smarter trace."""

import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


SOURCE_TEXT = (ROOT / "Tdox.py").read_text(encoding="utf-8")


def update_source(version="43.0"):
    filler = "# " + ("x" * 70) + "\n"
    return ((filler * 30)
            + f'VERSION = "{version}"\n'
            + 'BUILD = "2030-01-01T00:00:00Z"\n'
            + "def main(argv=None):\n    return 0\n")


def ed_public(seed: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return Tdox._ed_encode(Tdox._ed_mul(Tdox._ED_B, scalar))


def ed_sign(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    nonce = int.from_bytes(
        hashlib.sha512(prefix + message).digest(), "little") % Tdox._ED_L
    point = Tdox._ed_encode(Tdox._ed_mul(Tdox._ED_B, nonce))
    public = ed_public(seed)
    challenge = int.from_bytes(
        hashlib.sha512(point + public + message).digest(),
        "little") % Tdox._ED_L
    value = (nonce + challenge * scalar) % Tdox._ED_L
    return point + value.to_bytes(32, "little")


class CheckSiteReliabilityTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, timeout=5, retries=0, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_wmn_catch_all_counts_the_site_once(self):
        site = {"name": "wmndemo", "url_tpl": "https://wmn.test/{u}",
                "url_main": "", "category": "social", "check": "wmn",
                "e_code": 200, "e_string": "unique-marker-12345",
                "m_code": 404}
        page = Tdox.Page(200, "<title>alice</title> alice unique-marker-12345",
                         "https://wmn.test/alice", "text/html")
        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "fetch_page", return_value=page), \
                mock.patch.object(Tdox, "site_catch_all",
                                  mock.AsyncMock(return_value=True)):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(1), stream)
        self.assertIsNone(hit)
        self.assertEqual(stream.checked, 1)
        self.assertEqual(stream.scanned, 1)
        self.assertEqual(stream.site_results["wmndemo"], "catch-all")

    async def test_message_catch_all_counts_the_site_once(self):
        site = {"name": "msgdemo", "url_tpl": "https://msg.test/{u}",
                "url_main": "", "category": "social", "check": "message",
                "presence": ["alice profile"], "absence": ["not found"]}
        page = Tdox.Page(200, "<html>alice profile</html>",
                         "https://msg.test/alice", "text/html")
        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "fetch_page", return_value=page), \
                mock.patch.object(Tdox, "site_catch_all",
                                  mock.AsyncMock(return_value=True)):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(1), stream)
        self.assertIsNone(hit)
        self.assertEqual(stream.checked, 1)
        self.assertEqual(stream.site_results["msgdemo"], "catch-all")

    async def test_verify_parses_html_once_and_catch_all_counts_once(self):
        site = {"name": "vdemo", "url_tpl": "https://v.test/{u}",
                "url_main": "", "category": "social"}
        body = ("<html><head><title>alice profile</title>"
                "<meta property=\"og:description\" content=\"bio here\">"
                "</head><body><h1>alice</h1><p>"
                + ("visible profile text " * 40) + "</p></body></html>")
        page = Tdox.Page(200, body, "https://v.test/alice", "text/html")
        stream = Tdox.Stream()
        stream.silent = True
        with mock.patch.object(Tdox, "parse_signals",
                               wraps=Tdox.parse_signals) as parser, \
                mock.patch.object(Tdox, "fetch_page", return_value=page), \
                mock.patch.object(Tdox, "site_catch_all",
                                  mock.AsyncMock(return_value=False)):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(1), stream)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.detail, "bio here")
        self.assertEqual(parser.call_count, 1)
        self.assertEqual(stream.checked, 1)

        stream2 = Tdox.Stream()
        stream2.silent = True
        with mock.patch.object(Tdox, "fetch_page", return_value=page), \
                mock.patch.object(Tdox, "site_catch_all",
                                  mock.AsyncMock(return_value=True)):
            hit = await Tdox.check_site(
                None, site, "alice", asyncio.Semaphore(1), stream2)
        self.assertIsNone(hit)
        self.assertEqual(stream2.checked, 1)
        self.assertEqual(stream2.site_results["vdemo"], "catch-all")


class ArgumentTests(unittest.TestCase):

    def test_audit_zero_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                Tdox.parse_args(["--audit", "0", "alice"])
        self.assertIn("between 1 and 200", err.getvalue())
        self.assertEqual(Tdox.parse_args(["--audit", "1", "alice"]).audit, 1)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                Tdox.parse_args(["--audit", "201", "alice"])


class StructuralParserTests(unittest.TestCase):

    def test_scan_json_object_handles_quotes_and_braces(self):
        text = 'x = {"a": "he said {hi}", "b": {"c": 1}};'
        start = text.index("{")
        block = Tdox.scan_json_object(text, start)
        self.assertEqual(json.loads(block),
                         {"a": "he said {hi}", "b": {"c": 1}})

    def test_tiktok_embedded_json_with_quotes_and_braces(self):
        payload = {"__DEFAULT_SCOPE__": {"webapp.user-detail": {
            "userInfo": {
                "user": {"uniqueId": "alice",
                         "nickname": 'Alice "A"',
                         "signature": 'bio with "quotes" and {braces}',
                         "verified": True},
                "stats": {"followerCount": 120, "followingCount": 5,
                          "heartCount": 900, "videoCount": 7}}}}}
        body = ('<html><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" '
                'type="application/json">' + json.dumps(payload)
                + "</script></html>")
        info = Tdox.parse_tiktok(body, "alice")
        self.assertEqual(info["nickname"], 'Alice "A"')
        self.assertEqual(info["bio"], 'bio with "quotes" and {braces}')
        self.assertTrue(info["verified"])
        self.assertEqual(info["followers"], 120)
        self.assertEqual(info["likes"], 900)
        self.assertEqual(Tdox.parse_tiktok(body, "bob"), {})

    def test_youtube_about_reads_ytinitialdata(self):
        payload = {"contents": {"aboutChannelViewModel": {
            "description": 'bio with "quotes" and {braces}',
            "subscriberCountText": "1.2K subscribers",
            "videoCountText": "42 videos",
            "viewCountText": "900 views",
            "joinedDateText": {"content": "Joined Jan 1, 2020"},
            "country": "Finland"}}}
        body = ("<html><script>var ytInitialData = "
                + json.dumps(payload) + ";</script></html>")
        info = Tdox.parse_youtube_about(body)
        self.assertEqual(info["bio"], 'bio with "quotes" and {braces}')
        self.assertEqual(info["subs"], "1.2K subscribers")
        self.assertEqual(info["videos"], "42 videos")
        self.assertEqual(info["views"], "900 views")
        self.assertEqual(info["joined"], "Joined Jan 1, 2020")
        self.assertEqual(info["country"], "Finland")

    def test_rapiddns_parses_table_cells(self):
        page = ('<table><tr><th>Host</th><th>Type</th></tr>'
                '<tr><td class="x">a.example.com</td><td>A</td></tr>'
                '<tr><td>b.example.com</td><td>A</td></tr></table>')
        self.assertEqual(Tdox.parse_rapiddns(page),
                         ["a.example.com", "b.example.com"])


class NewSourceTests(unittest.TestCase):

    def test_gitea_parser_skips_noreply(self):
        info = Tdox.parse_gitea({
            "login": "alice", "full_name": "Alice A", "description": "bio",
            "location": "Helsinki", "website": "https://a.fi",
            "email": "alice@noreply.gitea.com",
            "created": "2020-01-02T03:04:05Z"}, "alice")
        self.assertEqual(info["name"], "Alice A")
        self.assertEqual(info["email"], "")
        self.assertEqual(info["joined"], "2020-01-02")
        self.assertEqual(Tdox.parse_gitea({"login": "alice"}, "bob"), {})

    def test_codewars_parser(self):
        info = Tdox.parse_codewars({
            "username": "g964", "name": "", "honor": 490522,
            "clan": "None", "leaderboardPosition": 1, "skills": ["math"],
            "ranks": {"overall": {"name": "1 kyu"}},
            "codeChallenges": {"totalCompleted": 10}}, "g964")
        self.assertEqual(info["clan"], "")
        self.assertEqual(info["rank"], "1 kyu")
        self.assertEqual(info["solved"], 10)
        self.assertEqual(Tdox.parse_codewars({"username": "g964"}, "other"), {})

    def test_mixcloud_parser(self):
        info = Tdox.parse_mixcloud({
            "username": "mixcloud", "name": "Mixcloud", "biog": "bio",
            "city": "London", "country": "United Kingdom",
            "follower_count": 5, "cloudcast_count": 9,
            "created_time": "2009-06-17T00:00:00Z",
            "pictures": {"large": "https://img/large.jpg"}}, "mixcloud")
        self.assertEqual(info["location"], "London, United Kingdom")
        self.assertEqual(info["joined"], "2009-06-17")
        self.assertEqual(info["avatar"], "https://img/large.jpg")
        self.assertEqual(Tdox.parse_mixcloud({"username": "mixcloud"}, "x"), {})

    def test_liberapay_parser(self):
        info = Tdox.parse_liberapay({
            "username": "liberapay", "display_name": None, "kind": "group",
            "npatrons": 12, "avatar": "https://a.png",
            "statements": [{"content": "We fund free software."}]}, "liberapay")
        self.assertEqual(info["bio"], "We fund free software.")
        self.assertEqual(info["patrons"], 12)
        self.assertEqual(Tdox.parse_liberapay({"username": "liberapay"}, "x"), {})

    def test_new_tools_are_registered(self):
        for name in ("codewars", "gitea", "mixcloud", "liberapay"):
            self.assertIn(name, Tdox.TOOLKIT)
            self.assertEqual(Tdox.TOOLKIT[name]["kinds"], ("username",))
            self.assertTrue(callable(Tdox.TOOLKIT[name]["func"]))

    def test_new_geo_parsers(self):
        row = Tdox.parse_freeipapi_geo({
            "cityName": "X", "regionName": "R", "countryName": "Finland",
            "countryCode": "FI", "isProxy": True, "asn": 1,
            "asnOrganization": "ISP"})
        self.assertEqual(row["city"], "X")
        self.assertEqual(row["flags"], ["proxy"])
        row = Tdox.parse_iplocation_geo({
            "response_code": "200", "country_name": "Finland",
            "country_code2": "FI", "isp": "ISP"})
        self.assertEqual(row["country_code"], "FI")
        row = Tdox.parse_ipguide_geo({
            "ip": "1.1.1.1",
            "network": {"autonomous_system": {"asn": 13335,
                                              "organization": "Cloudflare"}},
            "location": {"city": "Helsinki", "country": "Finland",
                         "latitude": 60.1, "longitude": 24.9}})
        self.assertEqual(row["org"], "Cloudflare")
        self.assertEqual(row["asn"], 13335)
        self.assertEqual(row["loc"], "60.1,24.9")


class SecurityTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_no_plaintext_geo_or_third_party_secret_repo(self):
        self.assertNotIn("http://ip-api.com", SOURCE_TEXT)
        self.assertNotIn("xyloflake", SOURCE_TEXT)
        self.assertNotIn("spot-secrets", SOURCE_TEXT)
        self.assertFalse(hasattr(Tdox, "SPOTIFY_SECRET_URL"))

    async def test_ip_full_uses_https_only(self):
        urls = []

        async def fake_fetch(session, method, url, **kwargs):
            urls.append(url)
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            await Tdox.ip_full(None, "8.8.8.8", Tdox.Stream())
        self.assertTrue(urls)
        self.assertTrue(all(url.startswith("https://") for url in urls), urls)
        self.assertFalse(any("ip-api.com" in url for url in urls))


class Ed25519Tests(unittest.TestCase):

    def test_rfc8032_vector(self):
        public = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(Tdox.ed25519_verify(signature, b"", public))
        self.assertFalse(Tdox.ed25519_verify(signature, b"x", public))

    def test_signature_roundtrip_and_rejections(self):
        seed = hashlib.sha256(b"tdox-test-seed").digest()
        other = hashlib.sha256(b"tdox-other-seed").digest()
        message = update_source().encode("utf-8")
        public = ed_public(seed)
        raw_sig = ed_sign(seed, message)
        text = "ed25519:test:" + base64.b64encode(raw_sig).decode()
        self.assertEqual(
            Tdox.verify_update_signature(message, text, {"test": public}),
            "test")
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(message + b"x", text,
                                         {"test": public})
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(message, text,
                                         {"test": ed_public(other)})
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(message, text,
                                         {"other": ed_public(seed)})
        json_text = json.dumps({"keyid": "test",
                                "signature": base64.b64encode(raw_sig).decode()})
        self.assertEqual(
            Tdox.verify_update_signature(message, json_text,
                                         {"test": public}), "test")
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(message, text, {})
        with self.assertRaises(ValueError):
            Tdox.verify_update_signature(message, "not-a-signature",
                                         {"test": public})

    def test_download_update_needs_a_valid_signature(self):
        seed = hashlib.sha256(b"tdox-download-seed").digest()
        public = ed_public(seed)
        source = update_source()
        raw = source.encode("utf-8")
        good_sig = "ed25519:test:" + base64.b64encode(
            ed_sign(seed, raw)).decode()
        bad_sig = "ed25519:test:" + base64.b64encode(
            ed_sign(seed, raw + b"x")).decode()

        class Response:
            def __init__(self, body):
                self._body = body

            def read(self, *_args):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        env = {"TDOX_UPDATE_PUBKEY": "test:" + public.hex()}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(Tdox.urllib.request, "urlopen",
                                  return_value=Response(raw)):
            with mock.patch.object(Tdox, "fetch_update_signature",
                                   return_value=good_sig):
                got, version = Tdox.download_update("abc1234")
            self.assertEqual(got, source)
            self.assertEqual(version, "43.0")
            with mock.patch.object(Tdox, "fetch_update_signature",
                                   return_value=bad_sig):
                with self.assertRaises(ValueError):
                    Tdox.download_update("abc1234")
        with mock.patch.dict(os.environ, {"TDOX_UPDATE_PUBKEY": ""}), \
                mock.patch.object(Tdox, "UPDATE_PUBKEYS", {}), \
                mock.patch.object(Tdox.urllib.request, "urlopen",
                                  return_value=Response(raw)), \
                mock.patch.object(Tdox, "fetch_update_signature",
                                  return_value=good_sig):
            with self.assertRaises(ValueError):
                Tdox.download_update("abc1234")

    def test_signature_file_is_named_in_source(self):
        self.assertIn("Tdox.py.sig", SOURCE_TEXT)


class FakeKeyring:
    def __init__(self):
        self.data = {}

    def get_password(self, service, username):
        return self.data.get((service, username))

    def set_password(self, service, username, value):
        self.data[(service, username)] = value

    def delete_password(self, service, username):
        if (service, username) not in self.data:
            raise KeyError("no password")
        del self.data[(service, username)]


class TokenStorageTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_token = Tdox.TOKEN_FILE
        self.old_outdir = Tdox.OUTDIR
        self.old_cfg = Tdox.CFG
        Tdox.TOKEN_FILE = Path(self.tmp.name) / "discord_token"
        Tdox.OUTDIR = Path(self.tmp.name)
        Tdox.CFG = Tdox.Config(quiet=True)
        self.env = mock.patch.dict(os.environ, {"DISCORD_USER_TOKEN": ""})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        Tdox.TOKEN_FILE = self.old_token
        Tdox.OUTDIR = self.old_outdir
        Tdox.CFG = self.old_cfg
        self.tmp.cleanup()

    def test_keyring_is_preferred_over_the_file(self):
        keyring = FakeKeyring()
        with mock.patch.object(Tdox, "_keyring_module", return_value=keyring):
            Tdox.save_discord_token("MTIz.abc.def")
            self.assertFalse(Tdox.TOKEN_FILE.exists())
            self.assertEqual(Tdox.discord_token(), "MTIz.abc.def")
            self.assertEqual(Tdox.discord_token_source(), "keyring")
            self.assertTrue(Tdox.forget_discord_token())
            self.assertFalse(Tdox.forget_discord_token())
            self.assertIsNone(Tdox.discord_token())

    def test_file_fallback_still_works(self):
        with mock.patch.object(Tdox, "_keyring_module", return_value=None):
            Tdox.save_discord_token("MTIz.abc.def")
            self.assertTrue(Tdox.TOKEN_FILE.exists())
            self.assertEqual(Tdox.discord_token(), "MTIz.abc.def")
            self.assertEqual(Tdox.discord_token_source(), "file")
            self.assertTrue(Tdox.forget_discord_token())
            self.assertFalse(Tdox.forget_discord_token())


class SqlTests(unittest.TestCase):

    def test_explicit_columns_roundtrip_with_extra_database_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db, old_out = Tdox.CASE_DB, Tdox.OUTDIR
            Tdox.CASE_DB = Path(tmp) / "cases.db"
            Tdox.OUTDIR = Path(tmp)
            try:
                conn = Tdox.db_init()
                conn.execute("ALTER TABLE cases ADD COLUMN future TEXT "
                             "DEFAULT 'x'")
                conn.commit()
                case = Tdox.Case("cid", "alice", "username",
                                 "2026-01-01 00:00:00")
                case.notes = "note"
                case.clusters = [{"x": 1}]
                case.hits = [Tdox.Hit("github", "profile", "alice",
                                      detail="d", url="u", confidence=91,
                                      extra={"a": 1}, via="username alice",
                                      scope="target")]
                case.site_results = {"github": "ok"}
                Tdox.save_case(conn, case)
                loaded = Tdox.load_cases(conn)
                self.assertEqual(len(loaded), 1)
                self.assertEqual(loaded[0].notes, "note")
                self.assertEqual(loaded[0].clusters, [{"x": 1}])
                self.assertEqual(loaded[0].site_results, {"github": "ok"})
                hit = loaded[0].hits[0]
                self.assertEqual(hit.via, "username alice")
                self.assertEqual(hit.scope, "target")
                self.assertEqual(hit.extra, {"a": 1})
                conn.close()
            finally:
                Tdox.CASE_DB, Tdox.OUTDIR = old_db, old_out


class TraceAndPivotTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_phone_and_wallet_candidates(self):
        wallet = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        hit = Tdox.Hit("github", "profile:code", "alice",
                       detail=f"wallet {wallet}",
                       extra={"phone": "+14155550100"}, confidence=95)
        found = Tdox.trace_candidates([hit])
        self.assertIn("+14155550100",
                      [row["value"] for row in found["phone"]])
        self.assertIn(wallet, [row["value"] for row in found["wallet"]])

    def test_weak_parent_forces_lead_marks(self):
        hit = Tdox.Hit("github", "profile:code", "alice",
                       detail="site https://example.org/a",
                       extra={"emails": ["a@example.org"]}, confidence=95)
        found = Tdox.trace_candidates([hit], weak_parent=True)
        values = [row for rows in found.values() for row in rows]
        self.assertTrue(values)
        self.assertTrue(all(row["lead"] for row in values))

    async def test_strong_leads_expand_before_weak_ones(self):
        calls = []

        async def fake_node(session, kind, value, stream, limiter=None,
                            deep=False):
            calls.append((kind, value))
            if kind == "username" and value == "alice":
                return [
                    Tdox.Hit("github", "profile:code", "Alice",
                             extra={"emails": ["strong@example.org"]},
                             confidence=95),
                    Tdox.Hit("web-profile", "profile", "alice",
                             detail="weak page",
                             extra={"usernames": ["weakuser"]},
                             confidence=50),
                ]
            return []

        with mock.patch.object(Tdox, "trace_node", side_effect=fake_node):
            hits, steps = await Tdox.trace_chain(
                None, "alice", "username", Tdox.Stream(), depth=2)
        self.assertTrue(calls)
        self.assertEqual(calls[1], ("email", "strong@example.org"))
        email_step = next(step for step in steps
                          if step["kind"] == "email"
                          and step["value"] == "strong@example.org")
        self.assertIn("github", email_step["from"])
        self.assertFalse(email_step["lead"])

    async def test_children_of_a_lead_stay_leads(self):
        async def fake_node(session, kind, value, stream, limiter=None,
                            deep=False):
            if kind == "username" and value == "alice":
                return [Tdox.Hit("web-profile", "profile", "alice",
                                 detail="weak page",
                                 extra={"emails": ["weak@example.org"]},
                                 confidence=50)]
            if kind == "email" and value == "weak@example.org":
                return [Tdox.Hit("github", "profile:code", "Weak",
                                 extra={"username": "stronguser"},
                                 confidence=95)]
            return []

        with mock.patch.object(Tdox, "trace_node", side_effect=fake_node):
            _hits, steps = await Tdox.trace_chain(
                None, "alice", "username", Tdox.Stream(), depth=3)
        by_value = {(step["kind"], step["value"]): step for step in steps}
        self.assertTrue(by_value[("email", "weak@example.org")]["lead"])
        child = by_value[("username", "stronguser")]
        self.assertTrue(child["lead"])
        self.assertEqual(child["depth"], 3)

    async def test_bio_link_bucket_is_followed(self):
        hit = Tdox.Hit("github", "profile:code", "alice",
                       detail="links https://guns.lol/alice",
                       confidence=95)
        self.assertEqual(Tdox._pivot_buckets([hit])["url"],
                         ["https://guns.lol/alice"])
        lookup = mock.AsyncMock(return_value=[])
        with mock.patch.object(Tdox, "bio_link_lookup", lookup):
            result = await Tdox.auto_pivot(None, [hit], Tdox.Stream())
        self.assertEqual(result, [])
        lookup.assert_awaited_once()
        self.assertEqual(lookup.await_args.args[1], "https://guns.lol/alice")

    def test_stream_note_respects_quiet(self):
        stream = Tdox.Stream()
        Tdox.CFG = Tdox.Config(quiet=False)
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            stream.note("hello", "32")
        self.assertIn("hello", out.getvalue())
        Tdox.CFG = Tdox.Config(quiet=True)
        out2 = io.StringIO()
        with contextlib.redirect_stderr(out2):
            stream.note("hidden")
        self.assertEqual(out2.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
