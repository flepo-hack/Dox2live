"""Checks for v78: Discord connections, real names, phones and chained lookup."""

import os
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


class FakeStream:
    def __init__(self):
        self.hits = []
        self.silent = False
        self.phase = ""

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, *args, **kwargs):
        pass


class DiscordConnectionTests(unittest.IsolatedAsyncioTestCase):

    async def test_github_connection_runs_full_and_identity(self):
        calls = []

        async def fake_full(session, name, stream):
            calls.append(("full", name))
            return [Tdox.Hit("github", "profile", "alice")]

        async def fake_identity(session, name, stream, limiter=None):
            calls.append(("identity", name))
            return [Tdox.Hit("github-commits", "email", "alice@acme.dev")]

        with mock.patch.object(Tdox, "github_full", new=fake_full), \
                mock.patch.object(Tdox, "github_identity",
                                  new=fake_identity):
            hits = await Tdox._lookup_connection(
                None, "github", "alice", "42", FakeStream())
        self.assertEqual(calls, [("full", "alice"), ("identity", "alice")])
        self.assertEqual([hit.source for hit in hits],
                         ["github", "github-commits"])

    async def test_twitch_connection_runs_twitch_full_with_fallback(self):
        calls = []

        async def fake_twitch(session, name, stream, limiter=None):
            calls.append(name)
            return [Tdox.Hit("twitch", "profile:social", "Alice")]

        with mock.patch.object(Tdox, "twitch_full", new=fake_twitch):
            hits = await Tdox._lookup_connection(
                None, "twitch", "alice", "1", FakeStream())
        self.assertEqual(calls, ["alice"])
        self.assertEqual([hit.source for hit in hits], ["twitch"])

        async def empty_twitch(session, name, stream, limiter=None):
            return []

        with mock.patch.object(Tdox, "twitch_full", new=empty_twitch):
            hits = await Tdox._lookup_connection(
                None, "twitch", "alice", "1", FakeStream())
        self.assertEqual([hit.source for hit in hits], ["discord-link"])
        self.assertEqual(hits[0].url, "https://twitch.tv/alice")

    async def test_riot_connection_parses_id_without_api_key(self):
        env = {"RIOT_API_KEY": ""}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(Tdox, "_json_page",
                                  side_effect=AssertionError("no network")):
            hits = await Tdox._lookup_connection(
                None, "leagueoflegends", "Hide on Bush#KR1",
                "puuid-123", FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "discord-link")
        self.assertEqual(hit.extra["game_name"], "Hide on Bush")
        self.assertEqual(hit.extra["tag_line"], "KR1")
        self.assertEqual(hit.extra["riot_id"], "Hide on Bush#KR1")
        self.assertEqual(hit.extra["connection_id"], "puuid-123")

    async def test_riot_connection_uses_api_key(self):
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append((url, kwargs))
            return {"puuid": "puuid-abc", "gameName": "Faker",
                    "tagLine": "KR1"}

        env = {"RIOT_API_KEY": "test-key", "RIOT_REGION": "europe"}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox._lookup_connection(
                None, "leagueoflegends", "Faker#KR1", "old",
                FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "riot")
        self.assertEqual(hit.extra["riot_puuid"], "puuid-abc")
        self.assertEqual(hit.extra["display_name"], "Faker")
        self.assertIn("faker", hit.extra["username"].lower())
        self.assertTrue(calls)
        self.assertIn("api.riotgames.com/riot/account/v1/",
                      calls[0][0])
        self.assertIn("Faker", calls[0][0])
        self.assertEqual(
            calls[0][1]["headers"].get("X-Riot-Token"), "test-key")


class PivotBucketTests(unittest.TestCase):

    def test_pivot_collects_full_names_ips_phones_and_riot_game_name(self):
        hits = [
            Tdox.Hit("github", "profile", "alice", confidence=90,
                     scope="linked",
                     extra={"name": "Alice Smith",
                            "realname": "Alice Smith",
                            "ip": "8.8.8.8",
                            "ips": ["192.168.1.5", "104.26.15.116"],
                            "phone": "+1 202-358-0001"}),
            Tdox.Hit("discord-connection", "connection",
                     "leagueoflegends: Hide on Bush#KR1",
                     confidence=85, scope="linked",
                     extra={"type": "leagueoflegends",
                            "name": "Hide on Bush#KR1"}),
            Tdox.Hit("discord-connection", "connection", "riot: Faker#KR1",
                     confidence=85, scope="linked",
                     extra={"type": "leagueoflegends",
                            "name": "Faker#KR1"}),
            Tdox.Hit("web-profile", "profile:social", "Bob",
                     confidence=70,
                     extra={"name": "Bob", "display_name": "Dan"}),
        ]
        buckets = Tdox._pivot_buckets(hits)
        self.assertIn("Alice Smith", buckets["person"])
        self.assertIn("Hide on Bush", buckets["person"])
        self.assertNotIn("Bob", buckets["person"])
        self.assertNotIn("Dan", buckets["person"])
        self.assertIn("Faker", buckets["name"])
        self.assertIn("8.8.8.8", buckets["ip"])
        self.assertNotIn("192.168.1.5", buckets["ip"])
        self.assertNotIn("104.26.15.116", buckets["ip"])
        self.assertIn("+12023580001", buckets["phone"])

    def test_person_name_requires_two_tokens(self):
        self.assertEqual(Tdox._pivot_person_name("Alice Smith"),
                         "Alice Smith")
        self.assertEqual(Tdox._pivot_person_name("D S"), "")
        self.assertEqual(Tdox._pivot_person_name("Dan"), "")
        self.assertEqual(Tdox._pivot_person_name("https://x.test"), "")


class PersonNameSearchTests(unittest.IsolatedAsyncioTestCase):

    async def test_exact_github_full_name_match_is_a_lead(self):
        calls = []
        profiles = {
            "alice": {"login": "alice", "name": "Alice Smith",
                      "location": "Helsinki", "company": "Acme",
                      "blog": "alice.dev", "email": "alice@acme.dev",
                      "html_url": "https://github.com/alice",
                      "bio": "builder"},
            "other": {"login": "other", "name": "Alice Smith Jr",
                      "html_url": "https://github.com/other"},
        }

        async def fake_json(session, url, params=None, **kwargs):
            calls.append((url, params))
            if url.endswith("/search/users"):
                return {"items": [{"login": "alice"},
                                  {"login": "other"}]}
            login = url.rsplit("/", 1)[-1]
            return profiles[login]

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.person_name_search(
                None, "Alice Smith", stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "github-name")
        self.assertEqual(hit.scope, "handle")
        self.assertEqual(hit.extra["name"], "Alice Smith")
        self.assertEqual(hit.extra["location"], "Helsinki")
        self.assertEqual(hit.extra["email"], "alice@acme.dev")
        self.assertTrue(hit.extra["weak_link"])
        self.assertTrue(any("alice.dev" in link
                            for link in hit.extra["links"]))
        self.assertEqual(stream.hits, [hit])
        self.assertIn("Alice Smith", calls[0][1]["q"])
        self.assertIn("in:full_name", calls[0][1]["q"])

    async def test_single_token_name_skips_search(self):
        with mock.patch.object(Tdox, "_json_page",
                               side_effect=AssertionError("no call")):
            hits = await Tdox.person_name_search(
                None, "Dan", FakeStream())
        self.assertEqual(hits, [])


class GenericPhoneTests(unittest.IsolatedAsyncioTestCase):

    def test_generic_profile_extracts_visible_and_jsonld_phone(self):
        body = """<html><head><title>Alice Smith</title>
        <script type="application/ld+json">
        {"@type": "Person", "name": "Alice Smith",
         "telephone": "+1 202-358-0001"}
        </script></head><body>
        <h1>Alice Smith</h1>
        <p>Call me at +1 (202) 358-0002 or email alice@acme.dev</p>
        <a href="tel:+12023580003">phone</a>
        </body></html>"""
        profile = Tdox.parse_generic_profile(body,
                                             "https://alice.test")
        self.assertIn("+12023580001", profile["phones"])
        self.assertIn("+12023580002", profile["phones"])
        self.assertIn("+12023580003", profile["phones"])
        self.assertIn("alice@acme.dev", profile["emails"])

    async def test_bio_link_lookup_keeps_phones_in_hit(self):
        body = """<html><head><title>Alice Smith</title></head>
        <body><h1>Alice Smith</h1>
        <p>Helsinki · +358 40 123 4567 · alice@acme.dev</p></body></html>"""
        page = SimpleNamespace(error=None, status=200, body=body,
                               final_url="https://alice.test",
                               content_type="text/html")
        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=page)):
            hits = await Tdox.bio_link_lookup(None, "https://alice.test",
                                              FakeStream())
        self.assertTrue(hits)
        hit = hits[0]
        self.assertIn("+358401234567", hit.extra["phones"])
        self.assertIn("+358401234567", hit.extra["phones"])
        self.assertIn("email=alice@acme.dev", hit.detail)
        case = Tdox.Case(case_id="v78", target="alice",
                         target_type="username", created="2026-01-01")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        values = [row["value"] for row in dossier["phones"]]
        self.assertIn("+358401234567", values)

    async def test_auto_pivot_searches_person_phone_and_extra_ip(self):
        calls = {"person": [], "phone": [], "tg": [], "ip": []}

        async def fake_person(session, name, stream, limiter=None):
            calls["person"].append(name)
            return [Tdox.Hit("github-name", "identity", "alice",
                             confidence=72, scope="handle",
                             extra={"username": "alice", "name": name,
                                    "weak_link": True})]

        async def fake_phone(session, phone, stream, limiter=None):
            calls["phone"].append(phone)
            return []

        async def fake_tg(session, phone, stream, limiter=None):
            calls["tg"].append(phone)
            return []

        async def fake_ip(session, ip, stream, limiter=None):
            calls["ip"].append(ip)
            return []

        async def empty(*args, **kwargs):
            return []

        hit = Tdox.Hit("github", "profile", "alice", confidence=95,
                       scope="linked",
                       extra={"name": "Alice Smith",
                              "phone": "+12023580001",
                              "ip": "8.8.8.8"})
        with mock.patch.object(Tdox, "person_name_search",
                               new=fake_person), \
                mock.patch.object(Tdox, "phone_full", new=fake_phone), \
                mock.patch.object(Tdox, "telegram_search", new=fake_tg), \
                mock.patch.object(Tdox, "ip_full", new=fake_ip), \
                mock.patch.object(Tdox, "identity_pass", new=empty), \
                mock.patch.object(Tdox, "dns_full", new=empty), \
                mock.patch.object(Tdox, "security_txt", new=empty), \
                mock.patch.object(Tdox, "bio_link_lookup", new=empty):
            hits = await Tdox.auto_pivot(None, [hit], FakeStream(),
                                         target="alice",
                                         target_type="username")
        self.assertEqual(calls["person"], ["Alice Smith"])
        self.assertEqual(calls["phone"], ["+12023580001"])
        self.assertEqual(calls["tg"], ["+12023580001"])
        self.assertEqual(calls["ip"], ["8.8.8.8"])
        self.assertTrue(any(hit.source == "github-name" for hit in hits))

    async def test_phone_lookup_includes_telegram_search(self):
        calls = []

        async def fake_phone(session, phone, stream, limiter=None):
            calls.append(("phone", phone))
            return [Tdox.Hit("phone", "number", phone)]

        async def fake_tg(session, phone, stream, limiter=None):
            calls.append(("tg", phone))
            return []

        with mock.patch.object(Tdox, "phone_full", new=fake_phone), \
                mock.patch.object(Tdox, "telegram_search", new=fake_tg):
            hits = await Tdox.phone_lookup(
                None, "+12023580001", FakeStream())
        self.assertEqual(calls, [("phone", "+12023580001"),
                                 ("tg", "+12023580001")])
        self.assertEqual(len(hits), 1)


class ChainEnrichTests(unittest.IsolatedAsyncioTestCase):

    async def test_chain_enrich_uses_default_caps_and_deep_caps(self):
        base = Tdox.Hit("github", "profile", "alice", confidence=90)
        extra = Tdox.Hit("github-commits", "email", "alice@acme.dev")

        calls = []

        async def fake_pivot(session, hits, stream, limiter=None, **kwargs):
            calls.append(kwargs)
            return [extra]

        old = Tdox.CFG
        try:
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
            with mock.patch.object(Tdox, "auto_pivot", new=fake_pivot):
                result = await Tdox.chain_enrich(
                    None, [base], FakeStream(), target="alice",
                    target_type="username")
            self.assertEqual(calls[-1]["target"], "alice")
            self.assertEqual(calls[-1]["target_type"], "username")
            self.assertEqual(calls[-1]["cap"], 30)
            self.assertEqual(calls[-1]["crawl"], 8)
            self.assertEqual([hit.source for hit in result],
                             ["github", "github-commits"])

            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, deep=True)
            with mock.patch.object(Tdox, "auto_pivot", new=fake_pivot):
                await Tdox.chain_enrich(None, [base], FakeStream())
            self.assertEqual(calls[-1]["cap"], 60)
            self.assertEqual(calls[-1]["crawl"], 16)
        finally:
            Tdox.CFG = old

    async def test_chain_enrich_skips_offline_and_fast(self):
        hit = Tdox.Hit("github", "profile", "alice")
        old = Tdox.CFG
        try:
            for cfg in (Tdox.Config(quiet=True, cache_ttl=0, offline=True),
                        Tdox.Config(quiet=True, cache_ttl=0, fast=True)):
                Tdox.CFG = cfg
                with mock.patch.object(
                        Tdox, "auto_pivot",
                        side_effect=AssertionError("no network")):
                    self.assertEqual(
                        await Tdox.chain_enrich(None, [hit], FakeStream()),
                        [hit])
        finally:
            Tdox.CFG = old


class PlatformFooterTests(unittest.TestCase):

    def test_platform_footer_accounts_are_not_person_socials(self):
        parent = Tdox.Hit(
            "web-profile", "profile:social", "compiles.itch.io",
            url="https://compiles.itch.io/", confidence=86,
            extra={"username": "compiles",
                   "usernames": ["itchio", "itchiogames"],
                   "links": ["https://x.com/itchio",
                             "https://www.facebook.com/itchiogames",
                             "https://x.com/compiles_dev"]})
        targets = Tdox.hub_social_targets([parent])
        values = [(row["platform"], row["value"]) for row in targets]
        self.assertIn(("twitter", "compiles_dev"), values)
        self.assertNotIn(("twitter", "itchio"), values)
        self.assertNotIn(("facebook", "itchiogames"), values)


class ChainWiringTests(unittest.TestCase):

    def test_run_tool_chains_found_hits(self):
        base = Tdox.Hit("github", "profile", "alice", confidence=90)
        extra = Tdox.Hit("github-commits", "email", "alice@acme.dev",
                         detail="alice@acme.dev", confidence=85)

        async def fake_tool(session, target, stream, limiter):
            return [base]

        chunk = [extra]

        chain_calls = []

        async def fake_chain(session, hits, stream, limiter=None, **kwargs):
            chain_calls.append((hits, kwargs))
            return list(hits) + chunk

        spec = {"kinds": ("username",), "help": "test", "func": fake_tool}
        old = (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB)
        with tempfile.TemporaryDirectory() as tmp:
            Tdox.OUTDIR = Path(tmp)
            Tdox.CASE_DB = Path(tmp) / "cases.db"
            path = Path(tmp) / "out.json"
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0,
                                   json_out=str(path), per_host=2, rate=4.0)
            try:
                with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                        mock.patch.object(Tdox, "chain_enrich",
                                          new=fake_chain), \
                        mock.patch.object(
                            Tdox.aiohttp, "ClientSession",
                            return_value=Tdox._NullAsync()):
                    rc = Tdox.run_tool("fake", "alice", "username")
                payload = path.read_text(encoding="utf-8")
            finally:
                Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB = old
            self.assertEqual(rc, 0)
            self.assertEqual(len(chain_calls), 1)
            self.assertEqual(chain_calls[0][1]["target"], "alice")
            self.assertEqual(chain_calls[0][1]["target_type"],
                             "username")
            self.assertIn("github-commits", payload)

    def test_phone_tool_uses_phone_lookup(self):
        calls = []

        async def fake_phone_lookup(session, target, stream, limiter=None):
            calls.append(target)
            return [Tdox.Hit("phone", "number", target)]

        old = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, json_out=None)
        try:
            async def fake_chain(session, hits, stream, limiter=None,
                                 **kwargs):
                return hits

            with mock.patch.object(Tdox, "phone_lookup",
                                   new=fake_phone_lookup), \
                    mock.patch.object(Tdox, "chain_enrich",
                                      new=fake_chain), \
                    mock.patch.object(
                        Tdox.aiohttp, "ClientSession",
                        return_value=Tdox._NullAsync()):
                rc = Tdox.run_tool("phone", "+12023580001", "phone")
            self.assertEqual(rc, 0)
            self.assertEqual(calls, ["+12023580001"])
        finally:
            Tdox.CFG = old


if __name__ == "__main__":
    unittest.main()
