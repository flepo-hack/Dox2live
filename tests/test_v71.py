"""Hub social checks, Discord link trust and candidate comparison."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import Tdox

UID = "123456789012345678"
STEAM_A = "76561197960287930"
STEAM_B = "76561197960287931"
GITHUB_URL = "https://github.com/alice"


class FakeStream:
    def __init__(self):
        self.hits = []
        self.notes = []
        self.phase = ""

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, *args, **kwargs):
        self.notes.append(args)


class FakeResp:
    def __init__(self, status=200, data=None):
        self.status = status
        self._data = data

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self):
        return self._data


class FakeSession:
    def __init__(self, response):
        self.response = response

    def get(self, *args, **kwargs):
        return self.response


def guns_body(socials):
    payload = {"data": {"username": "alice", "config": {
        "display_name": "Alice Doe", "description": "hi",
        "location": "Helsinki", "socials": socials}}}
    return ('<html><head><title>@alice</title></head><body>'
            '<script>self.__next_f.push([1,'
            + json.dumps(json.dumps(payload)) + '])</script></body></html>')


def card(target, target_type, *hits):
    case = Tdox.Case(case_id="t", target=target, target_type=target_type,
                     created="")
    case.hits = list(hits)
    return case, Tdox.build_identity(case)


class SocialAliasTests(unittest.TestCase):

    def test_add_social_reads_short_kinds_and_url_values(self):
        out = Tdox._empty_profile("guns.lol")
        Tdox._add_social(out, "ig", "alice_ig")
        Tdox._add_social(out, "tg", "@alice_tg")
        Tdox._add_social(out, "yt", "https://youtube.com/@aliceyt")
        Tdox._add_social(out, "ig", "instagram.com/alice_url")
        Tdox._add_social(out, "fb", "alice_fb")
        Tdox._add_social(out, "ig", "bad name")
        self.assertIn("https://instagram.com/alice_ig", out["links"])
        self.assertIn("https://t.me/alice_tg", out["links"])
        self.assertIn("https://youtube.com/@aliceyt", out["links"])
        self.assertIn("https://instagram.com/alice_url", out["links"])
        self.assertIn("https://facebook.com/alice_fb", out["links"])
        self.assertIn("alice_ig", out["handles"])
        self.assertIn("alice_tg", out["handles"])
        self.assertIn("alice_url", out["handles"])

    def test_parse_guns_lol_finds_ig_tg_socials(self):
        body = guns_body([
            {"social": "ig", "value": "alice_ig"},
            {"social": "tg", "value": "alice_tg"},
            {"social": "mail", "value": "alice@example.dev"},
        ])
        info = Tdox.parse_guns_lol(body)
        self.assertEqual(info["name"], "Alice Doe")
        self.assertIn("https://instagram.com/alice_ig", info["links"])
        self.assertIn("https://t.me/alice_tg", info["links"])
        self.assertIn("alice@example.dev", info["emails"])
        self.assertIn("alice_ig", info["handles"])
        self.assertIn("alice_tg", info["handles"])

    def test_handle_from_url_facebook(self):
        self.assertEqual(
            Tdox._handle_from_url("https://www.facebook.com/alice.dev"),
            "alice.dev")
        self.assertEqual(
            Tdox._handle_from_url("https://facebook.com/groups/123"), "")

    def test_pivot_buckets_reads_platform_handles_from_links(self):
        hit = Tdox.Hit("guns.lol", "profile:social", "Alice", confidence=86,
                       extra={"links": [
                           "https://instagram.com/alice_ig",
                           "https://t.me/alice_tg",
                           "https://facebook.com/alice_fb",
                           "https://github.com/alice",
                           "https://site.test/about"]})
        buckets = Tdox._pivot_buckets([hit])
        for handle in ("alice_ig", "alice_tg", "alice_fb", "alice"):
            self.assertIn(handle, buckets["name"])
        self.assertNotIn("instagram.com", buckets["domain"])
        self.assertIn("site.test", buckets["domain"])

    def test_hit_is_lead_flags(self):
        self.assertTrue(Tdox._hit_is_lead(Tdox.Hit("x", "profile", "a",
                                                   scope="handle")))
        self.assertTrue(Tdox._hit_is_lead(Tdox.Hit(
            "x", "profile", "a", extra={"weak_link": True})))
        self.assertTrue(Tdox._hit_is_lead(Tdox.Hit(
            "x", "profile", "a", extra={"attribution": "weak"})))
        self.assertTrue(Tdox._hit_is_lead(Tdox.Hit(
            "x", "profile", "a", extra={"same_handle": True})))
        self.assertTrue(Tdox._hit_is_lead(Tdox.Hit("discord-pivot", "pivot",
                                                   "a")))
        self.assertFalse(Tdox._hit_is_lead(Tdox.Hit(
            "steam-pivot", "profile:gaming", "a", scope="linked")))
        self.assertFalse(Tdox._hit_is_lead(Tdox.Hit(
            "github", "enriched", "a", extra={"weak_link": False})))


class HubSocialTargetTests(unittest.TestCase):

    def test_targets_extract_platforms_and_limit(self):
        hit = Tdox.Hit("guns.lol", "profile:social", "Alice",
                       url="https://guns.lol/alice",
                       extra={"links": [
                           "https://guns.lol/alice",
                           "https://site.test/me",
                           "https://instagram.com/alice_ig",
                           "https://t.me/alice_tg",
                           "https://t.me/alice_tg/",
                           "https://github.com/alice",
                           "https://steamcommunity.com/profiles/" + STEAM_A,
                           "https://discord.com/users/" + UID,
                           "https://open.spotify.com/user/alice_sp",
                       ]})
        rows = Tdox.hub_social_targets([hit], limit=10)
        values = [(row["platform"], row["value"]) for row in rows]
        self.assertEqual(values, [
            ("instagram", "alice_ig"), ("telegram", "alice_tg"),
            ("github", "alice"), ("steam", STEAM_A),
            ("discord", UID), ("spotify", "alice_sp")])
        self.assertEqual(Tdox.hub_social_targets([hit], limit=2),
                         rows[:2])
        self.assertEqual(Tdox.hub_social_targets([hit], limit=0), [])

    def test_targets_malformed_children_and_generic_links(self):
        hits = [
            None, "bad",
            Tdox.Hit("x", "profile", "a", extra={"links": "no"}),
            Tdox.Hit("x", "profile", "a", url="https://guns.lol/a",
                     extra={"links": ["https://guns.lol/a",
                                      "https://github.com/",
                                      "https://github.com/login"]}),
        ]
        self.assertEqual(Tdox.hub_social_targets(None), [])
        self.assertEqual(Tdox.hub_social_targets(hits), [])

    def test_targets_keep_bluesky_full_handle(self):
        hit = Tdox.Hit("guns.lol", "profile:social", "Alice",
                       extra={"links": [
                           "https://bsky.app/profile/alice.bsky.social",
                           "https://bsky.app/profile/alice"]})
        rows = Tdox.hub_social_targets([hit])
        self.assertEqual([(row["platform"], row["value"]) for row in rows], [
            ("bluesky", "alice.bsky.social"), ("bluesky", "alice")])


class HubSocialLookupTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_modules_and_link_hits_from_untrusted_hub(self):
        calls = []

        async def fake_telegram(session, username, stream, limiter=None):
            calls.append(("telegram", username))
            return [Tdox.Hit("telegram", "profile:chat", "Alice TG",
                             confidence=92,
                             extra={"username": username,
                                    "links": ["https://t.me/" + username]})]

        async def fake_github(session, username, stream, limiter=None):
            calls.append(("github", username))
            return [Tdox.Hit("github", "enriched", username, confidence=95)]

        async def fake_instagram(session, username, stream, limiter=None):
            calls.append(("instagram", username))
            return []

        parent = Tdox.Hit("guns.lol", "profile:social", "Alice",
                          url="https://guns.lol/alice", confidence=86,
                          extra={"links": [
                              "https://instagram.com/alice_ig",
                              "https://t.me/alice_tg",
                              "https://github.com/alice_gh",
                              "https://t.me/alice_tg"]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "instagram_lookup",
                               new=fake_instagram), \
                mock.patch.object(Tdox, "telegram_full",
                               new=fake_telegram), \
                mock.patch.object(Tdox, "github_full", new=fake_github):
            hits = await Tdox.hub_social_lookup(
                None, [parent], stream, limit=6)
        self.assertEqual(calls, [("instagram", "alice_ig"),
                                 ("telegram", "alice_tg"),
                                 ("github", "alice_gh")])
        self.assertEqual([hit.source for hit in hits],
                         ["hub-link", "telegram", "github"])
        link_hit = hits[0]
        self.assertEqual(link_hit.title, "instagram: alice_ig")
        self.assertEqual(link_hit.url, "https://instagram.com/alice_ig")
        self.assertEqual(link_hit.confidence, 70)
        self.assertEqual(link_hit.scope, "handle")
        self.assertEqual(link_hit.extra["usernames"], ["alice_ig"])
        self.assertTrue(link_hit.extra["weak_link"])
        self.assertEqual(stream.hits, [link_hit])
        for hit in hits[1:]:
            self.assertEqual(hit.scope, "handle")
            self.assertTrue(hit.extra["weak_link"])
        self.assertIn("telegram link on guns.lol", hits[1].via)
        self.assertIn("github link on guns.lol", hits[2].via)

    async def test_trusted_parent_marks_children_linked(self):
        async def fake_telegram(session, username, stream, limiter=None):
            return [Tdox.Hit("telegram", "profile:chat", "Alice TG",
                             confidence=92, extra={"username": username})]

        async def fake_twitter(session, username, stream, limiter=None):
            return []

        parent = Tdox.Hit("discord-connection", "connection", "unknown: x",
                          confidence=95, scope="linked",
                          extra={"links": [
                              "https://x.com/alice_x",
                              "https://t.me/alice_tg"]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "telegram_full", new=fake_telegram), \
                mock.patch.object(Tdox, "twitter_lookup", new=fake_twitter):
            hits = await Tdox.hub_social_lookup(None, [parent], stream)
        self.assertEqual([hit.source for hit in hits],
                         ["hub-link", "telegram"])
        self.assertEqual(hits[0].scope, "linked")
        self.assertEqual(hits[0].confidence, 85)
        self.assertFalse(hits[0].extra["weak_link"])
        self.assertEqual(hits[1].scope, "linked")
        self.assertNotIn("weak_link", hits[1].extra)
        self.assertIn("twitter link on discord-connection", hits[0].via)

    async def test_weak_link_flag_overrides_linked_parent(self):
        async def fake_instagram(session, username, stream, limiter=None):
            return []

        parent = Tdox.Hit("discord-connection", "connection", "steam: x",
                          confidence=95, scope="linked",
                          extra={"weak_link": True, "links": [
                              "https://instagram.com/alice_ig"]})
        with mock.patch.object(Tdox, "instagram_lookup",
                               new=fake_instagram):
            hits = await Tdox.hub_social_lookup(None, [parent], FakeStream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].scope, "handle")
        self.assertEqual(hits[0].confidence, 70)

    async def test_module_error_falls_back_to_a_link_hit(self):
        async def boom(session, username, stream, limiter=None):
            raise RuntimeError("boom")

        parent = Tdox.Hit("guns.lol", "profile:social", "Alice",
                          confidence=86,
                          extra={"links": ["https://t.me/alice_tg"]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "telegram_full", new=boom):
            hits = await Tdox.hub_social_lookup(None, [parent], stream)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "hub-link")
        self.assertEqual(hits[0].title, "telegram: alice_tg")
        self.assertEqual(stream.hits, hits)

    async def test_bluesky_full_handle_is_a_link_and_short_handle_checked(self):
        calls = []

        async def fake_bluesky(session, username, stream, limiter=None):
            calls.append(username)
            return [Tdox.Hit("bluesky", "profile:social",
                             username + ".bsky.social")]

        parent = Tdox.Hit("guns.lol", "profile:social", "Alice",
                          confidence=86,
                          extra={"links": [
                              "https://bsky.app/profile/alice.bsky.social",
                              "https://bsky.app/profile/alice"]})
        with mock.patch.object(Tdox, "bluesky", new=fake_bluesky):
            hits = await Tdox.hub_social_lookup(None, [parent],
                                                FakeStream())
        self.assertEqual(calls, ["alice"])
        self.assertEqual([hit.source for hit in hits],
                         ["hub-link", "bluesky"])
        self.assertEqual(hits[0].extra["name"], "alice.bsky.social")

    async def test_bio_link_lookup_checks_hub_socials(self):
        body = guns_body([
            {"social": "tg", "value": "alice_tg"},
            {"social": "ig", "value": "alice_ig"},
        ])

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "text/html")

        async def fake_telegram(session, username, stream, limiter=None):
            hit = Tdox.Hit("telegram", "profile:chat", "Alice TG",
                           confidence=92,
                           extra={"username": username,
                                  "links": ["https://t.me/" + username]})
            await stream.emit(hit)
            return [hit]

        async def fake_instagram(session, username, stream, limiter=None):
            return []

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "instagram_lookup",
                                  new=fake_instagram), \
                mock.patch.object(Tdox, "telegram_full",
                                  new=fake_telegram):
            hits = await Tdox.bio_link_lookup(
                None, "https://guns.lol/alice", stream)
        self.assertEqual([hit.source for hit in hits],
                         ["guns.lol", "telegram", "hub-link"])
        self.assertEqual(hits[0].extra["links"], [
            "https://t.me/alice_tg", "https://instagram.com/alice_ig"])
        self.assertEqual(hits[1].scope, "handle")
        self.assertEqual(hits[2].title, "instagram: alice_ig")
        self.assertEqual(hits[2].scope, "handle")
        self.assertEqual([hit.source for hit in stream.hits],
                         ["guns.lol", "telegram", "hub-link"])

    async def test_bio_link_lookup_does_not_recurse_hub_socials(self):
        body = guns_body([{"social": "ig", "value": "alice_ig"}])

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "text/html")

        lookup = mock.AsyncMock(return_value=[])
        token = Tdox._HUB_SOCIAL_ACTIVE.set(True)
        try:
            with mock.patch.object(Tdox, "fetch_page",
                                   side_effect=fake_fetch), \
                    mock.patch.object(Tdox, "hub_social_lookup", new=lookup):
                hits = await Tdox.bio_link_lookup(
                    None, "https://guns.lol/alice", FakeStream())
        finally:
            Tdox._HUB_SOCIAL_ACTIVE.reset(token)
        self.assertEqual(lookup.await_count, 0)
        self.assertEqual([hit.source for hit in hits], ["guns.lol"])

    async def test_follow_bio_links_upgrades_hub_children_only_when_strong(self):
        async def fake_lookup(session, link, stream, limiter=None):
            return [
                Tdox.Hit("guns.lol", "profile:social", "Alice",
                         confidence=86),
                Tdox.Hit("hub-link", "social", "instagram: alice_ig",
                         confidence=70, scope="handle",
                         extra={"weak_link": True,
                                "links": ["https://instagram.com/alice_ig"]}),
            ]

        strong = Tdox.Hit("github", "profile:code", "alice", confidence=95,
                          extra={"links": ["https://guns.lol/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_lookup):
            hits = await Tdox.follow_bio_links(
                None, [strong], Tdox.Stream(), target=UID,
                target_type="discord_id")
        self.assertEqual([hit.scope for hit in hits], ["linked", "linked"])
        weak = Tdox.Hit("github", "profile:code", "alice", confidence=60,
                        extra={"links": ["https://guns.lol/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_lookup):
            hits = await Tdox.follow_bio_links(
                None, [weak], Tdox.Stream(), target=UID,
                target_type="discord_id")
        self.assertEqual([hit.scope for hit in hits], ["handle", "handle"])


class DiscordTrustTests(unittest.IsolatedAsyncioTestCase):

    def test_tag_connection_results_verified_and_unverified(self):
        verified = Tdox.Hit("github", "enriched", "alice")
        unverified = Tdox.Hit("steam-pivot", "profile:gaming", "boris",
                              scope="linked")
        got = Tdox._tag_connection_results(
            [verified, None, "bad"], "github", "alice", True)
        self.assertEqual(got, [verified])
        self.assertEqual(verified.scope, "linked")
        self.assertEqual(verified.via, "discord connection github: alice")
        got = Tdox._tag_connection_results(
            [unverified], "steam", "boris", False)
        self.assertEqual(got, [unverified])
        self.assertEqual(unverified.scope, "handle")
        self.assertTrue(unverified.extra["weak_link"])
        self.assertEqual(unverified.via, "discord connection steam: boris")
        self.assertEqual(Tdox._tag_connection_results(None, "x", "y", True),
                         [])

    async def test_profile_full_scopes_verified_and_unverified_links(self):
        payload = {
            "user": {"id": UID, "username": "milkyway_hood",
                     "global_name": "Milky", "avatar": "hash"},
            "user_profile": {"bio": "hi", "pronouns": ""},
            "badges": [], "mutual_guilds": [],
            "connected_accounts": [
                {"type": "github", "name": "alice", "id": "42",
                 "verified": True},
                {"type": "steam", "name": "boris", "id": STEAM_A,
                 "verified": False},
            ],
        }
        session = FakeSession(FakeResp(200, payload))
        stream = FakeStream()
        state = {}

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            if ctype == "github":
                return [Tdox.Hit("github", "enriched", name, confidence=95)]
            return [Tdox.Hit("steam-pivot", "profile:gaming", name,
                             confidence=92, scope="linked")]

        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup):
            hits = await Tdox.discord_profile_full(
                session, UID, stream, state)
        by_source = {}
        for hit in hits:
            by_source.setdefault(hit.source, []).append(hit)
        self.assertEqual(by_source["discord-profile"][0].scope, "target")
        github_conn, steam_conn = by_source["discord-connection"]
        self.assertEqual(github_conn.scope, "linked")
        self.assertFalse(github_conn.extra["weak_link"])
        self.assertEqual(steam_conn.scope, "handle")
        self.assertTrue(steam_conn.extra["weak_link"])
        self.assertEqual(by_source["github"][0].scope, "linked")
        self.assertEqual(by_source["github"][0].via,
                         "discord connection github: alice")
        self.assertEqual(by_source["steam-pivot"][0].scope, "handle")
        self.assertTrue(by_source["steam-pivot"][0].extra["weak_link"])

    async def test_public_lookup_and_connections_scopes(self):
        async def fake_json(session, url):
            return {"data": {"id": UID, "username": "milkyway_hood",
                             "global_name": "Milky"}}

        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            _user, hits = await Tdox.discord_public_lookup(
                None, UID, FakeStream())
        self.assertEqual(hits[0].scope, "target")

        rows = [
            {"type": "github", "name": "alice", "id": "1",
             "verified": True},
            {"type": "steam", "name": "boris", "id": STEAM_A,
             "verified": "false"},
        ]
        session = FakeSession(FakeResp(200, {"data": rows}))
        connections, hits = await Tdox.discord_public_connections(
            session, UID, FakeStream())
        self.assertEqual(len(connections), 2)
        self.assertEqual([hit.scope for hit in hits], ["linked", "handle"])
        self.assertFalse(hits[0].extra["weak_link"])
        self.assertTrue(hits[1].extra["weak_link"])

    async def test_id_full_tags_public_connection_results(self):
        conn_hits = [Tdox.Hit("discord-connection", "connection",
                              "github: alice"),
                     Tdox.Hit("discord-connection", "connection",
                              "steam: boris")]
        connections = [
            {"type": "github", "name": "alice", "id": "42",
             "verified": True},
            {"type": "steam", "name": "boris", "id": STEAM_A,
             "verified": False},
        ]

        async def fake_profile(sess, user_id, stream_arg, state=None):
            return []

        async def fake_public_lookup(sess, user_id, stream_arg):
            return {"id": user_id, "username": "milkyway_hood"}, []

        async def fake_public_connections(sess, user_id, stream_arg):
            return connections, conn_hits

        async def fake_lookup(sess, ctype, name, cid, stream_arg):
            if ctype == "github":
                return [Tdox.Hit("github", "enriched", name, confidence=95)]
            return [Tdox.Hit("steam-pivot", "profile:gaming", name,
                             confidence=92)]

        async def fake_risk(*args, **kwargs):
            return []

        with mock.patch.object(Tdox, "discord_profile_full",
                               new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public_lookup), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_public_connections), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_lookup), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk):
            hits = await Tdox.discord_id_full(None, UID, FakeStream())
        github = next(hit for hit in hits if hit.source == "github")
        steam = next(hit for hit in hits if hit.source == "steam-pivot")
        self.assertEqual(github.scope, "linked")
        self.assertEqual(github.via, "discord connection github: alice")
        self.assertEqual(steam.scope, "handle")
        self.assertTrue(steam.extra["weak_link"])
        self.assertEqual(steam.via, "discord connection steam: boris")

    def test_trace_candidates_unverified_connection_ids_are_leads(self):
        unverified = Tdox.Hit(
            "discord-connection", "connection", "steam: boris",
            scope="handle", extra={"type": "steam", "id": STEAM_A,
                                   "weak_link": True})
        verified = Tdox.Hit(
            "discord-connection", "connection", "steam: real",
            scope="linked", extra={"type": "steam", "id": STEAM_B,
                                   "weak_link": False})
        rows = Tdox.trace_candidates([unverified])["steam"]
        self.assertEqual([(row["value"], row["lead"]) for row in rows],
                         [(STEAM_A, True)])
        rows = Tdox.trace_candidates([verified])["steam"]
        self.assertEqual([(row["value"], row["lead"]) for row in rows],
                         [(STEAM_B, False)])


class PivotTrustTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_weak_values_only_from_lead_hits(self):
        weak = Tdox.Hit("web-profile", "profile:social", "boris",
                        detail="mail boris@site.dev", scope="handle",
                        extra={"usernames": ["milkyway_hood"],
                               "links": ["https://guns.lol/boris"]})
        strong = Tdox.Hit("github", "enriched", "alice", confidence=95,
                          detail="mail real@site.dev",
                          extra={"username": "alice"})
        found = Tdox._pivot_weak_values([weak, strong])
        self.assertIn("boris@site.dev", found["email"])
        self.assertIn("milkyway_hood", found["name"])
        self.assertIn("https://guns.lol/boris", found["url"])
        self.assertNotIn("real@site.dev", found.get("email", set()))
        both = Tdox.Hit("github", "enriched", "alice", confidence=90,
                        detail="mail shared@site.dev")
        merged = Tdox._pivot_weak_values([weak, both])
        self.assertNotIn("shared@site.dev", merged.get("email", set()))

    async def test_auto_pivot_blocks_contact_and_ids_from_a_weak_lead(self):
        calls = {"email": [], "steam": [], "name": [], "bio": [],
                 "discord": []}

        async def fake_email(session, email, stream, limiter=None):
            calls["email"].append(email)
            return []

        async def fake_steam(session, steam, stream, limiter=None):
            calls["steam"].append(steam)
            return []

        async def fake_discord(session, user_id, stream):
            calls["discord"].append(user_id)
            return []

        async def fake_name(session, name, stream, limiter=None):
            calls["name"].append(name)
            return [Tdox.Hit("github", "enriched", name, confidence=95,
                             extra={"name": "Boris",
                                    "links": ["https://github.com/" + name]})]

        async def fake_bio(session, url, stream, limiter=None):
            calls["bio"].append(url)
            return [Tdox.Hit("hub-link", "social", "instagram: boris_ig",
                             confidence=70, scope="handle",
                             extra={"weak_link": True,
                                    "links": ["https://instagram.com/boris_ig"],
                                    "usernames": ["boris_ig"]})]

        weak = Tdox.Hit(
            "steam-pivot", "profile:gaming", "boris", confidence=92,
            scope="handle", via=f"discord_id {UID} → username milkyway_hood",
            detail="realname boris  mail boris@site.dev",
            extra={"username": "milkyway_hood",
                   "usernames": ["milkyway_hood"],
                   "emails": ["boris@site.dev"],
                   "steam_id": STEAM_B,
                   "links": ["https://guns.lol/boris",
                             "https://steamcommunity.com/profiles/" + STEAM_A,
                             "https://discord.com/users/" + UID]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "identity_pass_email",
                               new=fake_email), \
                mock.patch.object(Tdox, "steam_full", new=fake_steam), \
                mock.patch.object(Tdox, "discord_id_full",
                                  new=fake_discord), \
                mock.patch.object(Tdox, "identity_pass", new=fake_name), \
                mock.patch.object(Tdox, "bio_link_lookup", new=fake_bio):
            result = await Tdox.auto_pivot(
                None, [weak], stream, cap=10, crawl=0, target=UID,
                target_type="discord_id")
        self.assertEqual(calls["email"], [])
        self.assertEqual(calls["steam"], [])
        self.assertEqual(calls["discord"], [])
        self.assertEqual(calls["name"], ["boris_ig"])
        self.assertNotIn("boris", calls["name"])
        self.assertEqual(calls["bio"], ["https://guns.lol/boris"])
        summary = next(hit for hit in result if hit.source == "auto-pivot")
        self.assertEqual(summary.extra["counts"]["email"], 0)
        self.assertEqual(summary.extra["counts"]["steam"], 0)
        self.assertEqual(summary.extra["counts"]["name"], 1)
        self.assertEqual(summary.extra["counts"]["url"], 1)
        github = next(hit for hit in result if hit.source == "github")
        self.assertEqual(github.scope, "handle")
        self.assertTrue(github.extra["weak_chain"])
        self.assertIn("same handle, not proof", github.detail)
        hub = next(hit for hit in result if hit.source == "hub-link")
        self.assertEqual(hub.scope, "handle")
        self.assertTrue(hub.extra["weak_chain"])
        self.assertIn("same handle, not proof", hub.detail)
        case = Tdox.Case(case_id="t", target=UID, target_type="discord_id",
                         created="", hits=[weak] + result)
        dossier = Tdox.build_identity(case)
        row = next(row for row in dossier["names"]
                   if row["value"] == "Boris")
        self.assertEqual(row["tier"], "handle")
        self.assertTrue(dossier["summary"].startswith(
            "same handle, not proof:"))
        self.assertIn("same handle only, not proof", dossier["verdict"])

    async def test_related_steam_comment_is_not_pivoted(self):
        comment = Tdox.Hit(
            "steam-comment", "connection", "Friend", confidence=72,
            scope="linked", detail="mail friend@site.dev",
            extra={"emails": ["friend@site.dev"],
                   "steam_id": STEAM_B,
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_B]})
        self.assertEqual(Tdox._pivot_buckets([comment])["email"], [])

        async def fail(*args, **kwargs):
            raise AssertionError("a commenter was followed")

        with mock.patch.object(Tdox, "identity_pass_email", new=fail), \
                mock.patch.object(Tdox, "steam_full", new=fail):
            result = await Tdox.auto_pivot(
                None, [comment], FakeStream(), target=UID,
                target_type="discord_id")
        self.assertEqual(result, [])

    async def test_auto_pivot_does_not_repeat_a_connection_lookup(self):
        conn = Tdox.Hit(
            "discord-connection", "connection", "github: alice",
            confidence=95, scope="linked",
            extra={"type": "github", "name": "alice", "id": "42",
                   "verified": True, "weak_link": False,
                   "links": ["https://github.com/alice"]})
        steam = Tdox.Hit(
            "discord-connection", "connection", "steam: Real",
            confidence=95, scope="linked",
            extra={"type": "steam", "name": "Real", "id": STEAM_A,
                   "verified": True, "weak_link": False,
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_A]})
        lookup = mock.AsyncMock(return_value=[])
        with mock.patch.object(Tdox, "identity_pass", new=lookup), \
                mock.patch.object(Tdox, "steam_full", new=lookup):
            result = await Tdox.auto_pivot(
                None, [conn, steam], FakeStream(), target=UID,
                target_type="discord_id")
        self.assertEqual(result, [])
        self.assertEqual(lookup.await_count, 0)

    async def test_auto_pivot_still_follows_email_from_a_strong_hit(self):
        calls = []

        async def fake_email(session, email, stream, limiter=None):
            calls.append(email)
            return [Tdox.Hit("gravatar", "enriched", "Real Name",
                             confidence=90, extra={"name": "Real Name"})]

        async def empty(*args, **kwargs):
            return []

        strong = Tdox.Hit(
            "discord-connection", "connection", "github: alice",
            confidence=95, scope="linked",
            detail="mail real@site.dev",
            extra={"type": "github", "name": "alice", "verified": True})
        with mock.patch.object(Tdox, "identity_pass_email",
                               new=fake_email), \
                mock.patch.object(Tdox, "identity_pass", new=empty), \
                mock.patch.object(Tdox, "dns_full", new=empty), \
                mock.patch.object(Tdox, "security_txt", new=empty):
            hits = await Tdox.auto_pivot(
                None, [strong], FakeStream(), cap=10, target=UID,
                target_type="discord_id")
        self.assertIn("real@site.dev", calls)
        gravatar = next(hit for hit in hits if hit.source == "gravatar")
        self.assertEqual(gravatar.scope, "linked")
        self.assertNotIn("weak_chain", gravatar.extra)
        self.assertNotIn("same handle", gravatar.detail)

    async def test_auto_pivot_crawl_from_weak_lead_keeps_children_leads(self):
        async def fake_bio(session, link, stream, limiter=None):
            return [Tdox.Hit("guns.lol", "profile:social", "Boris",
                             confidence=86),
                    Tdox.Hit("hub-link", "social", "instagram: boris_ig",
                             confidence=70, scope="handle",
                             extra={"weak_link": True})]

        weak = Tdox.Hit("steam-pivot", "profile:gaming", "boris",
                        confidence=92, scope="handle",
                        detail="profile", extra={
                            "links": ["https://guns.lol/boris"]})
        with mock.patch.object(Tdox, "bio_link_lookup", new=fake_bio):
            result = await Tdox.auto_pivot(
                None, [weak], FakeStream(), crawl=1, cap=0, target=UID,
                target_type="discord_id")
        crawled = [hit for hit in result if hit.source != "auto-pivot"]
        self.assertEqual([hit.scope for hit in crawled],
                         ["handle", "handle"])
        self.assertTrue(all(hit.extra.get("weak_chain") for hit in crawled))
        summary = next(hit for hit in result if hit.source == "auto-pivot")
        self.assertIn("crawled 1 link(s)", summary.detail)


class CandidateCompareTests(unittest.TestCase):

    def test_weak_email_and_names_stay_handle_not_linked(self):
        case, dossier = card(
            UID, "discord_id",
            Tdox.Hit("steam-pivot", "profile:gaming", "boris",
                     confidence=92, scope="handle",
                     detail="mail boris@site.dev",
                     via=f"discord_id {UID} → username milkyway_hood",
                     extra={"name": "Boris", "emails": ["boris@site.dev"],
                            "steam_id": STEAM_B}))
        self.assertEqual(dossier["names"][0]["tier"], "handle")
        self.assertEqual(dossier["emails"][0]["tier"], "handle")
        self.assertTrue(dossier["summary"].startswith(
            "same handle, not proof:"))
        self.assertIn("same handle only, not proof", dossier["verdict"])
        self.assertEqual(dossier["candidates"][0]["verdict"],
                         "same handle only")
        self.assertEqual(dossier["candidates"][0]["signals"], [])

    def test_candidate_compared_with_verified_connection_and_name(self):
        profile = Tdox.Hit(
            "discord-lookup", "discord", "milkyway_hood", confidence=90,
            scope="target",
            extra={"id": UID, "username": "milkyway_hood",
                   "global_name": "Milky", "links": []})
        conn = Tdox.Hit(
            "discord-connection", "connection", "steam: Real",
            confidence=95, scope="linked",
            extra={"type": "steam", "name": "Real", "id": STEAM_A,
                   "verified": True, "weak_link": False,
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_A]})
        wrong = Tdox.Hit(
            "steam-pivot", "profile:gaming", "boris", confidence=92,
            scope="handle",
            url="https://steamcommunity.com/profiles/" + STEAM_B,
            via=f"discord_id {UID} → username milkyway_hood",
            extra={"steam_id": STEAM_B, "name": "Boris",
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_B],
                   "usernames": ["milkyway_hood"]})
        possible = Tdox.Hit(
            "github", "enriched", "milkyway_hood", confidence=95,
            scope="handle",
            extra={"name": "Milky",
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_A]})
        case, dossier = card(UID, "discord_id", profile, conn, wrong,
                             possible)
        candidates = {row["source"]: row for row in dossier["candidates"]}
        self.assertEqual(candidates["steam-pivot"]["verdict"],
                         "different account")
        self.assertIn("different Steam account",
                      candidates["steam-pivot"]["conflicts"][0])
        self.assertEqual(candidates["github"]["verdict"], "possible match")
        self.assertIn("same linked profile",
                      candidates["github"]["signals"])
        self.assertIn("same display name", candidates["github"]["signals"])
        self.assertEqual(dossier["candidates"][0]["verdict"],
                         "different account")
        case.dossier = dossier
        buf = __import__("io").StringIO()
        with __import__("contextlib").redirect_stdout(buf):
            Tdox.render_dossier(case)
        text = buf.getvalue()
        self.assertIn("candidate", text)
        self.assertIn("[different account]", text)
        self.assertIn("[possible match]", text)

    def test_candidate_same_handle_only_without_connection(self):
        profile = Tdox.Hit(
            "discord-lookup", "discord", "milkyway_hood", confidence=90,
            scope="target",
            extra={"id": UID, "username": "milkyway_hood",
                   "global_name": "Milky", "links": []})
        candidate = Tdox.Hit(
            "steam-pivot", "profile:gaming", "boris", confidence=92,
            scope="handle", extra={"steam_id": STEAM_B, "name": "Boris",
                                   "links": []})
        _case, dossier = card(UID, "discord_id", profile, candidate)
        row = dossier["candidates"][0]
        self.assertEqual(row["verdict"], "same handle only")
        self.assertEqual(row["signals"], [])
        self.assertEqual(row["conflicts"], [])

    def test_candidate_shared_signals_and_same_steam_account(self):
        profile = Tdox.Hit(
            "discord-profile", "discord", "alice", confidence=95,
            scope="target",
            extra={"username": "alice", "global_name": "Alice",
                   "name": "Alice",                    "avatar_hash": "abc123",
                   "location": "Helsinki",
                   "bio": "hello from helsinki building software tools",
                   "emails": ["alice@site.dev"], "id": UID,
                   "links": ["https://github.com/alice"]})
        conn = Tdox.Hit(
            "discord-connection", "connection", "steam: real",
            confidence=95, scope="linked",
            extra={"type": "steam", "id": STEAM_A, "verified": True,
                   "weak_link": False,
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_A]})
        candidate = Tdox.Hit(
            "github", "enriched", "alice", confidence=95, scope="handle",
            extra={"display_name": "Alice", "name": "Alice",
                   "avatar_hash": "abc123", "location": "Helsinki",
                   "bio": "hello from helsinki building software tools",
                   "emails": ["alice@site.dev"],
                   "links": ["https://github.com/alice"]})
        steam_same = Tdox.Hit(
            "steam-pivot", "profile:gaming", "alice", confidence=92,
            scope="handle",
            extra={"steam_id": STEAM_A,
                   "links": ["https://steamcommunity.com/profiles/"
                             + STEAM_A]})
        _case, dossier = card(UID, "discord_id", profile, conn, candidate,
                              steam_same)
        rows = {row["source"]: row for row in dossier["candidates"]}
        github = rows["github"]
        self.assertEqual(github["verdict"], "possible match")
        for signal in ("same avatar", "same email", "same linked profile",
                       "same display name", "same location", "similar bio"):
            self.assertIn(signal, github["signals"])
        self.assertIn("same Steam account",
                      rows["steam-pivot"]["signals"])
        self.assertEqual(rows["steam-pivot"]["verdict"], "possible match")

    def test_certain_facts_ignore_leads_and_candidate_filter(self):
        weak = Tdox.Hit(
            "steam-pivot", "profile:gaming", "boris", confidence=92,
            scope="handle",
            extra={"name": "Boris", "steam_id": STEAM_B,
                   "global_name": "Boris"})
        case = Tdox.Case(case_id="t", target=UID, target_type="discord_id",
                         created="")
        case.hits = [weak]
        self.assertEqual(Tdox._identity_certain_facts(case)["names"], set())
        self.assertEqual([hit.title for hit in
                          Tdox._candidate_profile_hits(case)], ["boris"])
        linked = Tdox.Hit(
            "discord-connection", "connection", "steam: Real",
            confidence=95, scope="linked",
            extra={"type": "steam", "name": "Real", "id": STEAM_A,
                   "verified": True, "weak_link": False})
        commented = Tdox.Hit("steam-comment", "connection", "Friend",
                             confidence=72, scope="handle",
                             extra={"name": "Friend"})
        leak = Tdox.Hit("hudsonrock", "breach", "boris", confidence=65,
                        scope="handle")
        tech = Tdox.Hit("dns", "domain", "x.test", scope="handle")
        case.hits = [weak, linked, commented, leak, tech]
        facts = Tdox._identity_certain_facts(case)
        self.assertIn("real", facts["names"])
        self.assertIn(STEAM_A, facts["steam"])
        self.assertEqual([hit.title for hit in
                          Tdox._candidate_profile_hits(case)], ["boris"])

    def test_markdown_and_html_include_candidates(self):
        profile = Tdox.Hit(
            "discord-lookup", "discord", "milkyway_hood", confidence=90,
            scope="target",
            extra={"id": UID, "username": "milkyway_hood",
                   "global_name": "Milky", "links": []})
        candidate = Tdox.Hit(
            "steam-pivot", "profile:gaming", "boris", confidence=92,
            scope="handle", extra={"steam_id": STEAM_B, "name": "Boris",
                                   "links": []})
        case, dossier = card(UID, "discord_id", profile, candidate)
        case.dossier = dossier
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "case.md"
            html_path = Path(tmp) / "case.html"
            Tdox.export_markdown(case, None, md_path)
            Tdox.export_html(case, None, html_path)
            md = md_path.read_text(encoding="utf-8")
            page = html_path.read_text(encoding="utf-8")
        self.assertIn("candidate: `steam-pivot`", md)
        self.assertIn("same handle only", md)
        self.assertIn("candidate steam-pivot", page)
        self.assertIn("same handle only", page)


if __name__ == "__main__":
    unittest.main()
