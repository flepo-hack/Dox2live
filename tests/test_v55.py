"""Steam, Roblox and the live asyncio.Queue trace chain."""

import json
import os
import unittest
from unittest import mock

import Tdox

STEAM_ID = "76561197960287930"
FRIEND_ID = "76561198000000000"


class SteamParserTests(unittest.TestCase):

    def test_aliases(self):
        rows = [{"newname": "old name", "timechanged": "Aug 13, 2019"},
                {"newname": "", "timechanged": "x"}]
        self.assertEqual(Tdox.parse_steam_aliases(rows),
                         [{"name": "old name", "changed": "Aug 13, 2019"}])

    def test_players(self):
        data = {"response": {"players": [{
            "steamid": FRIEND_ID, "personaname": "Friend",
            "realname": "Friend Name", "profileurl": "https://x",
            "loccountrycode": "FI", "personastate": "1",
            "avatarfull": "https://a"}]}}
        rows = Tdox.parse_steam_players(data)
        self.assertEqual(rows[0]["steam_id"], FRIEND_ID)
        self.assertEqual(rows[0]["realname"], "Friend Name")
        self.assertEqual(rows[0]["country"], "FI")

    def test_target_detection_and_validation(self):
        self.assertEqual(Tdox.detect_target_type(STEAM_ID), "steam")
        self.assertEqual(Tdox.detect_target_type("123456789012345678"),
                         "discord_id")
        self.assertEqual(Tdox.validate_target(STEAM_ID, "steam"), STEAM_ID)
        self.assertEqual(Tdox.validate_target("gabelogannewell", "steam"),
                         "gabelogannewell")
        self.assertEqual(Tdox.validate_target("12345", "roblox"), "12345")

    def test_urls(self):
        self.assertEqual(
            Tdox._steam_from_url("https://steamcommunity.com/profiles/" + STEAM_ID),
            STEAM_ID)
        self.assertEqual(
            Tdox._steam_from_url("https://steamcommunity.com/id/gabelogannewell/"),
            "gabelogannewell")
        self.assertEqual(
            Tdox._roblox_from_url("https://www.roblox.com/users/12345/profile"),
            "12345")
        self.assertEqual(
            Tdox._discord_from_url("https://discord.com/users/123456789012345678"),
            "123456789012345678")


class SteamFullTests(unittest.IsolatedAsyncioTestCase):

    async def test_profile_aliases_and_email(self):
        xml = (
            "<profile><steamID64>" + STEAM_ID + "</steamID64>"
            "<steamID><![CDATA[Rabscuttle]]></steamID>"
            "<realname><![CDATA[Matti Meikalainen]]></realname>"
            "<location><![CDATA[Helsinki, Finland]]></location>"
            "<summary><![CDATA[contact matti@proton.me]]></summary>"
            "</profile>")
        aliases = [{"newname": "older", "timechanged": "Aug 13, 2019"}]

        async def fake_fetch(session, method, url, **kwargs):
            if "ajaxaliases" in url:
                return Tdox.Page(200, json.dumps(aliases), url,
                                 "application/json")
            return Tdox.Page(200, xml, url, "text/xml")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.dict(os.environ, {}, clear=True):
            hits = await Tdox.steam_full(None, STEAM_ID, Tdox.Stream())
        sources = [hit.source for hit in hits]
        self.assertIn("steam-pivot", sources)
        self.assertIn("steam-alias", sources)
        profile = next(hit for hit in hits if hit.source == "steam-pivot")
        self.assertEqual(profile.extra["steam_id"], STEAM_ID)
        self.assertEqual(profile.extra["name"], "Matti Meikalainen")
        self.assertEqual(profile.extra["location"], "Helsinki, Finland")
        self.assertIn("matti@proton.me", profile.extra["emails"])

    async def test_friends_and_friend_email_with_key(self):
        main_xml = ("<profile><steamID64>" + STEAM_ID + "</steamID64>"
                    "<steamID><![CDATA[Main]]></steamID></profile>")
        friend_xml = ("<profile><steamID64>" + FRIEND_ID + "</steamID64>"
                      "<steamID><![CDATA[Friend]]></steamID>"
                      "<summary><![CDATA[mail friend@proton.me]]></summary>"
                      "</profile>")

        async def fake_fetch(session, method, url, **kwargs):
            if "ajaxaliases" in url:
                return Tdox.Page(200, "[]", url, "application/json")
            if FRIEND_ID in url:
                return Tdox.Page(200, friend_xml, url, "text/xml")
            return Tdox.Page(200, main_xml, url, "text/xml")

        async def fake_json(session, url, **kwargs):
            if "GetFriendList" in url:
                return {"friendslist": {"friends": [{"steamid": FRIEND_ID}]}}
            if "GetPlayerSummaries" in url:
                return {"response": {"players": [{
                    "steamid": FRIEND_ID, "personaname": "Friend",
                    "realname": "Friend Name", "profileurl": "https://p",
                    "loccountrycode": "FI"}]}}
            return None

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_json_page", side_effect=fake_json), \
                mock.patch.dict(os.environ, {"STEAM_API_KEY": "test"}):
            hits = await Tdox.steam_full(None, STEAM_ID, Tdox.Stream())
        sources = [hit.source for hit in hits]
        self.assertIn("steam-friend", sources)
        self.assertIn("steam-friend-contact", sources)
        contact = next(hit for hit in hits
                       if hit.source == "steam-friend-contact")
        self.assertIn("friend@proton.me", contact.extra["emails"])


class TraceCandidateTests(unittest.TestCase):

    def test_discord_connection_feeds_steam(self):
        hit = Tdox.Hit("discord-connection", "connection", "steam",
                       extra={"type": "steam", "id": STEAM_ID,
                              "name": "Rabscuttle"})
        found = Tdox.trace_candidates([hit])
        self.assertEqual(found["steam"][0]["value"], STEAM_ID)

    def test_links_feed_steam_roblox_and_discord(self):
        hit = Tdox.Hit("identity", "profile", "alice", extra={"links": [
            "https://steamcommunity.com/profiles/" + STEAM_ID,
            "https://www.roblox.com/users/12345/profile",
            "https://discord.com/users/123456789012345678",
        ]})
        found = Tdox.trace_candidates([hit])
        self.assertEqual(found["steam"][0]["value"], STEAM_ID)
        self.assertEqual(found["roblox"][0]["value"], "12345")
        self.assertEqual(found["discord_id"][0]["value"],
                         "123456789012345678")


class TraceQueueTests(unittest.IsolatedAsyncioTestCase):

    async def test_queue_stops_when_no_new_identifiers(self):
        async def fake_node(session, kind, value, stream, limiter=None,
                            deep=False):
            if kind == "username":
                return [Tdox.Hit("test", "profile", "alice",
                                 extra={"steam_id": STEAM_ID})]
            if kind == "steam":
                return [Tdox.Hit("steam-pivot", "profile:gaming", "Main",
                                 extra={"steam_id": STEAM_ID,
                                        "emails": ["steam@example.com"]})]
            return []

        old = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, deep=False, concurrency=1)
        try:
            with mock.patch.object(Tdox, "trace_node", side_effect=fake_node):
                hits, steps = await Tdox.trace_chain(
                    None, "alice", "username", Tdox.Stream(), depth=3)
        finally:
            Tdox.CFG = old
        kinds = [step["kind"] for step in steps]
        self.assertEqual(kinds[:2], ["username", "steam"])
        self.assertIn("email", kinds)
        # The email also feeds its local part as a username and its domain.
        self.assertIn("username", kinds[2:])
        self.assertIn("domain", kinds[2:])
        self.assertEqual(kinds.count("steam"), 1)
        self.assertTrue(any(hit.source == "steam-pivot" for hit in hits))


class DiscordSteamTests(unittest.IsolatedAsyncioTestCase):

    async def test_discord_steam_connection_is_read_at_once(self):
        hit = Tdox.Hit("steam-pivot", "profile:gaming", "Main",
                       extra={"steam_id": STEAM_ID})

        async def fake_steam(session, target, stream, limiter=None):
            return [hit]

        with mock.patch.object(Tdox, "steam_full", side_effect=fake_steam):
            hits = await Tdox._lookup_connection(
                None, "steam", "Rabscuttle", STEAM_ID, Tdox.Stream())
        self.assertEqual(hits, [hit])


class SteamToolTests(unittest.TestCase):

    def test_tools_accept_the_new_kinds(self):
        self.assertEqual(Tdox.TOOLKIT["steam"]["kinds"],
                         ("username", "steam"))
        self.assertEqual(Tdox.TOOLKIT["roblox"]["kinds"],
                         ("username", "roblox"))
        self.assertIn("steam", Tdox.TRACE_NODE_KINDS)
        self.assertIn("roblox", Tdox.TRACE_NODE_KINDS)


if __name__ == "__main__":
    unittest.main()
