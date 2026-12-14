"""Checks that a Discord id also searches the name on other sites."""

import json
import unittest
from unittest import mock

import Tdox


class ConnectionUrlTests(unittest.TestCase):

    def test_handle_services(self):
        self.assertEqual(Tdox.connection_url("github", "alice"),
                         "https://github.com/alice")
        self.assertEqual(Tdox.connection_url("twitter", "@alice"),
                         "https://x.com/alice")
        self.assertEqual(Tdox.connection_url("tiktok", "alice"),
                         "https://tiktok.com/@alice")

    def test_steam_needs_the_numeric_id(self):
        self.assertEqual(
            Tdox.connection_url("steam", "alice", "76561197960287930"),
            "https://steamcommunity.com/profiles/76561197960287930")
        self.assertEqual(Tdox.connection_url("steam", "alice", ""), "")

    def test_unknown_or_unsafe(self):
        self.assertEqual(Tdox.connection_url("unknown", "alice"), "")
        self.assertEqual(Tdox.connection_url("github", "a b"), "")


class DiscordHandleTests(unittest.TestCase):

    def test_profile_and_connections(self):
        hits = [
            Tdox.Hit("discord-profile", "discord", "alice.gg",
                     extra={"username": "alice.gg"}),
            Tdox.Hit("discord-connection", "connection", "github: alice-dev",
                     extra={"type": "github", "name": "alice-dev"}),
            Tdox.Hit("discord-connection", "connection",
                     "steam: 76561197960287930",
                     extra={"type": "steam", "name": "76561197960287930"}),
        ]
        names = Tdox.discord_handles(hits)
        self.assertEqual(names, ["alice.gg", "alice-dev"])

    def test_bad_names_are_dropped(self):
        hits = [Tdox.Hit("discord-profile", "discord", "a b",
                         extra={"username": "a b"})]
        self.assertEqual(Tdox.discord_handles(hits), [])

class DiscordLookupTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_public_lookup_carries_the_name(self):
        payload = {"data": {"id": "302050872383242240",
                            "username": "DISBOARD", "bot": True}}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            user, hits = await Tdox.discord_public_lookup(
                None, "302050872383242240", Tdox.Stream())
        self.assertEqual(user.get("username"), "DISBOARD")
        self.assertEqual(hits[0].extra["usernames"], ["DISBOARD"])


class TraceDiscordTests(unittest.TestCase):

    def test_discord_id_is_a_trace_node(self):
        self.assertIn("discord_id", Tdox.TRACE_NODE_KINDS)

    def test_detects_the_id(self):
        self.assertEqual(
            Tdox.detect_target_type("302050872383242240"), "discord_id")


if __name__ == "__main__":
    unittest.main()
