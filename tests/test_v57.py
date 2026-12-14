"""The identity card keeps the target and the bystanders apart."""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import Tdox

STEAM_ID = "76561197972495328"


class CardAttributionTests(unittest.TestCase):

    def test_commenter_group_and_friend_stay_off_the_card(self):
        case = Tdox.Case(case_id="t", target=STEAM_ID, target_type="steam",
                         created="")
        case.hits = [
            Tdox.Hit("steam-pivot", "profile:gaming", "Spitko", confidence=92,
                     extra={"name": "Samuel Pitko", "location": "Estonia",
                            "emails": ["samuel@proton.me"]}),
            Tdox.Hit("steam-comment", "connection", "Chris Bailey",
                     extra={"person": "Chris Bailey",
                            "emails": ["chris@select.co"]}),
            Tdox.Hit("steam-group", "affiliation", "Valve",
                     extra={"group": "Valve"}),
            Tdox.Hit("steam-friend", "connection", "Bob",
                     extra={"person": "Bob Friend", "name": "Bob Friend"}),
            Tdox.Hit("steam-friend-contact", "contact", "carol",
                     extra={"emails": ["carol@example.dev"],
                            "related": True}),
            Tdox.Hit("roblox-group", "affiliation", "Builders",
                     extra={"group": "Builders"}),
        ]
        card = Tdox.build_identity(case)
        self.assertEqual([row["value"] for row in card["names"]],
                         ["Samuel Pitko"])
        self.assertEqual([row["value"] for row in card["locations"]],
                         ["Estonia"])
        self.assertEqual([row["value"] for row in card["emails"]],
                         ["samuel@proton.me"])

    def test_server_location_and_abuse_address_stay_off(self):
        case = Tdox.Case(case_id="t", target="alice", target_type="username",
                         created="")
        case.hits = [Tdox.Hit("rdap-ip", "network", "203.0.113.0/24",
                              confidence=80,
                              extra={"location": "Amsterdam",
                                     "emails": ["abuse@cloudflare.com"]})]
        card = Tdox.build_identity(case)
        self.assertEqual(card["names"], [])
        self.assertEqual(card["locations"], [])
        self.assertEqual(card["emails"], [])

    def test_handle_prefix_is_not_part_of_a_name(self):
        self.assertEqual(Tdox._identity_clean("@spitko"), "spitko")
        self.assertEqual(Tdox._identity_clean("  Samuel  Pitko "),
                         "Samuel Pitko")

    def test_role_address_is_skipped_but_a_person_is_kept(self):
        hit = Tdox.Hit("github", "enriched", "alice", confidence=95,
                       extra={"emails": ["abuse@cloudflare.com",
                                         "jane@example.dev"]})
        self.assertEqual(Tdox._identity_emails(hit), ["jane@example.dev"])

    def test_three_firm_names_lower_the_score(self):
        case = Tdox.Case(case_id="t", target="alice", target_type="username",
                         created="")
        case.hits = [
            Tdox.Hit("github", "profile", "alice", confidence=95,
                     extra={"name": "Alice One", "email": "alice@x.dev",
                            "bio": "writes code", "phone": "+358401234567"}),
            Tdox.Hit("keybase", "proof", "alice", confidence=95,
                     extra={"full_name": "Alice Two",
                            "links": ["https://alice.example"]}),
            Tdox.Hit("gitlab", "profile", "alice", confidence=95,
                     extra={"name": "Alice Three"}),
        ]
        card = Tdox.build_identity(case)
        self.assertEqual(len(card["names"]), 3)
        self.assertLessEqual(card["confidence"], 80)

    def test_one_person_keeps_a_high_score(self):
        case = Tdox.Case(case_id="t", target="alice", target_type="username",
                         created="")
        case.hits = [
            Tdox.Hit("github", "profile", "alice", confidence=95,
                     extra={"name": "Alice Liddell",
                            "email": "alice@x.dev", "bio": "writes code",
                            "links": ["https://alice.example"]}),
            Tdox.Hit("keybase", "proof", "alice", confidence=95,
                     extra={"full_name": "Alice Liddell",
                            "location": "Oxford"}),
        ]
        card = Tdox.build_identity(case)
        self.assertGreater(card["confidence"], 80)


class TraceGuardTests(unittest.TestCase):

    def test_commenter_and_old_alias_are_not_scanned(self):
        hits = [
            Tdox.Hit("steam-comment", "connection", "someone",
                     extra={"person": "Chris Bailey", "usernames": ["chris"]}),
            Tdox.Hit("steam-alias", "identity", "Spitko",
                     extra={"usernames": ["chris", "ChrisK"]}),
            Tdox.Hit("steam-friend", "connection", "friend",
                     extra={"usernames": ["bob"]}),
        ]
        found = Tdox.trace_candidates(hits, target=STEAM_ID)
        self.assertEqual(found["username"], [])


class RobloxTests(unittest.IsolatedAsyncioTestCase):

    def test_groups_parse_puts_the_owner_first(self):
        rows = Tdox.parse_roblox_groups({"data": [
            {"group": {"id": 2, "name": "Builders", "memberCount": 900},
             "role": {"name": "Member", "rank": 1}},
            {"group": {"id": 1, "name": "Studio", "memberCount": 10},
             "role": {"name": "Owner", "rank": 255}},
            {"group": {"name": ""}, "role": {"name": "Guest", "rank": 0}},
        ]})
        self.assertEqual([row["name"] for row in rows], ["Studio", "Builders"])
        self.assertTrue(rows[0]["owner"])
        self.assertEqual(rows[0]["url"], "https://www.roblox.com/groups/1")

    async def test_profile_adds_display_name_bio_and_groups(self):
        user = ('{"name": "Roblox", "displayName": "Roblox", '
                '"description": "powering imagination", '
                '"created": "2006-02-27T21:06:40.3Z"}')
        groups = ('{"data": [{"group": {"id": 7, "name": "Builders", '
                  '"memberCount": 42}, "role": {"name": "Member", '
                  '"rank": 1}}]}')

        async def fake_fetch(session, method, url, **kwargs):
            body = groups if "groups.roblox.com" in url else user
            return Tdox.Page(200, body, url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.roblox_lookup(None, "1", Tdox.Stream())
        sources = [hit.source for hit in hits]
        self.assertIn("roblox-pivot", sources)
        self.assertIn("roblox-group", sources)
        profile = next(hit for hit in hits if hit.source == "roblox-pivot")
        self.assertEqual(profile.extra["name"], "Roblox")
        self.assertEqual(profile.extra["bio"], "powering imagination")
        case = Tdox.Case(case_id="t", target="1", target_type="roblox",
                         created="")
        case.hits = hits
        card = Tdox.build_identity(case)
        self.assertEqual([row["value"] for row in card["names"]], ["Roblox"])
        self.assertIn("powering imagination",
                      [row["value"] for row in card["bios"]])


class DossierTests(unittest.IsolatedAsyncioTestCase):

    def test_every_target_type_is_accepted(self):
        for target_type in ("username", "email", "phone", "ip", "domain",
                            "url", "discord_id", "steam", "roblox", "wallet"):
            self.assertIn(target_type, Tdox.DOSSIER_TYPES)

    async def test_steam_dossier_uses_the_steam_module(self):
        hit = Tdox.Hit("steam-pivot", "profile:gaming", "Spitko",
                       extra={"steam_id": STEAM_ID})

        async def fake_steam(session, target, stream, limiter=None):
            return [hit]

        with mock.patch.object(Tdox, "steam_full", side_effect=fake_steam):
            hits = await Tdox.dossier_lookup(None, STEAM_ID, "steam",
                                             Tdox.Stream())
        self.assertEqual(hits, [hit])


if __name__ == "__main__":
    unittest.main()
