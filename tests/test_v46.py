"""Checks for the gaming modules, the next-step hints and the updater."""

import json
import unittest
from pathlib import Path
from unittest import mock

import Tdox


KICK = {"slug": "xqc", "followers_count": 1991502, "verified": True,
        "livestream": False, "banner_image": "https://example.org/b.jpg",
        "recent_categories": [{"name": "Just Chatting"}],
        "user": {"username": "xQc",
                 "bio": "THE BEST AT <b>EVERYTHING</b>",
                 "twitter": "xqc", "instagram": "xqcow/",
                 "youtube": "channel/UC123", "discord": "xqcow"}}

MOJANG = {"id": "069a79f444e94726a5befca90e38aaf5", "name": "Notch"}

ROOT = Path(__file__).resolve().parents[1]


class KickTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_fields(self):
        info = Tdox.parse_kick(KICK)
        self.assertEqual(info["username"], "xQc")
        self.assertEqual(info["followers"], 1991502)
        self.assertTrue(info["verified"])
        self.assertFalse(info["live"])
        self.assertEqual(info["categories"], ["Just Chatting"])
        self.assertEqual(info["bio"], "THE BEST AT EVERYTHING")
        self.assertEqual(info["handles"]["twitter"], "xqc")
        self.assertEqual(info["handles"]["instagram"], "xqcow")
        self.assertEqual(info["handles"]["youtube"], "channel/UC123")

    def test_social_links(self):
        links = Tdox.kick_links(Tdox.parse_kick(KICK)["handles"])
        self.assertIn("https://x.com/xqc", links)
        self.assertIn("https://instagram.com/xqcow", links)
        self.assertIn("https://youtube.com/channel/UC123", links)

    def test_empty_payload(self):
        self.assertEqual(Tdox.parse_kick(None)["username"], "")
        self.assertEqual(Tdox.parse_kick({"slug": ""})["username"], "")

    async def test_channel_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(KICK), url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.kick_profile(None, "xqc", Tdox.Stream(), None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "kick")
        self.assertEqual(hits[0].confidence, 92)
        self.assertIn("https://x.com/xqc", hits[0].extra["links"])
        self.assertEqual(hits[0].url, "https://kick.com/xqc")


class MinecraftTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_uuid_is_dashed(self):
        info = Tdox.parse_minecraft(MOJANG)
        self.assertEqual(info["uuid"],
                         "069a79f4-44e9-4726-a5be-fca90e38aaf5")
        self.assertEqual(info["name"], "Notch")
        self.assertIn("namemc.com/profile", info["profile"])
        self.assertIn("crafatar.com/avatars", info["skin"])

    def test_bad_id_is_rejected(self):
        self.assertEqual(
            Tdox.parse_minecraft({"id": "short", "name": "x"})["name"], "")

    async def test_profile_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(MOJANG), url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.minecraft_profile(None, "Notch", Tdox.Stream(),
                                                None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "minecraft")
        self.assertEqual(hits[0].title, "Notch")
        self.assertEqual(hits[0].confidence, 95)


class NextStepTests(unittest.TestCase):

    def test_username_hints(self):
        steps = Tdox.next_steps("pupsa_gaming", "username")
        text = "\n".join(steps)
        self.assertIn("--full", text)
        self.assertIn("--trace --deep", text)
        self.assertIn("https://t.me/pupsa_gaming", text)
        self.assertIn("https://kick.com/pupsa_gaming", text)

    def test_email_hints(self):
        steps = Tdox.next_steps("a@cashnode.dev", "email")
        self.assertTrue(any("--tool leaks" in step for step in steps))

    def test_domain_hints(self):
        steps = Tdox.next_steps("cashnode.dev", "domain")
        self.assertTrue(any("securitytxt" in step for step in steps))

    def test_empty_target(self):
        self.assertEqual(Tdox.next_steps("", "username"), [])

    def test_payload_carries_next_on_no_hits(self):
        case = Tdox.Case(case_id="abc", target="pupsa_gaming",
                         target_type="username", created="2026-01-01")
        payload = Tdox.case_payload(case)
        self.assertTrue(payload["next"])
        case.hits = [Tdox.Hit("x", "y", "z")]
        self.assertNotIn("next", Tdox.case_payload(case))


class UpdaterTests(unittest.TestCase):

    def test_script_is_copyable(self):
        text = (ROOT / "update.sh").read_text(encoding="utf-8")
        self.assertIn(
            "raw.githubusercontent.com/flepo-hack/Dox2live/main/update.sh",
            text)
        self.assertIn("set -eu", text)
        self.assertIn("TDOX_DIR", text)
        self.assertIn("reset --hard FETCH_HEAD", text)

    def test_installer_points_to_main(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("Dox2live", text)

    def test_new_tools(self):
        self.assertIn("kick", Tdox.TOOLKIT)
        self.assertIn("minecraft", Tdox.TOOLKIT)
        self.assertEqual(Tdox.TOOLKIT["minecraft"]["kinds"], ("username",))


if __name__ == "__main__":
    unittest.main()
