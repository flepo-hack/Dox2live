"""Checks for v41: truth pass, weak markers, TikTok, DMARC and doctor."""

import unittest
from pathlib import Path

import Tdox

ROOT = Path(__file__).resolve().parent.parent


class DiscordTruthTests(unittest.IsolatedAsyncioTestCase):

    async def test_missing_profile_has_no_risk_hits(self):
        hits = await Tdox.discord_risk_pass(
            None, "123456789012345678", {}, [], None, Tdox.Stream())
        self.assertEqual(hits, [])

    async def test_real_profile_still_scores(self):
        hits = await Tdox.discord_risk_pass(
            None, "123456789012345678",
            {"username": "alice", "bot": True}, [], None, Tdox.Stream())
        self.assertTrue(any(hit.kind == "risk" for hit in hits))


class ShortMarkerTests(unittest.TestCase):

    def test_short_marker_needs_the_handle(self):
        site = {"e_code": 200, "e_string": '"id":', "m_code": 404,
                "m_string": "Not Found"}
        page = Tdox.Page(200, '{"id": 5}', "", "application/json")
        found, reason, _confidence = Tdox.wmn_verdict(page, site, "alice")
        self.assertFalse(found)
        self.assertEqual(reason, "wmn-weak-marker")

    def test_short_marker_with_echo_is_weak_hit(self):
        site = {"e_code": 200, "e_string": '"id":', "m_code": 404,
                "m_string": "Not Found"}
        page = Tdox.Page(200, '{"id": 5, "name": "alice"}', "",
                         "application/json")
        found, reason, confidence = Tdox.wmn_verdict(page, site, "alice")
        self.assertTrue(found)
        self.assertEqual(reason, "wmn-weak-marker")
        self.assertEqual(confidence, 45)


class DmarcTests(unittest.TestCase):

    def test_parse_dmarc(self):
        row = Tdox.parse_dmarc("v=DMARC1; p=reject; rua=mailto:x@y; sp=none")
        self.assertEqual(row["p"], "reject")
        self.assertEqual(row["sp"], "none")
        self.assertIn("rua", row)

    def test_parse_dmarc_empty(self):
        self.assertEqual(Tdox.parse_dmarc(""), {})


class ToolTests(unittest.TestCase):

    def test_tiktok_and_dmarc_registered(self):
        self.assertIn("tiktok", Tdox.TOOLKIT)
        self.assertIn("dmarc", Tdox.TOOLKIT)
        self.assertIn("username", Tdox.TOOLKIT["tiktok"]["kinds"])
        self.assertIn("domain", Tdox.TOOLKIT["dmarc"]["kinds"])

    def test_tiktok_is_in_the_bundle(self):
        names = {site["name"] for site in Tdox.BUNDLED}
        self.assertIn("tiktok", names)

    def test_doctor_flag(self):
        cfg = Tdox.parse_args(["--doctor"])
        self.assertTrue(cfg.doctor)

    def test_doctor_is_not_default(self):
        cfg = Tdox.parse_args(["alice"])
        self.assertFalse(cfg.doctor)


class VersionTests(unittest.TestCase):

    def test_version(self):
        self.assertEqual(Tdox.VERSION, "44.0")

    def test_readme_matches(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("TDOX 44.0", text)


if __name__ == "__main__":
    unittest.main()
