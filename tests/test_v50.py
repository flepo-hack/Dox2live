"""Telegram bio and email are shown, on the hit and in the identity card."""

import unittest
from unittest import mock

import Tdox


class TelegramBioTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_offline = Tdox.CFG.offline
        Tdox.CFG.offline = True

    def tearDown(self):
        Tdox.CFG.offline = self.old_offline

    async def _run(self, body):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            return await Tdox.telegram_full(None, "demo", Tdox.Stream())

    async def test_bio_and_email_are_listed(self):
        body = ('<div class="tgme_page_title">Demo</div>'
                '<div class="tgme_page_extra">2 000 subscribers</div>'
                '<div class="tgme_page_description">'
                'Contact ops@demo.dev for work</div>')
        hits = await self._run(body)
        profile = hits[0]
        self.assertIn("bio=", profile.detail)
        self.assertIn("ops@demo.dev", profile.detail)
        self.assertEqual(profile.extra["emails"], ["ops@demo.dev"])
        bio_hits = [h for h in hits if h.kind == "identity"]
        self.assertEqual(len(bio_hits), 1)
        self.assertEqual(bio_hits[0].source, "telegram")
        self.assertEqual(bio_hits[0].extra["bio"],
                         "Contact ops@demo.dev for work")

    async def test_missing_bio_is_said_plainly(self):
        hits = await self._run('<div class="tgme_page_title">Demo</div>')
        self.assertIn("no public bio", hits[0].detail)
        self.assertEqual([h for h in hits if h.kind == "identity"], [])


class IdentityBioTests(unittest.TestCase):

    def test_bio_becomes_a_row_with_its_source(self):
        case = Tdox.Case(case_id="t", target="cashnode",
                         target_type="username", created="")
        case.hits = [Tdox.Hit(
            "telegram", "profile:chat", "Cash Node",
            extra={"bio": "Crypto research. ops@cashnode.dev",
                   "name": "Cash Node"})]
        dossier = Tdox.build_identity(case)
        self.assertEqual(len(dossier["bios"]), 1)
        self.assertIn("telegram", dossier["bios"][0]["sources"])
        self.assertIn("telegram", dossier["sources"])
        emails = [row["value"] for row in dossier["emails"]]
        self.assertIn("ops@cashnode.dev", emails)

    def test_short_placeholder_is_not_a_bio(self):
        hit = Tdox.Hit("github", "profile", "x", extra={"bio": "same"})
        self.assertEqual(Tdox._identity_bio(hit), "")

    def test_feed_text_is_not_a_bio(self):
        hit = Tdox.Hit("telegram-posts", "feed", "@demo",
                       extra={"feed_text": "a post, not a bio"})
        self.assertEqual(Tdox._identity_bio(hit), "")

    def test_snapchat_tagline_is_not_a_bio(self):
        hit = Tdox.Hit("snapchat", "profile:social", "x",
                       extra={"bio": "Evil pH is on Snapchat!"})
        self.assertEqual(Tdox._identity_bio(hit), "")

    def test_site_meta_line_is_not_a_bio(self):
        hit = Tdox.Hit("kick", "profile:video", "x",
                       extra={"bio": "Watch x live on KICK, plus VODs."})
        self.assertEqual(Tdox._identity_bio(hit), "")

    def test_server_location_is_not_a_person_location(self):
        case = Tdox.Case(case_id="t", target="demo",
                         target_type="username", created="")
        case.hits = [Tdox.Hit("ipwhois", "ip", "142.251.16.27",
                              extra={"city": "San Jose",
                                     "country": "United States"})]
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"], [])

    def test_bare_number_in_a_record_is_not_a_phone(self):
        hit = Tdox.Hit("hudsonrock", "infostealer", "x",
                       detail="id 1010019045")
        self.assertEqual(Tdox._identity_phones(hit), [])


if __name__ == "__main__":
    unittest.main()
