"""Telegram account shape, name hints and public channel search."""

import json
import unittest
from unittest import mock

import Tdox


USER_PAGE = """
<title>Telegram: Contact @alice</title>
<div class="tgme_page_title"><span dir="auto">alice</span></div>
<div class="tgme_page_extra">@alice</div>
<div class="tgme_page_description">i'm using @teleAppUpdates btw</div>
<a class="tgme_page_action">Send Message</a>
"""

NO_BIO_PAGE = """
<title>Telegram: Contact @john_smith</title>
<div class="tgme_page_title">john_smith</div>
<div class="tgme_page_extra">@john_smith</div>
<a class="tgme_page_action">Send Message</a>
"""

BOT_PAGE = """
<title>Telegram: Launch @shopbot</title>
<div class="tgme_page_title">Shop Bot</div>
<div class="tgme_page_extra">12 000 monthly users</div>
<a class="tgme_page_action">Start Bot</a>
"""

LYZEM = """
<li class="search-result">
  <div class="search-result-type-wrapper " title="channel"></div>
  <p class="search-result-title">
    <a href="https://t.me/oneminuteletter">One-minute letter | CT</a>
  </p>
  <p class="search-result-descr"><a href="https://t.me/oneminuteletter">
    For advertising enquiries please contact advertise@cointelegraph.com
  </a></p>
</li>
<li class="search-result">
  <div class="search-result-type-wrapper " title="channel"></div>
  <p class="search-result-title">
    <a href="https://t.me/advertise">Advertise</a>
  </p>
  <p class="search-result-descr"><a href="https://t.me/advertise">
    Crypto ads for every channel
  </a></p>
</li>
"""


class TelegramAccountTests(unittest.TestCase):

    def test_personal_page_is_a_user(self):
        info = Tdox.parse_telegram(USER_PAGE)
        self.assertEqual(info["kind"], "profile")
        self.assertEqual(info["account"], "user")
        self.assertEqual(info["username_line"], "alice")
        self.assertEqual(info["bio"], "i'm using @teleAppUpdates btw")
        self.assertEqual(info["document_title"], "Telegram: Contact @alice")

    def test_bot_page_is_a_bot(self):
        info = Tdox.parse_telegram(BOT_PAGE)
        self.assertEqual(info["kind"], "bot")
        self.assertEqual(info["account"], "bot")

    def test_name_hint_needs_a_separator(self):
        self.assertEqual(Tdox.telegram_name_hint("john_smith", "john_smith"),
                         "John Smith")
        self.assertEqual(Tdox.telegram_name_hint("alice", "alice"), "")
        self.assertEqual(Tdox.telegram_name_hint("Jane Doe", "jane_doe"), "")

    def test_name_hint_rejects_digits(self):
        self.assertEqual(Tdox.telegram_name_hint("", "john_smith99"), "")


class TelegramUserHitTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_offline = Tdox.CFG.offline
        Tdox.CFG.offline = True

    def tearDown(self):
        Tdox.CFG.offline = self.old_offline

    async def _run(self, body, handle="alice"):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            return await Tdox.telegram_full(None, handle, Tdox.Stream())

    async def test_user_account_and_bio_are_named(self):
        hits = await self._run(USER_PAGE)
        profile = hits[0]
        self.assertIn("user account", profile.detail)
        self.assertIn("bio=", profile.detail)
        self.assertEqual(profile.extra["account"], "user")
        self.assertEqual(profile.extra["bio"], "i'm using @teleAppUpdates btw")

    async def test_no_bio_still_lists_the_account(self):
        hits = await self._run(NO_BIO_PAGE, "john_smith")
        self.assertIn("no public bio", hits[0].detail)
        self.assertEqual(hits[0].extra["name_hint"], "John Smith")
        self.assertIn("name hint=John Smith", hits[0].detail)


class LyzemParseTests(unittest.TestCase):

    def test_exact_email_only(self):
        rows = Tdox.parse_lyzem(LYZEM, "advertise@cointelegraph.com")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["handle"], "oneminuteletter")
        self.assertEqual(rows[0]["kind"], "channel")

    def test_phone_needs_the_full_number(self):
        self.assertEqual(Tdox.parse_lyzem(LYZEM, "+358401234567"), [])

    def test_username_must_exist_in_the_text(self):
        self.assertEqual(Tdox.parse_lyzem(LYZEM, "unknownchannel"), [])

    def test_username_must_match_the_link(self):
        rows = Tdox.parse_lyzem(LYZEM, "oneminuteletter")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["handle"], "oneminuteletter")


class TelegramSearchTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_offline = Tdox.CFG.offline
        Tdox.CFG.offline = False

    def tearDown(self):
        Tdox.CFG.offline = self.old_offline

    async def test_email_hit_lists_the_channel(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, LYZEM, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.telegram_search(
                None, "advertise@cointelegraph.com", Tdox.Stream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "telegram-search")
        self.assertEqual(hit.extra["emails"], ["advertise@cointelegraph.com"])
        self.assertEqual(hit.extra["channels"][0]["handle"],
                         "oneminuteletter")
        self.assertIn("@oneminuteletter", hit.detail)

    async def test_offline_does_not_fetch(self):
        Tdox.CFG.offline = True
        with mock.patch.object(Tdox, "fetch_page") as fetch:
            hits = await Tdox.telegram_search(
                None, "a@b.co", Tdox.Stream())
        self.assertEqual(hits, [])
        fetch.assert_not_called()


class TelegramHistoryTests(unittest.IsolatedAsyncioTestCase):

    async def _run(self, body, current):
        async def fake_fetch(session, method, url, **kwargs):
            if "cdx" in url:
                params = kwargs.get("params") or {}
                if params.get("url") == "t.me/demo":
                    body_json = json.dumps([
                        ["timestamp", "original"],
                        ["20200101000000", "https://t.me/demo"]])
                else:
                    body_json = "[]"
                return Tdox.Page(200, body_json, url, "application/json")
            return Tdox.Page(200, body, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            return await Tdox.telegram_archive(
                None, "demo", Tdox.Stream(), None, current)

    async def test_an_old_name_is_reported(self):
        hits = await self._run(
            '<div class="tgme_page_title">Old Name</div>',
            {"title": "New Name", "bio": ""})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "telegram-history")
        self.assertEqual(hits[0].extra["changes"][0]["old"], "Old Name")
        self.assertIn("name then: Old Name", hits[0].detail)

    async def test_no_change_is_silent(self):
        hits = await self._run(
            '<div class="tgme_page_title">Same</div>',
            {"title": "Same", "bio": ""})
        self.assertEqual(hits, [])


class PhoneLookupTests(unittest.IsolatedAsyncioTestCase):

    async def test_phone_lookup_adds_the_telegram_search(self):
        with mock.patch.object(Tdox, "phone_full",
                               new=mock.AsyncMock(return_value=[])) as phone, \
             mock.patch.object(Tdox, "telegram_search",
                               new=mock.AsyncMock(return_value=[])) as search:
            await Tdox.identity_lookup(None, "+14155552671", Tdox.Stream())
        phone.assert_awaited_once()
        search.assert_awaited_once()

    def test_tsearch_tool_exists(self):
        self.assertIn("tsearch", Tdox.TOOLKIT)
        self.assertIn("email", Tdox.TOOLKIT["tsearch"]["kinds"])


if __name__ == "__main__":
    unittest.main()
