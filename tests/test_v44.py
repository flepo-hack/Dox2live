"""Checks for the trace chain, the Telegram parser and the deep scan."""

import json
import unittest
from unittest import mock

import Tdox


TG_PAGE = """
<div class="tgme_page_photo">
  <img class="tgme_page_photo_image" src="https://cdn4.telesco.pe/file/x.jpg">
</div>
<div class="tgme_page_title"><span dir="auto">Cash Node ✔</span></div>
<div class="tgme_page_extra">12 345 subscribers</div>
<div class="tgme_page_description" dir="auto">Open source tooling.<br/>
Contact ops@cashnode.dev or @cashnodehelp<br/>https://cashnode.dev</div>
<a class="tgme_action_button_new shine" href="tg://resolve?domain=cashnode">
  View in Telegram</a>
<a class="tgme_page_context_link" href="/s/cashnode">Preview channel</a>
"""


class TelegramParseTests(unittest.TestCase):

    def test_channel_fields(self):
        info = Tdox.parse_telegram(TG_PAGE)
        self.assertEqual(info["title"], "Cash Node")
        self.assertEqual(info["kind"], "channel")
        self.assertEqual(info["subscribers"], 12345)
        self.assertEqual(info["photo"], "https://cdn4.telesco.pe/file/x.jpg")
        self.assertEqual(info["action"], "View in Telegram")
        self.assertEqual(info["context"], "https://t.me/s/cashnode")
        self.assertIn("ops@cashnode.dev", info["emails"])
        self.assertIn("https://cashnode.dev", info["links"])
        self.assertEqual(info["handles"], ["cashnodehelp"])

    def test_group_and_subscribers(self):
        page = ('<div class="tgme_page_title">Room</div>'
                '<div class="tgme_page_extra">456 members, 12 online</div>')
        info = Tdox.parse_telegram(page)
        self.assertEqual(info["kind"], "group")
        self.assertEqual(info["members"], 456)

    def test_boilerplate_bio_is_dropped(self):
        page = ('<div class="tgme_page_title">Alice</div>'
                '<div class="tgme_page_description">If you have Telegram, '
                'you can contact @alice right away.</div>')
        info = Tdox.parse_telegram(page)
        self.assertEqual(info["bio"], "")

    def test_empty_page(self):
        info = Tdox.parse_telegram("")
        self.assertEqual(info["title"], "")
        self.assertEqual(info["kind"], "")

    def test_mailto_link_is_an_email(self):
        page = ('<div class="tgme_page_title">Ops</div>'
                '<div class="tgme_page_description">Write to us</div>'
                '<a href="mailto:ops@cashnode.dev">Email</a>')
        info = Tdox.parse_telegram(page)
        self.assertEqual(info["emails"], ["ops@cashnode.dev"])

    def test_og_description_fallback(self):
        page = ('<div class="tgme_page_title">Ops</div>'
                '<meta property="og:description" '
                'content="Contact ops@cashnode.dev">')
        info = Tdox.parse_telegram(page)
        self.assertEqual(info["bio"], "Contact ops@cashnode.dev")
        self.assertEqual(info["emails"], ["ops@cashnode.dev"])


class TelegramFeedTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, deep=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_older_pages_add_emails(self):
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            if "before=" in url:
                body = ('<div class="tgme_channel"></div>'
                        '<div class="tgme_widget_message_text">old contact '
                        'old@demo.dev</div>'
                        '<div data-post="demo/90"></div>')
            else:
                body = ('<div class="tgme_channel"></div>'
                        '<div class="tgme_widget_message_text">new contact '
                        'new@demo.dev</div>'
                        '<div data-post="demo/100"></div>'
                        '<div data-post="demo/99"></div>')
            return Tdox.Page(200, body, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.telegram_posts(
                None, "demo", Tdox.Stream(), None, pages=2)
        self.assertEqual(len(hits), 1)
        extra = hits[0].extra
        self.assertEqual(extra["post_emails"], ["new@demo.dev", "old@demo.dev"])
        self.assertEqual(extra["feed_pages"], 2)
        self.assertEqual(extra["feed_posts"], 3)
        self.assertIn("before=99", calls[1])

    async def test_free_mail_has_no_mail_ip(self):
        hits = await Tdox.mail_exchanger_ips(None, "a@gmail.com", Tdox.Stream())
        self.assertEqual(hits, [])

    async def test_archived_page_keeps_an_old_email(self):
        async def fake_fetch(session, method, url, **kwargs):
            if "cdx" in url:
                params = kwargs.get("params") or {}
                if params.get("url") == "t.me/demo":
                    body = json.dumps([["timestamp", "original"],
                                       ["20200101000000", "https://t.me/demo"]])
                else:
                    body = "[]"
                return Tdox.Page(200, body, url, "application/json")
            return Tdox.Page(
                200,
                '<div class="tgme_page_title">Demo</div>'
                '<div class="tgme_page_description">Contact '
                'old@demo.dev</div>',
                url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.telegram_archive(
                None, "demo", Tdox.Stream(), None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "telegram-archive")
        self.assertEqual(hits[0].extra["emails"], ["old@demo.dev"])
        self.assertEqual(hits[0].extra["snapshot"], "2020-01-01")
        self.assertIn("web.archive.org", hits[0].url)


class TraceCandidateTests(unittest.TestCase):

    def test_telegram_leads_and_target_are_not_followed(self):
        hit = Tdox.Hit("telegram", "profile:chat", "Cash Node",
                       extra={"bio": "ops@cashnode.dev @cashnodehelp",
                              "emails": ["ops@cashnode.dev"],
                              "links": ["https://cashnode.dev/contact",
                                        "https://github.com/cashnode"],
                              "handles": ["cashnodehelp"],
                              "username": "cashnode"})
        found = Tdox.trace_candidates([hit], target="cashnode")
        self.assertEqual(found["email"][0]["value"], "ops@cashnode.dev")
        self.assertEqual(found["email"][0]["via"], "telegram")
        domains = [row["value"] for row in found["domain"]]
        self.assertIn("cashnode.dev", domains)
        self.assertIn("cashnodehelp",
                      [row["value"] for row in found["username"]])
        self.assertEqual([row["value"] for row in found["username"]],
                         ["cashnodehelp"])
        self.assertTrue(any(row["value"].endswith("/contact")
                            for row in found["url"]))

    def test_dns_a_record_becomes_an_ip_hop(self):
        hit = Tdox.Hit("dns", "domain", "cashnode.dev",
                       extra={"A": ["93.184.216.34"]})
        found = Tdox.trace_candidates([hit], target="cashnode")
        self.assertEqual(found["ip"][0]["value"], "93.184.216.34")
        self.assertFalse(found["ip"][0]["lead"])

    def test_free_mail_domain_is_not_scanned(self):
        hit = Tdox.Hit("github-email", "identity", "alice@gmail.com",
                       extra={"email": "alice@gmail.com",
                              "usernames": ["alice-dev"]})
        found = Tdox.trace_candidates([hit], target="")
        self.assertEqual(found["domain"], [])
        self.assertEqual(found["email"][0]["value"], "alice@gmail.com")
        self.assertEqual(found["username"][0]["value"], "alice-dev")

    def test_private_ip_is_skipped(self):
        hit = Tdox.Hit("web", "url", "note", detail="server 10.0.0.5")
        found = Tdox.trace_candidates([hit], target="")
        self.assertEqual(found["ip"], [])

    def test_target_email_domain_is_followed(self):
        found = Tdox.trace_candidates([], target="alice@cashnode.dev")
        self.assertEqual(found["domain"][0]["value"], "cashnode.dev")
        self.assertEqual(found["domain"][0]["via"], "email")

    def test_target_url_domain_is_followed(self):
        found = Tdox.trace_candidates([], target="https://cashnode.dev/about")
        self.assertEqual(found["domain"][0]["value"], "cashnode.dev")

    def test_weak_profile_link_is_marked_lead(self):
        hit = Tdox.Hit("bluesky", "profile:social", "alice.bsky.social",
                       detail="bio=https://alice.example", confidence=90,
                       extra={"bio": "https://alice.example"})
        found = Tdox.trace_candidates([hit], target="alice")
        self.assertEqual(found["domain"][0]["value"], "alice.example")
        self.assertTrue(found["domain"][0]["lead"])

    def test_strong_profile_link_is_not_a_lead(self):
        hit = Tdox.Hit("github", "enriched", "alice",
                       detail="blog=https://alice.example", confidence=95,
                       extra={"blog": "https://alice.example"})
        found = Tdox.trace_candidates([hit], target="alice")
        self.assertEqual(found["domain"][0]["value"], "alice.example")
        self.assertFalse(found["domain"][0]["lead"])


class TracePathTests(unittest.TestCase):

    def test_chain_is_read_root_first(self):
        steps = [
            {"depth": 1, "kind": "username", "value": "cashnode",
             "parent": None, "children": [{"at": 1}], "hits": [],
             "total_hits": 1},
            {"depth": 2, "kind": "email", "value": "ops@cashnode.dev",
             "parent": 0, "children": [{"at": 2}], "hits": [],
             "total_hits": 1},
            {"depth": 3, "kind": "ip", "value": "93.184.216.34",
             "parent": 1, "children": [], "hits": [], "total_hits": 1},
        ]
        paths = Tdox.trace_paths(steps)
        self.assertEqual(
            paths[0],
            "username cashnode → email ops@cashnode.dev → "
            "ip 93.184.216.34")

    def test_empty_steps(self):
        self.assertEqual(Tdox.trace_paths([]), [])
        self.assertEqual(Tdox.trace_paths([{"kind": "username",
                                            "value": "a", "parent": None,
                                            "children": []}]), [])


class TraceConfigTests(unittest.TestCase):

    def test_deep_uses_depth_three(self):
        cfg = Tdox.parse_args(["alice", "--trace", "--deep"])
        self.assertTrue(cfg.trace)
        self.assertTrue(cfg.deep)
        self.assertEqual(cfg.depth, 3)

    def test_explicit_depth_wins(self):
        cfg = Tdox.parse_args(["alice", "--trace", "--deep", "--depth", "4"])
        self.assertEqual(cfg.depth, 4)

    def test_trace_and_tool_do_not_mix(self):
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--trace", "--tool", "github"])

    def test_depth_range(self):
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--trace", "--depth", "9"])


class ToolkitTests(unittest.TestCase):

    def test_new_modules(self):
        self.assertIn("trace", Tdox.TOOLKIT)
        self.assertIn("headers", Tdox.TOOLKIT)
        self.assertIn("ip", Tdox.TOOLKIT["trace"]["kinds"])
        self.assertIn("email", Tdox.TOOLKIT["trace"]["kinds"])
        self.assertIn("url", Tdox.TOOLKIT["headers"]["kinds"])

    def test_profile_handle_from_url(self):
        self.assertEqual(
            Tdox._handle_from_url("https://github.com/cashnode"), "cashnode")
        self.assertEqual(
            Tdox._handle_from_url("https://github.com/topics/osint"), "")

    def test_version(self):
        self.assertEqual(Tdox.VERSION, "44.0")


if __name__ == "__main__":
    unittest.main()
