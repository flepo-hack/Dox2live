"""Checks for the trace chain, the Telegram parser and the deep scan."""

import unittest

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
        self.assertEqual(Tdox.VERSION, "43.0")


if __name__ == "__main__":
    unittest.main()
