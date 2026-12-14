"""Checks for the cross-service hops: contact file, urlscan, Keybase, hubs."""

import json
import unittest
from unittest import mock

import Tdox


SECURITY = """
# This file follows RFC 9116
Contact: mailto:security@cashnode.dev
Contact: https://cashnode.dev/security-policy
Expires: 2027-01-01T00:00:00.000Z
Preferred-Languages: en, de
Policy: https://cashnode.dev/policy
"""

URLSCAN = {"results": [
    {"page": {"ip": "93.184.216.34", "server": "nginx",
              "asnname": "EDGECAST"},
     "task": {"url": "https://example.dev/login"}},
    {"page": {"ip": "93.184.216.34", "server": "nginx"},
     "task": {"url": "https://example.dev/about"}},
    {"page": {"ip": "not-an-ip"}, "task": {}},
]}

KEYBASE = {"them": [{
    "basics": {"username": "alice"},
    "profile": {"full_name": "Alice Doe", "location": "Berlin",
                "bio": "builder"},
    "proofs_summary": {"all": [
        {"proof_type": "github", "nametag": "alice-dev",
         "service_url": "https://github.com/alice-dev"},
        {"proof_type": "twitter", "nametag": "alice",
         "service_url": "https://twitter.com/alice"},
        {"proof_type": "dns", "nametag": "example.dev",
         "service_url": "https://example.dev"},
    ]},
}]}


class SecurityTxtTests(unittest.TestCase):

    def test_contacts_and_mailboxes(self):
        parsed = Tdox.parse_security_txt(SECURITY)
        self.assertEqual(parsed["emails"], ["security@cashnode.dev"])
        self.assertIn("https://cashnode.dev/security-policy",
                      parsed["links"])
        self.assertEqual(parsed["expires"], "2027-01-01T00:00:00.000Z")
        self.assertEqual(parsed["languages"], ["en", "de"])
        self.assertEqual(len(parsed["contacts"]), 2)

    def test_empty_text(self):
        parsed = Tdox.parse_security_txt("")
        self.assertEqual(parsed["contacts"], [])
        self.assertEqual(parsed["emails"], [])

    def test_comments_are_skipped(self):
        parsed = Tdox.parse_security_txt("# Contact: fake@cashnode.dev")
        self.assertEqual(parsed["contacts"], [])


class SecurityTxtFetchTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_real_file_becomes_a_contact_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, SECURITY, url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.security_txt(None, "cashnode.dev",
                                           Tdox.Stream(), None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "security-txt")
        self.assertEqual(hits[0].extra["emails"], ["security@cashnode.dev"])

    async def test_html_page_is_not_a_contact_file(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, "<!doctype html><html>Contact: x@y.dev",
                             url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.security_txt(None, "example.dev",
                                           Tdox.Stream(), None)
        self.assertEqual(hits, [])


class UrlscanTests(unittest.IsolatedAsyncioTestCase):

    def test_parse_keeps_one_copy_of_each_value(self):
        parsed = Tdox.parse_urlscan(URLSCAN)
        self.assertEqual(parsed["scans"], 3)
        self.assertEqual(parsed["ips"], ["93.184.216.34"])
        self.assertEqual(parsed["servers"], ["nginx"])
        self.assertEqual(parsed["asns"], ["EDGECAST"])
        self.assertEqual(parsed["urls"],
                         ["https://example.dev/login",
                          "https://example.dev/about"])

    def test_parse_empty(self):
        self.assertEqual(Tdox.parse_urlscan(None)["scans"], 0)

    async def test_domain_scan_emits_an_ip_hop(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(URLSCAN), url,
                             "application/json")

        old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        try:
            with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
                hits = await Tdox.urlscan_domain(None, "example.dev",
                                                 Tdox.Stream(), None)
        finally:
            Tdox.CFG = old_cfg
        sources = [hit.source for hit in hits]
        self.assertEqual(sources[0], "urlscan")
        self.assertIn("urlscan-ip", sources)


class KeybaseTests(unittest.IsolatedAsyncioTestCase):

    def test_proof_handles_and_links(self):
        parsed = Tdox.parse_keybase(KEYBASE)
        self.assertEqual(parsed["username"], "alice")
        self.assertEqual(parsed["name"], "Alice Doe")
        self.assertEqual(parsed["handles"], ["alice-dev", "alice"])
        self.assertEqual(parsed["proofs"], 3)
        self.assertIn("https://github.com/alice-dev", parsed["links"])

    def test_missing_user(self):
        self.assertEqual(Tdox.parse_keybase({"them": []})["username"], "")

    async def test_profile_carries_the_other_services(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(KEYBASE), url,
                             "application/json")

        old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        try:
            with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
                hits = await Tdox.keybase_proofs(None, "alice", Tdox.Stream())
        finally:
            Tdox.CFG = old_cfg
        self.assertEqual(hits[0].source, "keybase")
        self.assertEqual(hits[0].extra["usernames"], ["alice-dev", "alice"])
        self.assertIn("https://github.com/alice-dev",
                      hits[0].extra["links"])
        self.assertEqual(hits[1].source, "keybase-proof")


class PageLinkTests(unittest.TestCase):

    def test_other_services_are_kept(self):
        body = ('<a href="https://github.com/alice">gh</a>'
                '<a href="https://example.dev/about">self</a>'
                '<a href="https://twitter.com/intent/tweet?u=x">share</a>'
                '<a href="https://alice.example">site</a>')
        links = Tdox._page_links(body, "https://example.dev/")
        self.assertEqual(links,
                         ["https://github.com/alice", "https://alice.example"])

    def test_no_links(self):
        self.assertEqual(Tdox._page_links("", ""), [])


class TraceFollowTests(unittest.TestCase):

    def test_security_contact_is_not_a_guess(self):
        hit = Tdox.Hit("security-txt", "contact", "cashnode.dev",
                       detail="email=security@cashnode.dev",
                       extra={"emails": ["security@cashnode.dev"]})
        found = Tdox.trace_candidates([hit], target="cashnode.dev")
        self.assertEqual(found["email"][0]["value"], "security@cashnode.dev")
        self.assertFalse(found["email"][0]["lead"])

    def test_emailrep_profiles_become_handles(self):
        hit = Tdox.Hit("emailrep", "reputation", "a@example.dev",
                       extra={"details": {"profiles": [
                           "https://github.com/alice-dev",
                           "https://example.dev/about"]}})
        found = Tdox.trace_candidates([hit], target="a@example.dev")
        self.assertEqual([row["value"] for row in found["username"]],
                         ["alice-dev"])
        self.assertTrue(found["username"][0]["lead"])

    def test_hub_page_links_are_followed(self):
        hit = Tdox.Hit("web", "url", "Alice",
                       extra={"links": ["https://github.com/alice-dev",
                                        "https://alice.example"]})
        found = Tdox.trace_candidates([hit], target="")
        self.assertIn("alice-dev",
                      [row["value"] for row in found["username"]])
        self.assertIn("alice.example",
                      [row["value"] for row in found["domain"]])


class UrlFullTests(unittest.IsolatedAsyncioTestCase):

    async def test_page_hit_carries_links_and_emails(self):
        body = ('<html><head><title>Alice</title></head><body>'
                'mail ops@cashnode.dev '
                '<a href="https://github.com/alice">gh</a></body></html>')

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "text/html")

        old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        try:
            with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
                hits = await Tdox.url_full(None, "https://cashnode.dev",
                                           Tdox.Stream(), None)
        finally:
            Tdox.CFG = old_cfg
        web = [hit for hit in hits if hit.source == "web"][0]
        self.assertEqual(web.extra["emails"], ["ops@cashnode.dev"])
        self.assertIn("https://github.com/alice", web.extra["links"])


class TelegramSiteTests(unittest.IsolatedAsyncioTestCase):

    async def test_linked_site_email_is_reported(self):
        async def fake_url(session, url, stream, limiter=None):
            return [Tdox.Hit("contacts", "email", "ops@demo.dev",
                             url="https://demo.dev/contact", confidence=70,
                             extra={"email": "ops@demo.dev"})]

        old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        try:
            with mock.patch.object(Tdox, "url_full", side_effect=fake_url):
                hits = await Tdox.telegram_contact_site(
                    None, "demo", ["https://demo.dev"], Tdox.Stream(), None)
        finally:
            Tdox.CFG = old_cfg
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "telegram-site")
        self.assertEqual(hits[0].extra["emails"], ["ops@demo.dev"])


class AccuracyTests(unittest.TestCase):

    def test_ip_address_is_not_a_phone(self):
        text = "A=198.185.159.145 MX=1 aspmx.google.com"
        self.assertEqual(Tdox.extract_phones(text), [])

    def test_real_phone_survives(self):
        self.assertIn("+14155550123",
                      Tdox.extract_phones("call +1 415-555-0123 now"))

    def test_telegram_email_is_not_a_lead(self):
        hit = Tdox.Hit("telegram", "channel", "Inna",
                       detail="bio=Contacto: ops@cashnode.dev",
                       confidence=92,
                       extra={"emails": ["ops@cashnode.dev"]})
        found = Tdox.trace_candidates([hit], target="ina")
        self.assertFalse(found["email"][0]["lead"])

    def test_weak_profile_email_stays_a_lead(self):
        hit = Tdox.Hit("tiktok", "profile:video", "chris",
                       extra={"emails": ["someone@select.co"]},
                       confidence=90)
        found = Tdox.trace_candidates([hit], target="chris")
        self.assertTrue(found["email"][0]["lead"])

    def test_platform_host_is_not_a_domain_hop(self):
        hit = Tdox.Hit("bluesky", "profile:social", "alice",
                       extra={"links": ["https://bsky.app/profile/alice"]},
                       confidence=95)
        found = Tdox.trace_candidates([hit], target="alice")
        self.assertEqual(found["domain"], [])


class ToolkitV45Tests(unittest.TestCase):

    def test_new_modules(self):
        for name in ("securitytxt", "urlscan", "mentions"):
            self.assertIn(name, Tdox.TOOLKIT)
        self.assertEqual(Tdox.TOOLKIT["urlscan"]["kinds"], ("domain",))


if __name__ == "__main__":
    unittest.main()
