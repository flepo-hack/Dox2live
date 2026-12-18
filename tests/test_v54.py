"""Bug fixes and deeper identity/network sources."""

import inspect
import json
import unittest
from unittest import mock

import Tdox


class InputRuleTests(unittest.TestCase):

    def test_user_agent_looks_like_a_browser(self):
        self.assertIn("Chrome/131", Tdox.UA)
        self.assertIn("Safari/537.36", Tdox.UA)

    def test_username_may_start_with_an_underscore(self):
        self.assertTrue(Tdox.USERNAME_RE.fullmatch("_user"))
        self.assertTrue(Tdox.USERNAME_RE.fullmatch("user_99"))
        self.assertFalse(Tdox.USERNAME_RE.fullmatch("-user"))

    def test_phone_regexes_have_separate_jobs(self):
        self.assertTrue(Tdox.PHONE_RE.fullmatch("+14155550100"))
        self.assertFalse(Tdox.PHONE_RE.fullmatch("octocat"))
        found = [m.group(1) for m in Tdox.PHONE_EXTRACT_RE.finditer(
            "call +1 415 555 0100 now")]
        self.assertEqual(found, ["+1 415 555 0100"])

    @unittest.skipUnless(Tdox.phonenumbers is not None,
                         "phonenumbers is not installed")
    def test_local_number_needs_a_region(self):
        old = Tdox.CFG
        Tdox.CFG = Tdox.Config(phone_region="FI")
        try:
            self.assertEqual(Tdox.detect_target_type("0401234567"), "phone")
            info = Tdox.normalize_phone("0401234567")
            self.assertTrue(info["valid"])
            self.assertEqual(info["e164"], "+358401234567")
        finally:
            Tdox.CFG = old

    def test_fosstodon_is_spelled_right(self):
        self.assertIn("fosstodon.org", Tdox.MASTODON_INSTANCES)
        self.assertNotIn("fosfodon.org", Tdox.MASTODON_INSTANCES)
        self.assertIn("fosstodon", Tdox.BUNDLED_SITES)
        self.assertNotIn("fosfodon", Tdox.BUNDLED_SITES)


class VerifyProfileTests(unittest.TestCase):

    def test_subdomain_is_proof(self):
        found, reason, _ = Tdox.verify_profile(
            "<title>My blog</title><p>hello</p>", "alice",
            "https://alice.tumblr.com/", "https://alice.tumblr.com/",
            "tumblr", "text/html")
        self.assertTrue(found)
        self.assertEqual(reason, "ok")

    def test_display_name_page_uses_the_path(self):
        body = "<title>Matti M.</title><p>" + ("text " * 60) + "</p>"
        found, reason, _ = Tdox.verify_profile(
            body, "matti99", "https://example.com/matti99",
            "https://example.com/matti99", "demo", "text/html")
        self.assertTrue(found)
        self.assertEqual(reason, "ok")

    def test_error_page_is_still_refused(self):
        body = "<title>User not found</title><p>" + ("text " * 60) + "</p>"
        found, reason, _ = Tdox.verify_profile(
            body, "matti99", "https://example.com/matti99",
            "https://example.com/matti99", "demo", "text/html")
        self.assertFalse(found)
        self.assertIn(reason, ("soft-404", "negative-title",
                               "no-identity-signal"))


class KeyserverTests(unittest.TestCase):

    def test_machine_readable_names_and_dates(self):
        text = (
            "info:1:2\n"
            "pub:508D4CA9261EE3F6E01DEEA419F81DC583926170:1:4096:1317429201::\n"
            "uid:Tejun Heo <tj@kernel.org>:1317429201::\n"
            "pub:697C63013E65270255EBC2608744DC1EB26B5A9A:1:4096:1653514007::\n"
            "uid:Tejun Heo <teheo@suse.de>:1653514007::\n")
        info = Tdox.parse_keyserver_mr(text)
        self.assertEqual(info["names"], ["Tejun Heo"])
        self.assertIn("8744DC1EB26B5A9A", info["keyids"])
        self.assertRegex(info["created"][0], r"^\d{4}-\d{2}-\d{2}$")


class SpfTests(unittest.IsolatedAsyncioTestCase):

    def test_ip4_and_ip6_are_extracted(self):
        record = ("v=spf1 ip4:8.8.4.4/32 ip6:2001:4860:4860::8888 "
                  "include:_spf.example.com -all")
        self.assertEqual(Tdox.parse_spf_ips(record),
                         ["8.8.4.4", "2001:4860:4860::8888"])
        self.assertEqual(Tdox.spf_includes(record), ["_spf.example.com"])

    async def test_include_is_followed(self):
        async def fake_doh(session, name, rtype, limiter=None):
            if name == "_spf.example.com" and rtype == "TXT":
                return ['"v=spf1 ip4:8.8.4.4 -all"']
            return []

        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh):
            ips = await Tdox.collect_spf_ips(
                None, "v=spf1 include:_spf.example.com ~all")
        self.assertEqual(ips, ["8.8.4.4"])

    async def test_policy_emits_the_spf_ip(self):
        async def fake_doh(session, name, rtype, limiter=None):
            if name == "example.com" and rtype == "TXT":
                return ['"v=spf1 ip4:8.8.4.4 -all"']
            return []

        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh):
            hits = await Tdox.email_policy(None, "example.com", Tdox.Stream())
        self.assertTrue(any(hit.source == "spf-ip" for hit in hits))


class EmailSourceTests(unittest.IsolatedAsyncioTestCase):

    async def test_proton_key_is_reported(self):
        armor = ('-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n'
                 'mQENBFgXnNwBEADDvpflLPNrbYvxcNuCcGdTAjGmRLgZ\n'
                 '-----END PGP PUBLIC KEY BLOCK-----\n')

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, armor, url, "application/pgp-keys")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.proton_pks_check(
                None, "user@proton.me", Tdox.Stream())
        self.assertEqual(hits[0].source, "proton-pgp")

    async def test_duolingo_email_returns_the_name(self):
        async def fake_json(session, url, **kwargs):
            return {"users": [{"username": "matti", "name": "Matti",
                               "profileCountry": "FI"}]}

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.duolingo_email_search(
                None, "matti@example.com", Tdox.Stream())
        self.assertEqual(hits[0].source, "duolingo-email")
        self.assertEqual(hits[0].extra["name"], "Matti")

    async def test_gravatar_location_name_and_links(self):
        profile = {"entry": [{
            "displayName": "", "name": {"formatted": "Matti Meikalainen"},
            "currentLocation": "Helsinki, Finland",
            "urls": [{"value": "https://example.com"}],
            "preferredUsername": "matti",
        }]}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(profile), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.gravatar_check(
                None, "matti@example.com", Tdox.Stream())
        self.assertEqual(hits[0].extra["name"], "Matti Meikalainen")
        self.assertEqual(hits[0].extra["location"], "Helsinki, Finland")
        self.assertEqual(hits[0].extra["urls"], ["https://example.com"])


class WiringTests(unittest.TestCase):

    def test_email_full_asks_proton_and_duolingo(self):
        source = inspect.getsource(Tdox.email_full)
        for name in ("proton_pks_check", "duolingo_email_search",
                     "keyserver_email", "orcid_email", "email_policy"):
            self.assertIn(name, source)

    def test_github_email_uses_exact_commit_search_then_user_index(self):
        source = inspect.getsource(Tdox.github_email_search)
        self.assertIn("github_email_commits", source)
        self.assertIn("search/users", source)
        commit_source = inspect.getsource(Tdox.github_email_commits)
        self.assertIn("search/commits", commit_source)
        self.assertIn("parse_github_email_commits", commit_source)

    def test_plain_username_scan_uses_the_new_sources(self):
        source = inspect.getsource(Tdox.run_case)
        for name in ("devto_full", "codeforces_full", "leetcode_full",
                     "huggingface_full", "soundcloud_full",
                     "snapchat_full", "tiktok_lookup"):
            self.assertIn(name, source)

    def test_new_sources_have_identity_weight(self):
        for name in ("pgp-keyserver", "proton-pgp", "orcid",
                     "duolingo-email"):
            self.assertIn(name, Tdox.IDENTITY_WEIGHTS)
            self.assertIn(name, Tdox.IDENTITY_PRIORITY)

    def test_extra_ip_is_a_trace_candidate(self):
        hit = Tdox.Hit("hudsonrock", "stealer", "user@example.com",
                       extra={"ip": "8.8.4.4"})
        found = Tdox.trace_candidates([hit])
        self.assertEqual(found["ip"][0]["value"], "8.8.4.4")


if __name__ == "__main__":
    unittest.main()
