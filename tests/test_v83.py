"""Checks for v83: CSINT exposure layer (HIBP domain breaches, stealer IP)."""

import json
import unittest
from unittest import mock

import Tdox


class FakeStream:
    def __init__(self):
        self.hits = []

    async def emit(self, hit):
        self.hits.append(hit)


class HibpDomainTests(unittest.IsolatedAsyncioTestCase):

    async def test_domain_breaches_emit_summary_and_rows(self):
        payload = [
            {"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com",
             "BreachDate": "2013-10-04", "PwnCount": 152445165,
             "DataClasses": ["Email addresses", "Password hints"],
             "Description": "Not needed."},
            {"Name": "", "Domain": "bad"},
            "junk",
            {"Name": "Adobe", "Domain": "adobe.com"},
        ]
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["url"] = url
            seen["params"] = kwargs.get("params")
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.hibp_domain_breaches(
                None, "www.Adobe.com", FakeStream())
        self.assertEqual(seen["url"],
                         "https://haveibeenpwned.com/api/v3/breaches")
        self.assertEqual(seen["params"], {"domain": "adobe.com"})
        self.assertEqual([hit.kind for hit in hits], ["exposure", "breach"])
        self.assertEqual(hits[0].source, "hibp-domain")
        self.assertEqual(hits[0].extra["breaches"], 1)
        self.assertEqual(hits[0].extra["fields"],
                         ["Email addresses", "Password hints"])
        self.assertEqual(hits[1].title, "Adobe")
        self.assertIn("breach date 2013-10-04", hits[1].detail)
        self.assertIn("records=152445165", hits[1].detail)
        self.assertEqual(hits[1].extra["pwn_count"], 152445165)
        self.assertNotIn("records", hits[1].extra)

    async def test_domain_breaches_empty_or_error_returns_nothing(self):
        for status, body in ((404, ""), (200, "not json"), (200, "[]")):
            async def fake_fetch(session, method, url, **kwargs):
                return Tdox.Page(status, body, url, "application/json")

            with mock.patch.object(Tdox, "fetch_page",
                                   side_effect=fake_fetch):
                hits = await Tdox.hibp_domain_breaches(
                    None, "nope.example", FakeStream())
            self.assertEqual(hits, [])

    async def test_non_domain_is_not_sent(self):
        async def boom(*args, **kwargs):
            raise AssertionError("no request expected")

        with mock.patch.object(Tdox, "fetch_page", side_effect=boom):
            self.assertEqual(await Tdox.hibp_domain_breaches(
                None, "not a domain", FakeStream()), [])


class HudsonRockIpTests(unittest.IsolatedAsyncioTestCase):

    async def test_ip_lookup_keeps_metadata_and_drops_masked_secrets(self):
        payload = {"stealers": [{
            "computer_name": "DESKTOP-1 (Sara)",
            "malware_path": "C:/Users/Sara/AppData/x.exe",
            "operating_system": "Windows 11",
            "ip": "45.83.64.2",
            "date_compromised": "2026-12-07T11:18:15.000Z",
            "top_logins": ["s********@gmail.com"],
            "top_passwords": ["R********1", "!*******3"],
            "total_user_services": 12,
            "total_corporate_services": 2}]}
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["url"] = url
            seen["params"] = kwargs.get("params")
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.hudson_rock_ip(
                None, "45.83.64.2", FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "hudsonrock")
        self.assertEqual(hit.kind, "infostealer")
        self.assertIn("saved-logins=12", hit.detail)
        self.assertIn("same IP, not proof of the person", hit.detail)
        self.assertEqual(hit.extra["ip"], "45.83.64.2")
        self.assertEqual(hit.extra["services"], 12)
        self.assertTrue(hit.extra["ip_shared"])
        self.assertEqual(seen["url"],
                         "https://cavalier.hudsonrock.com/api/json/v2/"
                         "osint-tools/search-by-ip")
        self.assertEqual(seen["params"], {"ip": "45.83.64.2"})
        blob = (json.dumps(hit.__dict__, default=str)
                + json.dumps(hit.extra, default=str))
        for secret in ("R********1", "!*******3", "s********@gmail.com"):
            self.assertNotIn(secret, blob)

    async def test_private_ip_is_not_sent(self):
        async def boom(*args, **kwargs):
            raise AssertionError("no request expected")

        with mock.patch.object(Tdox, "fetch_page", side_effect=boom):
            for ip in ("192.168.1.10", "127.0.0.1", "not-an-ip"):
                self.assertEqual(await Tdox.hudson_rock_ip(
                    None, ip, FakeStream()), [])

    async def test_error_or_empty_stealers_returns_nothing(self):
        bodies = ({}, {"stealers": None}, {"stealers": []},
                  {"stealers": [{}]})
        for body_data in bodies:
            async def fake_fetch(session, method, url, **kwargs):
                return Tdox.Page(200, json.dumps(body_data), url,
                                 "application/json")

            with mock.patch.object(Tdox, "fetch_page",
                                   side_effect=fake_fetch):
                self.assertEqual(await Tdox.hudson_rock_ip(
                    None, "8.8.8.8", FakeStream()), [])


class CsintRoutingTests(unittest.IsolatedAsyncioTestCase):

    async def test_csint_aliases_and_toolkit(self):
        self.assertEqual(Tdox._tool_key("exposure"), "csint")
        spec = Tdox.TOOLKIT["csint"]
        self.assertEqual(spec["kinds"], ("username", "email", "domain", "ip"))
        self.assertTrue(callable(spec["func"]))

    async def test_csint_ip_runs_stealer_and_blocklist_only(self):
        calls = []

        async def fake_ip(session, ip, stream):
            calls.append(("ip", ip))
            return [Tdox.Hit("hudsonrock", "infostealer", "PC")]

        async def fake_dnsbl(session, ip, stream):
            calls.append(("dnsbl", ip))
            return [Tdox.Hit("dnsbl", "reputation", "zen")]

        async def boom(*args, **kwargs):
            raise AssertionError("leaks_pass must not run for an IP")

        with mock.patch.object(Tdox, "hudson_rock_ip", new=fake_ip), \
                mock.patch.object(Tdox, "dnsbl_check", new=fake_dnsbl), \
                mock.patch.object(Tdox, "leaks_pass", new=boom):
            hits = await Tdox.csint_pass(None, "8.8.8.8", FakeStream())
        self.assertEqual(sorted(calls),
                         [("dnsbl", "8.8.8.8"), ("ip", "8.8.8.8")])
        self.assertEqual(len(hits), 2)

    async def test_csint_private_ip_makes_no_call(self):
        async def boom(*args, **kwargs):
            raise AssertionError("no network call expected")

        with mock.patch.object(Tdox, "leaks_pass", new=boom), \
                mock.patch.object(Tdox, "hudson_rock_ip", new=boom):
            self.assertEqual(await Tdox.csint_pass(
                None, "10.0.0.5", FakeStream()), [])

    async def test_csint_routes_non_ip_to_leaks_pass(self):
        for target in ("alice", "alice@example.dev", "example.dev"):
            seen = []

            async def fake_leaks(session, value, stream, limiter=None):
                seen.append(value)
                return [Tdox.Hit("leakcheck", "exposure", "1 leaked record")]

            with mock.patch.object(Tdox, "leaks_pass", new=fake_leaks):
                hits = await Tdox.csint_pass(None, target, FakeStream())
            self.assertEqual(seen, [target])
            self.assertEqual(len(hits), 1)

    async def test_domain_leaks_pass_includes_hibp_domain(self):
        calls = []

        async def fake_leakcheck(session, term, stream):
            calls.append("leakcheck")
            return []

        async def fake_hibp(session, domain, stream):
            calls.append("hibp")
            return [Tdox.Hit("hibp-domain", "breach", "Adobe")]

        with mock.patch.object(Tdox, "leakcheck", new=fake_leakcheck), \
                mock.patch.object(Tdox, "hibp_domain_breaches",
                                  new=fake_hibp):
            hits = await Tdox.leaks_pass(None, "adobe.com", FakeStream())
        self.assertEqual(sorted(calls), ["hibp", "leakcheck"])
        self.assertEqual(len(hits), 1)

    def test_exposure_summary_counts_domain_breach_rows(self):
        case = Tdox.Case(case_id="c1", target="adobe.com",
                         target_type="domain", created="2026-01-01")
        case.hits = [
            Tdox.Hit("hibp-domain", "exposure", "2 domain breach(es)",
                     extra={"breaches": 2,
                            "fields": ["Email addresses"],
                            "sources": ["Adobe", "Dropbox"]}),
            Tdox.Hit("hibp-domain", "breach", "Adobe",
                     extra={"fields": ["Email addresses"]}),
            Tdox.Hit("hibp-domain", "breach", "Dropbox",
                     extra={"fields": ["Passwords"]}),
        ]
        exposure = Tdox.exposure_summary(case)
        self.assertTrue(exposure["found"])
        self.assertEqual(exposure["breaches"], 2)
        self.assertEqual(exposure["sources"], ["Adobe", "Dropbox"])
        self.assertEqual(exposure["fields"],
                         ["Email addresses", "Passwords"])


if __name__ == "__main__":
    unittest.main()
