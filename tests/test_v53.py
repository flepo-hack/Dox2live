"""Email and IP discovery: RDAP, ASN, co-hosts, PGP names and ORCID."""

import inspect
import unittest
from unittest import mock

import Tdox


class IpRdapParserTests(unittest.TestCase):

    def test_network_range_and_abuse_mailbox(self):
        data = {
            "name": "GOGL",
            "handle": "NET-8-8-8-0-2",
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "country": "US",
            "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
            "entities": [{
                "handle": "GOGL",
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Google LLC"],
                ]],
                "entities": [{
                    "handle": "ABUSE5250-ARIN",
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [
                        ["fn", {}, "text", "Abuse"],
                        ["email", {"type": "work"}, "text",
                         "Network-Abuse@Google.com"],
                    ]],
                }],
            }],
        }
        info = Tdox.parse_ip_rdap(data)
        self.assertEqual(info["network"], "GOGL")
        self.assertEqual(info["range"], "8.8.8.0-8.8.8.255")
        self.assertEqual(info["cidrs"], ["8.8.8.0/24"])
        self.assertEqual(info["country"], "US")
        self.assertEqual(info["abuse"], ["network-abuse@google.com"])
        self.assertEqual(info["org"], "Google LLC")

    def test_empty_answer_is_empty(self):
        info = Tdox.parse_ip_rdap(None)
        self.assertEqual(info["abuse"], [])
        self.assertEqual(info["network"], "")


class IpapiParserTests(unittest.TestCase):

    def test_asn_company_and_flags(self):
        data = {"asn": "AS15169 Google LLC", "company": "Google LLC",
                "city": "Mountain View", "country": "United States",
                "hostname": "dns.google", "is_datacenter": True,
                "is_proxy": False, "is_bogon": False}
        info = Tdox.parse_ipapi_is(data)
        self.assertEqual(info["asn"], "AS15169 Google LLC")
        self.assertEqual(info["company"], "Google LLC")
        self.assertEqual(info["hostname"], "dns.google")
        self.assertEqual(info["flags"], ["datacenter"])

    def test_error_answer_is_empty(self):
        self.assertEqual(Tdox.parse_ipapi_is({"error": "quota"})["asn"], "")


class ReverseHostParserTests(unittest.TestCase):

    def test_rapiddns_table_becomes_hosts(self):
        page = (
            "<table><thead><tr><th>Domain</th><th>Type</th></tr></thead>"
            "<tbody>"
            "<tr><td>divinevisa.com</td><td>A</td><td>2026-11-27</td></tr>"
            "<tr><td>UltraMedsc.ddns.net</td><td>A</td><td>2026-11-20</td></tr>"
            "</tbody></table>")
        self.assertEqual(Tdox.parse_rapiddns(page),
                         ["divinevisa.com", "ultramedsc.ddns.net"])

    def test_no_rows_is_empty(self):
        self.assertEqual(Tdox.parse_rapiddns("<html></html>"), [])


class KeyserverParserTests(unittest.TestCase):

    def test_uid_name_and_key_id(self):
        page = (
            '<td class="uid">Tejun Heo &lt;tj@kernel.org&gt;</td>'
            '<a href="/pks/lookup?op=get&search=0x8744dc1eb26b5a9a">get</a>')
        info = Tdox.parse_keyserver_uids(page)
        self.assertEqual(info["uids"], ["Tejun Heo <tj@kernel.org>"])
        self.assertEqual(info["names"], ["Tejun Heo"])
        self.assertEqual(info["keyids"], ["8744DC1EB26B5A9A"])

    def test_empty_page_is_empty(self):
        self.assertEqual(Tdox.parse_keyserver_uids("")["uids"], [])


class OrcidParserTests(unittest.TestCase):

    def test_search_ids(self):
        data = {"num-found": 2, "result": [
            {"orcid-identifier": {"path": "0000-0002-1825-0097"}},
            {"orcid-identifier": {"path": "not-an-id"}},
        ]}
        self.assertEqual(Tdox.parse_orcid_search(data),
                         ["0000-0002-1825-0097"])

    def test_person_name(self):
        data = {"name": {"given-names": {"value": "Josiah"},
                         "family-name": {"value": "Carberry"}}}
        self.assertEqual(Tdox.parse_orcid_name(data), "Josiah Carberry")

    def test_empty_person(self):
        self.assertEqual(Tdox.parse_orcid_name(None), "")


class RegistryTests(unittest.TestCase):

    def test_email_and_domain_tools_exist(self):
        self.assertEqual(Tdox.TOOLKIT["email"]["kinds"], ("email",))
        self.assertEqual(Tdox.TOOLKIT["domain"]["kinds"], ("domain",))
        self.assertTrue(callable(Tdox.TOOLKIT["email"]["func"]))
        self.assertTrue(callable(Tdox.TOOLKIT["domain"]["func"]))

    def test_ip_tool_takes_a_domain(self):
        self.assertEqual(Tdox.TOOLKIT["ip"]["kinds"], ("ip", "domain"))


class WiringTests(unittest.TestCase):

    def test_email_full_asks_the_new_sources(self):
        source = inspect.getsource(Tdox.email_full)
        for name in ("keyserver_email", "orcid_email", "email_policy",
                     "gravatar_check", "rdap_lookup"):
            self.assertIn(name, source)

    def test_ip_full_asks_the_new_sources(self):
        source = inspect.getsource(Tdox.ip_full)
        for name in ("ip_rdap", "ipapi_is", "reverse_ip_hosts"):
            self.assertIn(name, source)

    def test_domain_scan_enriches_its_addresses(self):
        self.assertIn("ip_full", inspect.getsource(Tdox.domain_full))


class EmailFullTests(unittest.IsolatedAsyncioTestCase):

    async def test_new_email_sources_feed_the_tool(self):
        calls = []
        hit = Tdox.Hit("pgp-keyserver", "identity", "gitster@pobox.com",
                       detail="Tejun Heo", confidence=75)

        async def fake_mx(session, domain, rtype, limiter=None):
            calls.append(("mx", domain, rtype))
            return ["10 mx.pobox.com"] if rtype == "MX" else []

        def fake(name, rows):
            async def run(session, email, stream, limiter=None):
                calls.append((name, email))
                return rows
            return run

        with mock.patch.object(Tdox, "doh_query", side_effect=fake_mx), \
                mock.patch.object(Tdox, "gravatar_check",
                                  side_effect=fake("gravatar", [])), \
                mock.patch.object(Tdox, "keyserver_email",
                                  side_effect=fake("keyserver", [hit])), \
                mock.patch.object(Tdox, "orcid_email",
                                  side_effect=fake("orcid", [])), \
                mock.patch.object(Tdox, "email_policy",
                                  side_effect=fake("policy", [])), \
                mock.patch.object(Tdox, "rdap_lookup",
                                  side_effect=fake("rdap", [])):
            hits = await Tdox.email_full(None, "gitster@pobox.com",
                                         Tdox.Stream())
        self.assertIn(hit, hits)
        for name in ("gravatar", "keyserver", "orcid", "policy", "rdap"):
            self.assertIn(name, [row[0] for row in calls])

    async def test_a_bad_address_is_not_queried(self):
        hits = await Tdox.email_full(None, "not-an-email", Tdox.Stream())
        self.assertEqual(hits, [])


class IpLookupTests(unittest.IsolatedAsyncioTestCase):

    async def test_a_domain_resolves_before_the_ip_pass(self):
        ip_hit = Tdox.Hit("ipwhois", "ip", "93.184.216.34",
                          detail="Example", confidence=90)

        async def fake_doh(session, name, rtype, limiter=None):
            return ["93.184.216.34"] if rtype == "A" else []

        async def fake_ip_full(session, ip, stream, limiter=None):
            return [ip_hit]

        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh), \
                mock.patch.object(Tdox, "ip_full",
                                  side_effect=fake_ip_full):
            hits = await Tdox.ip_lookup(None, "example.com", Tdox.Stream())
        self.assertEqual(hits[0].source, "resolve")
        self.assertEqual(hits[0].title, "93.184.216.34")
        self.assertIn(ip_hit, hits)


class PivotSkipTests(unittest.TestCase):

    def test_abuse_mailbox_is_not_pivoted(self):
        hit = Tdox.Hit("rdap-ip", "ip", "8.8.8.8",
                       detail="abuse=network-abuse@google.com")
        buckets = Tdox._pivot_buckets([hit])
        self.assertEqual(buckets["email"], [])

    def test_a_profile_email_is_still_pivoted(self):
        hit = Tdox.Hit("soundcloud", "profile", "odesza",
                       detail="contact bookings@odesza.com")
        buckets = Tdox._pivot_buckets([hit])
        self.assertIn("bookings@odesza.com", buckets["email"])


if __name__ == "__main__":
    unittest.main()
