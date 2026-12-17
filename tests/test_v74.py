"""Checks for v74: stricter IP geolocation and public origin discovery."""

import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


class FakeStream:
    def __init__(self):
        self.hits = []
        self.site_results = {}

    async def emit(self, hit):
        self.hits.append(hit)

    async def site_done(self, name, reason):
        self.site_results[name] = reason


class GeoHardeningTests(unittest.TestCase):

    def test_one_provider_city_is_hidden(self):
        result = Tdox.geo_consensus([
            {"source": "ipwhois", "city": "Helsinki",
             "country": "Finland", "country_code": "FI"},
        ])
        self.assertEqual(result["city"], "")
        self.assertEqual(result["location"], "Finland")
        self.assertTrue(result["city_unconfirmed"])
        self.assertFalse(result["city_uncertain"])
        self.assertEqual(result["confidence"], 60)

    def test_city_needs_a_majority_not_just_two_votes(self):
        rows = [
            {"city": "Helsinki", "country": "Finland", "country_code": "FI"},
            {"city": "Helsinki", "country": "Finland", "country_code": "FI"},
            {"city": "Turku", "country": "Finland", "country_code": "FI"},
            {"city": "Tampere", "country": "Finland", "country_code": "FI"},
            {"city": "Oulu", "country": "Finland", "country_code": "FI"},
        ]
        result = Tdox.geo_consensus(rows)
        self.assertEqual(result["city"], "")
        self.assertEqual(result["location"], "Finland")
        self.assertTrue(result["city_uncertain"])
        self.assertTrue(result["city_unconfirmed"])
        self.assertIn("Helsinki (2)", result["alternatives"])

    def test_two_of_three_still_shows_city(self):
        result = Tdox.geo_consensus([
            {"city": "Helsinki", "country": "Finland", "country_code": "FI"},
            {"city": "Helsinki", "country": "Finland", "country_code": "FI"},
            {"city": "Turku", "country": "Finland", "country_code": "FI"},
        ])
        self.assertEqual(result["city"], "Helsinki")
        self.assertFalse(result["city_uncertain"])

    def test_hosting_note_is_not_a_home_address(self):
        hit = Tdox.Hit(
            "geo-consensus", "ip", "80.79.6.54", confidence=82,
            extra={"city": "Naaldwijk", "country": "Netherlands",
                   "country_code": "NL", "hosting_network": "WorldStream",
                   "alternatives": [], "flags": []})
        case = Tdox.Case("c", "80.79.6.54", "ip", "")
        case.hits = [hit]
        dossier = Tdox.build_identity(case)
        self.assertEqual([row["value"] for row in dossier["locations"]],
                         ["Naaldwijk, Netherlands"])
        self.assertIn("network estimate", dossier["geo_note"])
        self.assertIn("hosting/datacenter network (WorldStream)",
                      dossier["geo_note"])
        self.assertIn("not a home address", dossier["geo_note"])


class EdgeNetworkTests(unittest.TestCase):

    def test_more_cdn_names_and_ptrs_are_recognised(self):
        self.assertEqual(
            Tdox._edge_network_name("104.26.15.116"), "Cloudflare")
        self.assertEqual(
            Tdox._edge_network_name(
                "3.33.255.208",
                [{"hostname": "ac1ee3990a90aa680.awsglobalaccelerator.com"}]),
            "AWS Global Accelerator")
        self.assertEqual(
            Tdox._edge_network_name(
                "", [{"hostname": "server-1.cloudfront.net"}]),
            "Amazon CloudFront")
        self.assertEqual(
            Tdox._edge_network_name("", [{"org": "Fastly, Inc."}]), "Fastly")
        self.assertEqual(
            Tdox._edge_network_name(
                "", [{"asn": "CLOUDFLARENET - Cloudflare, Inc."}]),
            "Cloudflare")
        self.assertEqual(
            Tdox._edge_network_name("", [{"org": "Example Hosting"}]), "")

    def test_hosting_networks_are_not_cdn_edges(self):
        self.assertEqual(
            Tdox._hosting_network_name([{"org": "Hetzner Online GmbH"}]),
            "Hetzner")
        self.assertEqual(
            Tdox._hosting_network_name([{"org": "WorldStream B.V."}]),
            "WorldStream")
        self.assertEqual(
            Tdox._hosting_network_name([{"org": "Fastly, Inc."}]), "Fastly")

    def test_hostsearch_parser_keeps_only_public_pairs(self):
        text = ("app.example.com,93.184.216.34\n"
                "bad line\n"
                "mail.example.com,10.0.0.5\n"
                "cdn.example.com,104.26.15.116\n"
                "not a host,8.8.8.8\n"
                "v6.example.com,2606:4700:4700::1111\n")
        rows = Tdox.parse_hostsearch(text)
        self.assertEqual(rows, [
            {"host": "app.example.com", "ip": "93.184.216.34"},
            {"host": "cdn.example.com", "ip": "104.26.15.116"},
            {"host": "v6.example.com", "ip": "2606:4700:4700::1111"},
        ])


class UrlscanAndSpfTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_urlscan_cdn_page_ips_are_not_emitted(self):
        payload = {"results": [{
            "page": {"domain": "example.com", "ip": "104.26.15.116",
                     "server": "cloudflare",
                     "asnname": "CLOUDFLARENET - Cloudflare, Inc."},
            "task": {"url": "https://example.com/"}}]}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.urlscan_domain(
                None, "example.com", FakeStream())
        self.assertEqual([hit.source for hit in hits], ["urlscan"])
        summary = hits[0]
        self.assertEqual(summary.extra["cdn"], "Cloudflare")
        self.assertEqual(summary.extra["A"], [])
        self.assertIn("cdn=Cloudflare", summary.detail)
        self.assertEqual(Tdox.trace_candidates(hits, "example.com")["ip"], [])

    async def test_non_cdn_urlscan_ip_still_reported(self):
        payload = {"results": [{
            "page": {"domain": "example.com", "ip": "93.184.216.34",
                     "server": "nginx", "asnname": "EXAMPLE-AS"},
            "task": {"url": "https://example.com/"}}]}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.urlscan_domain(
                None, "example.com", FakeStream())
        self.assertIn("urlscan-ip", [hit.source for hit in hits])

    def test_spf_and_third_party_hosts_are_not_pivoted_or_traced(self):
        spf = Tdox.Hit(
            "spf-ip", "ip", "54.240.0.0",
            detail="authorized email sender IP in example.com SPF",
            extra={"A": ["54.240.0.0"], "ip": "54.240.0.0",
                   "infra": True, "not_site_ip": True})
        third = Tdox.Hit(
            "direct-host", "ip", "80.79.6.54",
            detail="direct host for sa.example.com — third-party",
            extra={"A": ["80.79.6.54"], "ip": "80.79.6.54",
                   "third_party": True})
        same = Tdox.Hit(
            "direct-host", "ip", "93.184.216.34",
            detail="direct host for app.example.com — same page",
            extra={"A": ["93.184.216.34"], "ip": "93.184.216.34",
                   "same_page": True, "third_party": False})
        for hit in (spf, third):
            self.assertEqual(Tdox._pivot_buckets([hit])["ip"], [])
            self.assertEqual(
                Tdox.trace_candidates([hit], "example.com")["ip"], [])
        self.assertEqual(Tdox._pivot_buckets([same])["ip"],
                         ["93.184.216.34"])
        self.assertEqual(
            [item["value"] for item in
             Tdox.trace_candidates([same], "example.com")["ip"]],
            ["93.184.216.34"])


class IpGeoHardeningTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def _run_aws(self, ip, ptr_name, expected):
        calls = []
        payloads = {
            "ipwho.is": {"success": True, "city": "Seattle",
                         "country": "United States", "country_code": "US",
                         "connection": {"isp": "Amazon.com, Inc.",
                                        "org": "Amazon Technologies Inc.",
                                        "asn": 16509}},
            "freeipapi.com": {"cityName": "Montreal",
                              "regionName": "Quebec",
                              "countryName": "Canada", "countryCode": "CA",
                              "asn": "AS16509",
                              "asnOrganization": "Amazon.com, Inc."},
            "ipinfo.io": {"city": "Ashburn", "country": "US",
                          "org": "AS16509 Amazon.com, Inc."},
            "get.geojs.io": {"city": "Seattle", "country": "United States",
                             "country_code": "US",
                             "organization_name": "Amazon.com, Inc.",
                             "asn": 16509},
            "ip.guide": {"ip": ip,
                         "location": {"city": "Seattle",
                                      "country": "United States"},
                         "network": {"autonomous_system": {
                             "organization": "Amazon.com, Inc.",
                             "asn": 16509}}},
        }
        reverse = Tdox._reverse_pointer(ip)

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            params = kwargs.get("params") or {}
            if "cloudflare-dns.com" in url:
                if params.get("type") == "PTR" \
                        and params.get("name") == reverse:
                    return Tdox.Page(200, json.dumps({"Answer": [
                        {"type": 12, "data": ptr_name + "."}]}), url,
                        "application/dns-json")
                return Tdox.Page(200, json.dumps({"Answer": []}), url,
                                 "application/dns-json")
            for marker, payload in payloads.items():
                if marker in url:
                    return Tdox.Page(200, json.dumps(payload), url,
                                     "application/json")
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.ip_full(None, ip, FakeStream())
        cdn = [hit for hit in hits if hit.source == "cdn"]
        self.assertEqual(len(cdn), 1)
        self.assertEqual(cdn[0].extra["cdn"], expected)
        self.assertTrue(cdn[0].extra["origin_hidden"])
        consensus = [hit for hit in hits
                     if hit.source == "geo-consensus"]
        self.assertEqual(len(consensus), 1)
        self.assertEqual(consensus[0].extra["city"], "")
        self.assertEqual(consensus[0].extra["country"], "")
        self.assertTrue(consensus[0].extra["location_is_datacenter"])
        self.assertEqual(consensus[0].extra["cdn"], expected)
        self.assertLessEqual(consensus[0].confidence, 60)
        visible = " ".join(hit.detail for hit in hits)
        for city in ("Seattle", "Montreal", "Ashburn"):
            self.assertNotIn(city, visible)
        for bad in ("shodan", "greynoise", "hackertarget", "reverse-ip",
                    "dnsbl"):
            for url in calls:
                self.assertNotIn(bad, url.lower())
        case = Tdox.Case("c", ip, "ip", "")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"], [])
        self.assertTrue(dossier["found"])
        self.assertIn(expected, dossier["summary"])
        self.assertIn(expected, dossier["geo_note"])
        self.assertIn("no user location claimed", dossier["geo_note"])

    async def test_aws_global_accelerator_is_cdn_and_hides_city(self):
        await self._run_aws(
            "3.33.255.208",
            "ac1ee3990a90aa680.awsglobalaccelerator.com",
            "AWS Global Accelerator")

    async def test_cloudfront_is_cdn_and_hides_city(self):
        await self._run_aws(
            "18.172.170.50",
            "server-18-172-170-50.sea73.r.cloudfront.net",
            "Amazon CloudFront")


class OriginDiscoveryTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_domain_full_finds_public_direct_hosts_without_claiming_origin(
            self):
        empty_hits = []

        async def fake_dns(session, domain, stream, limiter=None):
            return [Tdox.Hit("dns", "domain", domain, confidence=90,
                             detail="A=104.26.15.116",
                             extra={"A": ["104.26.15.116"]})]

        async def fake_empty(*args, **kwargs):
            return []

        async def fake_ip_full(session, ip, stream, limiter=None):
            if ip == "104.26.15.116":
                return [Tdox.Hit("cdn", "ip", ip, confidence=95,
                                 extra={"cdn": "Cloudflare",
                                        "origin_hidden": True})]
            return [Tdox.Hit("geo-consensus", "ip", ip, confidence=80,
                             detail="Clifton, United States",
                             extra={"city": "Clifton",
                                    "country": "United States",
                                    "country_code": "US"})]

        ip_calls = []
        fetch_calls = []

        async def tracked_ip_full(session, ip, stream, limiter=None):
            ip_calls.append(ip)
            return await fake_ip_full(session, ip, stream, limiter)

        async def fake_fetch(session, method, url, **kwargs):
            fetch_calls.append(url)
            params = kwargs.get("params") or {}
            if "crt.sh" in url:
                return Tdox.Page(200, json.dumps([
                    {"name_value": "app.example.com\nsa.example.com\n"
                                   "edge.example.com"}]), url,
                    "application/json")
            if "api.hackertarget.com/hostsearch" in url:
                return Tdox.Page(200, (
                    "app.example.com,93.184.216.34\n"
                    "sa.example.com,80.79.6.54\n"
                    "trk.example.com,18.172.170.50\n"), url, "text/plain")
            if "cloudflare-dns.com" in url:
                name = str(params.get("name") or "")
                rtype = str(params.get("type") or "")
                if rtype == "PTR" and name == Tdox._reverse_pointer(
                        "18.172.170.50"):
                    return Tdox.Page(200, json.dumps({"Answer": [
                        {"type": 12,
                         "data": "server-18-172-170-50.sea73.r.cloudfront.net."}
                    ]}), url, "application/dns-json")
                if rtype == "A" and name == "edge.example.com":
                    return Tdox.Page(200, json.dumps({"Answer": [
                        {"type": 1, "data": "104.26.15.116"}]}), url,
                        "application/dns-json")
                return Tdox.Page(200, json.dumps({"Answer": []}), url,
                                 "application/dns-json")
            if url == "https://example.com/":
                return Tdox.Page(200, "<title>Example Home</title>", url,
                                 "text/html")
            if url == "https://app.example.com/":
                return Tdox.Page(200, "<title>Example Home</title>", url,
                                 "text/html")
            if url == "https://sa.example.com/":
                return Tdox.Page(200, "<title>Simple Analytics</title>", url,
                                 "text/html")
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "dns_full", new=fake_dns), \
                mock.patch.object(Tdox, "email_policy", new=fake_empty), \
                mock.patch.object(Tdox, "rdap_lookup", new=fake_empty), \
                mock.patch.object(Tdox, "security_txt", new=fake_empty), \
                mock.patch.object(Tdox, "urlscan_domain", new=fake_empty), \
                mock.patch.object(Tdox, "ip_full", new=tracked_ip_full), \
                mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            stream = FakeStream()
            hits = await Tdox.domain_full(None, "example.com", stream)
        direct = [hit for hit in hits if hit.source == "direct-host"]
        self.assertEqual(len(direct), 2)
        by_ip = {hit.title: hit for hit in direct}
        self.assertTrue(by_ip["93.184.216.34"].extra["same_page"])
        self.assertFalse(by_ip["93.184.216.34"].extra["third_party"])
        self.assertIn("same page title", by_ip["93.184.216.34"].detail)
        self.assertFalse(by_ip["80.79.6.54"].extra["same_page"])
        self.assertTrue(by_ip["80.79.6.54"].extra["third_party"])
        self.assertIn("Simple Analytics", by_ip["80.79.6.54"].detail)
        self.assertNotIn("18.172.170.50", by_ip)
        origin = [hit for hit in hits if hit.source == "origin-check"][0]
        self.assertIn("checked 2 non-CDN subdomain host(s), 1 same-page",
                      origin.detail)
        self.assertEqual(ip_calls, ["104.26.15.116", "93.184.216.34"])
        self.assertTrue(ip_calls)
        case = Tdox.Case("c", "example.com", "domain", "")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"], [])
        self.assertIn("Cloudflare CDN edge", dossier["summary"])

    async def test_no_public_direct_host_reports_origin_hidden(self):
        async def fake_dns(session, domain, stream, limiter=None):
            return [Tdox.Hit("dns", "domain", domain, confidence=90,
                             extra={"A": ["104.26.15.116"]})]

        async def fake_empty(*args, **kwargs):
            return []

        async def fake_ip_full(session, ip, stream, limiter=None):
            return [Tdox.Hit("cdn", "ip", ip, confidence=95,
                             extra={"cdn": "Cloudflare",
                                    "origin_hidden": True})]

        async def fake_fetch(session, method, url, **kwargs):
            if "api.hackertarget.com/hostsearch" in url:
                return Tdox.Page(200, "www.example.com,104.26.15.116\n",
                                 url, "text/plain")
            if "rapiddns.io/subdomain/" in url:
                return Tdox.Page(200, "<html>no table</html>", url,
                                 "text/html")
            if "crt.sh" in url:
                return Tdox.Page(200, "[]", url, "application/json")
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "dns_full", new=fake_dns), \
                mock.patch.object(Tdox, "email_policy", new=fake_empty), \
                mock.patch.object(Tdox, "rdap_lookup", new=fake_empty), \
                mock.patch.object(Tdox, "security_txt", new=fake_empty), \
                mock.patch.object(Tdox, "urlscan_domain", new=fake_empty), \
                mock.patch.object(Tdox, "ip_full", new=fake_ip_full), \
                mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.domain_full(None, "example.com", FakeStream())
        self.assertEqual([hit.source for hit in hits
                          if hit.source == "direct-host"], [])
        origin = [hit for hit in hits if hit.source == "origin-check"][0]
        self.assertIn("no public non-CDN subdomain host found",
                      origin.detail)
        self.assertTrue(origin.extra["origin_hidden"])


if __name__ == "__main__":
    unittest.main()
