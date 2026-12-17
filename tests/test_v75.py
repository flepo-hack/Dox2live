"""Search completeness checks for v75: real findings survive the filters."""

import contextlib
import io
import ipaddress
import json
import sys
import tempfile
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


def _doh_answer(record_type, value):
    return json.dumps({"Answer": [{"type": record_type, "data": value}]})


def _doh_empty():
    return json.dumps({"Answer": []})


class RealFindingsTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_non_cdn_ip_keeps_location_ptr_dns_reverse_and_blocklist(
            self):
        ip = "93.184.216.34"
        geo_payloads = {
            "ipwho.is": {
                "success": True, "city": "Norwell",
                "country": "United States", "country_code": "US",
                "connection": {"isp": "Example ISP",
                               "org": "Example ISP", "asn": 64500}},
            "freeipapi.com": {
                "cityName": "Norwell", "regionName": "Massachusetts",
                "countryName": "United States", "countryCode": "US",
                "asn": "AS64500", "asnOrganization": "Example ISP"},
            "ipinfo.io": {
                "city": "Norwell", "region": "Massachusetts",
                "country": "US", "org": "AS64500 Example ISP"},
            "ipapi.co": {
                "city": "Norwell", "region": "Massachusetts",
                "country_name": "United States", "country_code": "US",
                "org": "AS64500 Example ISP", "asn": "AS64500"},
            "get.geojs.io": {
                "city": "Norwell", "region": "Massachusetts",
                "country": "United States", "country_code": "US",
                "organization_name": "Example ISP", "asn": 64500},
            "ip.guide": {
                "ip": ip,
                "location": {"city": "Norwell",
                             "country": "United States"},
                "network": {"autonomous_system": {
                    "organization": "Example ISP", "asn": 64500}}},
        }
        reverse = Tdox._reverse_pointer(ip)

        async def fake_fetch(session, method, url, **kwargs):
            params = kwargs.get("params") or {}
            if "cloudflare-dns.com" in url:
                name = str(params.get("name") or "")
                rtype = str(params.get("type") or "")
                if rtype == "PTR" and name == reverse:
                    return Tdox.Page(
                        200, _doh_answer(12, "host.example.net."), url,
                        "application/dns-json")
                if rtype == "A" and name == "host.example.net":
                    return Tdox.Page(
                        200, _doh_answer(1, ip), url,
                        "application/dns-json")
                if rtype == "A" and name.endswith(".zen.spamhaus.org"):
                    return Tdox.Page(
                        200, _doh_answer(1, "127.0.0.2"), url,
                        "application/dns-json")
                return Tdox.Page(200, _doh_empty(), url,
                                 "application/dns-json")
            if "internetdb.shodan.io" in url:
                return Tdox.Page(200, json.dumps({
                    "ports": [80, 443],
                    "hostnames": ["host.example.net"],
                    "tags": ["web"], "vulns": []}), url,
                    "application/json")
            if "api.greynoise.io" in url:
                return Tdox.Page(200, json.dumps({
                    "ip": ip, "classification": "benign",
                    "noise": False, "riot": False, "name": "Example"}),
                    url, "application/json")
            if "rapiddns.io/sameip/" in url:
                return Tdox.Page(200, (
                    "<table><tr><td>other.example.org</td>"
                    "<td>93.184.216.34</td></tr></table>"), url,
                    "text/html")
            for marker, payload in geo_payloads.items():
                if marker in url:
                    return Tdox.Page(200, json.dumps(payload), url,
                                     "application/json")
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            stream = FakeStream()
            hits = await Tdox.ip_full(None, ip, stream)
        sources = [hit.source for hit in hits]
        for source in ("geo-consensus", "dns", "shodan", "greynoise",
                       "rapiddns", "dnsbl"):
            self.assertIn(source, sources)
        self.assertNotIn("cdn", sources)
        ptr = next(hit for hit in hits
                   if hit.source == "dns" and hit.kind == "ptr")
        self.assertIn("host.example.net", ptr.detail)
        host_dns = next(hit for hit in hits
                        if hit.source == "dns"
                        and hit.title == "host.example.net")
        self.assertEqual(host_dns.extra["A"], [ip])
        consensus = next(hit for hit in hits
                         if hit.source == "geo-consensus")
        self.assertEqual(consensus.extra["location"], "Norwell, United States")
        self.assertNotIn("cdn", consensus.extra)
        self.assertTrue(any(hit.source == "rapiddns"
                            and hit.title == "other.example.org"
                            for hit in hits))
        self.assertTrue(any(hit.source == "dnsbl" for hit in hits))
        case = Tdox.Case("c", ip, "ip", "")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual([row["value"] for row in dossier["locations"]],
                         ["Norwell, United States"])
        self.assertIn("network estimate", dossier["geo_note"])
        self.assertNotIn("CDN edge", dossier["geo_note"])

    async def test_non_cdn_domain_keeps_raw_geo_but_not_identity_location(
            self):
        domain = "example.org"
        ip_full_calls = []

        async def fake_dns(session, value, stream, limiter=None):
            return [Tdox.Hit(
                "dns", "domain", value, confidence=90,
                detail="A=93.184.216.34, 93.184.216.35",
                extra={"A": ["93.184.216.34", "93.184.216.35"]})]

        async def fake_email_policy(session, value, stream, limiter=None):
            return [
                Tdox.Hit("email-policy", "domain", value, confidence=82,
                         detail="spf=-all", extra={"spf_ips": ["8.8.4.4"]}),
                Tdox.Hit("spf-ip", "ip", "8.8.4.4", confidence=85,
                         detail="authorized email sender IP in SPF",
                         extra={"A": ["8.8.4.4"], "ip": "8.8.4.4",
                                "infra": True, "not_site_ip": True}),
            ]

        async def fake_urlscan(session, value, stream, limiter=None):
            return [
                Tdox.Hit("urlscan", "scan", value, confidence=80,
                         detail="scans=1  server=nginx", extra={"A": ["8.8.8.8"]}),
                Tdox.Hit("urlscan-ip", "ip", "8.8.8.8", confidence=75,
                         detail="page IP in 1 public scan(s)",
                         extra={"A": ["8.8.8.8"]}),
            ]

        async def fake_empty(*args, **kwargs):
            return []

        async def fake_ip_full(session, ip, stream, limiter=None):
            ip_full_calls.append(ip)
            return [Tdox.Hit(
                "geo-consensus", "ip", ip, confidence=80,
                detail="Norwell, United States",
                extra={"city": "Norwell", "country": "United States",
                       "country_code": "US",
                       "location": "Norwell, United States"})]

        async def fake_fetch(session, method, url, **kwargs):
            if "crt.sh" in url:
                return Tdox.Page(200, "[]", url, "application/json")
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "dns_full", new=fake_dns), \
                mock.patch.object(Tdox, "email_policy",
                                  new=fake_email_policy), \
                mock.patch.object(Tdox, "urlscan_domain", new=fake_urlscan), \
                mock.patch.object(Tdox, "rdap_lookup", new=fake_empty), \
                mock.patch.object(Tdox, "security_txt", new=fake_empty), \
                mock.patch.object(Tdox, "ip_full", new=fake_ip_full), \
                mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.domain_full(None, domain, FakeStream())
        # Only real DNS A addresses are enriched, never SPF or urlscan IPs.
        self.assertEqual(ip_full_calls,
                         ["93.184.216.34", "93.184.216.35"])
        sources = [hit.source for hit in hits]
        self.assertIn("spf-ip", sources)
        self.assertIn("urlscan-ip", sources)
        self.assertIn("geo-consensus", sources)
        self.assertNotIn("cdn", sources)
        self.assertNotIn("direct-host", sources)
        self.assertNotIn("origin-check", sources)
        self.assertTrue(any(hit.source == "geo-consensus"
                            and "Norwell" in hit.detail for hit in hits))
        case = Tdox.Case("c", domain, "domain", "")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"], [])
        self.assertNotIn("Norwell", dossier["summary"])
        self.assertEqual(dossier["geo_note"], "")

    async def test_urlscan_mixed_scans_keeps_clean_ip(self):
        payload = {"results": [
            {"page": {"domain": "example.org", "ip": "104.26.15.116",
                      "server": "cloudflare",
                      "asnname": "CLOUDFLARENET - Cloudflare, Inc."},
             "task": {"url": "https://example.org/"}},
            {"page": {"domain": "example.org", "ip": "93.184.216.34",
                      "server": "nginx", "asnname": "EXAMPLE-AS"},
             "task": {"url": "https://example.org/"}},
        ]}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.urlscan_domain(
                None, "example.org", FakeStream())
        self.assertEqual([hit.source for hit in hits],
                         ["urlscan", "urlscan-ip"])
        self.assertEqual(hits[0].extra["cdn"], "Cloudflare")
        # The CDN summary must not mark a clean IP as a CDN address.
        self.assertEqual(hits[0].extra["A"], [])
        self.assertEqual(hits[1].title, "93.184.216.34")
        # The clean IP is not falsely marked as a CDN address.
        self.assertEqual(Tdox._cdn_ips_from_hits(hits), set())


class OriginFallbackTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_rapiddns_finds_origin_when_hostsearch_only_has_cdn_edges(
            self):
        fetch_calls = []
        ip_calls = []

        async def fake_fetch(session, method, url, **kwargs):
            fetch_calls.append(url)
            params = kwargs.get("params") or {}
            if "api.hackertarget.com/hostsearch" in url:
                return Tdox.Page(200, (
                    "trk.example.org,18.172.170.50\n"
                    "v6.example.org,2606:4700:4700::1111\n"), url,
                    "text/plain")
            if "rapiddns.io/subdomain/" in url:
                return Tdox.Page(200, (
                    "<table>"
                    "<tr><td>origin.example.org</td><td>A</td>"
                    "<td>300</td></tr>"
                    "</table>"), url, "text/html")
            if "cloudflare-dns.com" in url:
                name = str(params.get("name") or "")
                rtype = str(params.get("type") or "")
                if rtype == "PTR" and name == Tdox._reverse_pointer(
                        "18.172.170.50"):
                    return Tdox.Page(200, json.dumps({"Answer": [
                        {"type": 12, "data":
                         "server-18-172-170-50.sea73.r.cloudfront.net."}
                    ]}), url, "application/dns-json")
                if rtype == "A" and name == "origin.example.org":
                    return Tdox.Page(
                        200, _doh_answer(1, "93.184.216.34"), url,
                        "application/dns-json")
                return Tdox.Page(200, _doh_empty(), url,
                                 "application/dns-json")
            if url == "https://example.org/":
                return Tdox.Page(200, "<title>Example Home</title>", url,
                                 "text/html")
            if url == "https://origin.example.org/":
                return Tdox.Page(200, "<title>Example Home</title>", url,
                                 "text/html")
            return Tdox.Page(404, "", url, "text/plain")

        async def fake_ip_full(session, ip, stream, limiter=None):
            ip_calls.append(ip)
            return [Tdox.Hit(
                "geo-consensus", "ip", ip, confidence=80,
                detail="Norwell, United States",
                extra={"city": "Norwell", "country": "United States",
                       "country_code": "US",
                       "location": "Norwell, United States"})]

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "ip_full", new=fake_ip_full):
            hits = await Tdox._discover_direct_hosts(
                None, "example.org", FakeStream(), None, [], "Cloudflare")
        direct = [hit for hit in hits if hit.source == "direct-host"]
        self.assertEqual([hit.extra["host"] for hit in direct],
                         ["origin.example.org"])
        self.assertTrue(direct[0].extra["same_page"])
        self.assertFalse(direct[0].extra["unconfirmed"])
        origin = next(hit for hit in hits
                      if hit.source == "origin-check")
        self.assertIn("checked 1 non-CDN subdomain host(s), 1 same-page",
                      origin.detail)
        self.assertEqual(ip_calls, ["93.184.216.34"])
        self.assertEqual(
            sum("rapiddns.io/subdomain/" in url for url in fetch_calls), 1)
        self.assertFalse(any("trk.example.org" in hit.url for hit in direct))

    async def test_unconfirmed_direct_host_is_shown_but_not_followed(self):
        hit = Tdox.Hit(
            "direct-host", "ip", "93.184.216.34",
            detail=("direct host for origin.example.org — published DNS "
                    "address (not confirmed origin)"),
            url="https://origin.example.org/", confidence=70,
            extra={"domain": "example.org", "host": "origin.example.org",
                   "A": ["93.184.216.34"], "ip": "93.184.216.34",
                   "direct_host": True, "same_page": None,
                   "third_party": None, "unconfirmed": True,
                   "not_origin_proof": True})
        buckets = Tdox._pivot_buckets([hit])
        self.assertEqual(buckets["ip"], [])
        self.assertEqual(buckets["domain"], [])
        self.assertEqual(buckets["url"], [])
        candidates = Tdox.trace_candidates([hit], "example.org")
        self.assertEqual(candidates["ip"], [])
        self.assertEqual(candidates["domain"], [])
        self.assertEqual(candidates["url"], [])

    def test_title_match_is_helpful_but_not_too_loose(self):
        self.assertTrue(Tdox._titles_match("Example — Home",
                                           "Example - Home"))
        self.assertTrue(Tdox._titles_match("Example Shop",
                                           "Example Shop Online"))
        self.assertFalse(Tdox._titles_match("Simple Analytics",
                                            "Example Home"))
        self.assertFalse(Tdox._titles_match("Home", "Homepage"))
        self.assertFalse(Tdox._titles_match("", "Example"))
        self.assertFalse(Tdox._titles_match("Example", ""))


class UrlAndPtrTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_url_full_finds_title_contacts_and_clean_page_ip(self):
        url = "https://example.org/start"

        async def fake_fetch(session, method, target, **kwargs):
            if target == url:
                return Tdox.Page(200, (
                    "<html><head><title>Example Page</title></head>"
                    "<body><h1>Hello</h1>"
                    "<a href='https://northwind.dev/about'>About</a>"
                    "<p>Contact contact@northwind.dev</p>"
                    "<p>Edge 104.26.15.116 and origin 93.184.216.34</p>"
                    "<p>IPv6 edge 2606:4700:4700::1111</p>"
                    "</body></html>"), url, "text/html")
            return Tdox.Page(404, "", target, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.url_full(None, url, FakeStream())
        sources = [hit.source for hit in hits]
        self.assertIn("web", sources)
        self.assertIn("contacts", sources)
        self.assertIn("page-ip", sources)
        web = next(hit for hit in hits if hit.source == "web")
        self.assertIn("Example Page", web.detail)
        self.assertIn("https://northwind.dev/about", web.extra["links"])
        self.assertEqual([hit.title for hit in hits
                          if hit.source == "contacts"],
                         ["contact@northwind.dev"])
        self.assertEqual([hit.title for hit in hits
                          if hit.source == "page-ip"],
                         ["93.184.216.34"])
        candidates = Tdox.trace_candidates(hits, url)
        self.assertIn("contact@northwind.dev",
                      [item["value"] for item in candidates["email"]])
        self.assertIn("93.184.216.34",
                      [item["value"] for item in candidates["ip"]])

    async def test_reverse_dns_uses_ipv6_ptr_name(self):
        calls = []
        expected = ipaddress.ip_address(
            "2606:4700:4700::1111").reverse_pointer

        async def fake_doh(session, name, rtype, limiter=None):
            calls.append((name, rtype))
            return ["host.example.net"] if rtype == "PTR" else []

        with mock.patch.object(Tdox, "doh_query", side_effect=fake_doh):
            hits = await Tdox.reverse_dns(
                None, "2606:4700:4700::1111", FakeStream())
        self.assertEqual(calls, [(expected, "PTR")])
        self.assertTrue(expected.endswith(".ip6.arpa"))
        self.assertEqual(Tdox._reverse_pointer("2606:4700:4700::1111"),
                         expected)
        self.assertEqual(hits[0].detail, "ptr=host.example.net")
        self.assertEqual(hits[0].extra["links"],
                         ["https://host.example.net"])

    async def test_ipv6_cloudflare_edge_is_cdn_without_network_calls(self):
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            raise AssertionError("CDN edge IP must not trigger lookups")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.ip_full(
                None, "2606:4700:4700::1111", FakeStream())
        self.assertEqual(calls, [])
        self.assertEqual([hit.source for hit in hits], ["cdn"])
        self.assertEqual(hits[0].extra["cdn"], "Cloudflare")
        case = Tdox.Case("c", "2606:4700:4700::1111", "ip", "")
        case.hits = hits
        self.assertEqual(Tdox.build_identity(case)["locations"], [])


class ExportCompletenessTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg
        self.tmp.cleanup()

    def _case(self):
        cdn = Tdox.Hit(
            "cdn", "ip", "104.26.15.116", confidence=95,
            detail=("Cloudflare CDN edge — shared proxy address, not the "
                    "user's IP; origin not public; no location claimed"),
            url="https://www.cloudflare.com/ips/",
            extra={"cdn": "Cloudflare", "edge": True, "origin_hidden": True,
                   "location_is_datacenter": True})
        direct = Tdox.Hit(
            "direct-host", "ip", "93.184.216.34", confidence=82,
            detail=("direct host for origin.example.org — same page title "
                    "as example.org (likely site host, not proof of origin)"),
            url="https://origin.example.org/",
            extra={"domain": "example.org", "host": "origin.example.org",
                   "A": ["93.184.216.34"], "ip": "93.184.216.34",
                   "direct_host": True, "same_page": True,
                   "third_party": False, "unconfirmed": False,
                   "not_origin_proof": True})
        origin = Tdox.Hit(
            "origin-check", "domain", "example.org", confidence=60,
            detail=("Cloudflare hides the origin; checked 1 non-CDN "
                    "subdomain host(s), 1 same-page"),
            extra={"domain": "example.org", "origin_hidden": True,
                   "cdn": "Cloudflare",
                   "direct_hosts": ["origin.example.org"],
                   "same_page_hosts": ["origin.example.org"],
                   "location_is_datacenter": True})
        spf = Tdox.Hit(
            "spf-ip", "ip", "54.240.0.0", confidence=85,
            detail=("authorized email sender IP in example.org SPF "
                    "(mail infrastructure, not site IP)"),
            extra={"A": ["54.240.0.0"], "ip": "54.240.0.0",
                   "domain": "example.org", "infra": True,
                   "not_site_ip": True})
        case = Tdox.Case("case-search", "example.org", "domain",
                         "2026-12-17 12:00:00")
        case.hits = [cdn, direct, origin, spf]
        return case

    def test_dossier_and_exports_keep_new_findings_and_hide_cdn_location(
            self):
        case = self._case()
        case.dossier = Tdox.build_identity(case)
        self.assertTrue(case.dossier["found"])
        self.assertEqual(case.dossier["locations"], [])
        self.assertIn("Cloudflare CDN edge", case.dossier["summary"])

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            Tdox.render_dossier(case)
        self.assertIn("Cloudflare CDN edge", out.getvalue())
        self.assertNotIn("104.26.15.116", out.getvalue().split("identity")[0])

        json_path = Tdox.export_case(case, self.dir / "case.json")
        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(data["dossier"]["locations"], [])
        by_source = {hit["source"]: hit for hit in data["hits"]}
        for source in ("cdn", "direct-host", "origin-check", "spf-ip"):
            self.assertIn(source, by_source)
        self.assertTrue(by_source["direct-host"]["extra"]["same_page"])
        self.assertFalse(by_source["direct-host"]["extra"]["unconfirmed"])
        self.assertTrue(by_source["spf-ip"]["extra"]["infra"])
        self.assertEqual(by_source["cdn"]["extra"]["cdn"], "Cloudflare")
        self.assertEqual(by_source["origin-check"]["extra"]["cdn"],
                         "Cloudflare")

        csv_path = Tdox.export_csv(case.hits, self.dir / "hits.csv",
                                   target="example.org")
        csv_text = csv_path.read_text(encoding="utf-8")
        for source in ("cdn", "direct-host", "origin-check", "spf-ip"):
            self.assertIn(source, csv_text)
        self.assertIn("origin.example.org", csv_text)

        md_path = Tdox.export_markdown(case, None, self.dir / "case.md")
        md_text = md_path.read_text(encoding="utf-8")
        for text in ("Cloudflare CDN edge", "direct-host", "origin-check",
                     "spf-ip", "origin.example.org"):
            self.assertIn(text, md_text)

        html_path = Tdox.export_html(case, None, self.dir / "case.html")
        html_text = html_path.read_text(encoding="utf-8")
        for text in ("Cloudflare CDN edge", "direct-host", "origin-check",
                     "spf-ip", "origin.example.org"):
            self.assertIn(text, html_text)


class QuietOutputTests(unittest.TestCase):

    class DummySession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR)
        Tdox.OUTDIR = self.dir
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               per_host=2, rate=4.0)

    def tearDown(self):
        Tdox.CFG, Tdox.OUTDIR = self.old
        self.tmp.cleanup()

    def _run(self, func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = func(*args, **kwargs)
        return rc, out.getvalue(), err.getvalue()

    def test_quiet_tool_still_shows_found_result_without_export(self):
        async def fake(session, target, stream, limiter):
            return [Tdox.Hit("github", "profile", target, confidence=95,
                             detail="name=The Octocat")]

        spec = {"kinds": ("username",), "help": "test tool", "func": fake}
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()), \
                mock.patch.object(Tdox, "clear_screen"):
            rc, out, err = self._run(Tdox.run_tool, "fake", "alice",
                                     "username")
        self.assertEqual(rc, 0, err)
        self.assertIn("CASE:", out)
        self.assertIn("TARGET: alice", out)
        self.assertIn("GITHUB", out)

    def test_quiet_tool_with_json_file_keeps_console_clean(self):
        async def fake(session, target, stream, limiter):
            return [Tdox.Hit("github", "profile", target, confidence=95)]

        spec = {"kinds": ("username",), "help": "test tool", "func": fake}
        path = self.dir / "tool.json"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               per_host=2, rate=4.0, json_out=str(path))
        with mock.patch.dict(Tdox.TOOLKIT, {"fake": spec}), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=Tdox._NullAsync()), \
                mock.patch.object(Tdox, "clear_screen"):
            rc, out, err = self._run(Tdox.run_tool, "fake", "alice",
                                     "username")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(path.read_text())["target"], "alice")

    def test_quiet_trace_still_shows_board_without_export(self):
        hit = Tdox.Hit("github", "profile", "alice", confidence=95,
                       detail="name=Alice")

        async def fake_chain(session, target, target_type, stream,
                             limiter, depth, deep):
            return [hit], [{"kind": "username", "value": "alice",
                            "depth": 0, "hits": [{"source": "github",
                                                 "title": "alice",
                                                 "detail": "name=Alice"}],
                            "total_hits": 1}]

        with mock.patch.object(Tdox.aiohttp, "ClientSession",
                               return_value=self.DummySession()), \
                mock.patch.object(Tdox, "trace_chain", new=fake_chain), \
                mock.patch.object(Tdox, "export_hits_csv"), \
                mock.patch.object(Tdox, "clear_screen"):
            rc, out, err = self._run(Tdox.trace_command,
                                     "alice", "username", 1)
        self.assertEqual(rc, 0, err)
        self.assertIn("CASE:", out)
        self.assertIn("TARGET: alice", out)
        self.assertIn("GITHUB", out)


if __name__ == "__main__":
    unittest.main()
