"""Bio-link following, IP geo consensus and the self updater."""

import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import Tdox


def guns_body() -> str:
    payload = {"data": {"username": "alice", "config": {
        "display_name": "Alice Doe",
        "description": "hi guns.lol/alice",
        "location": "Helsinki, Finland",
        "socials": [
            {"social": "github", "value": "alice"},
            {"social": "email",
             "value": base64.b64encode(b"alice@example.dev").decode()},
            {"social": "custom", "value": "https://alice.example"},
        ]}}}
    return ('<html><head><title>@alice</title></head><body>'
            '<script>self.__next_f.push([1,'
            + json.dumps(json.dumps(payload)) + '])</script></body></html>')


def linktree_body() -> str:
    payload = {"props": {"pageProps": {
        "account": {"pageTitle": "Alice", "description": "bio",
                    "username": "alice"},
        "links": [{"url": "https://alice.example"}],
        "socialLinks": [{"url": "https://github.com/alice"}]}}}
    return ('<script id="__NEXT_DATA__" type="application/json">'
            + json.dumps(payload) + '</script>')


def beacons_body() -> str:
    payload = {"@context": "https://schema.org", "@type": "ProfilePage",
               "name": "Alice", "description": "bio",
               "mainEntity": {"@type": "Person", "identifier": "alice",
                              "sameAs": ["https://instagram.com/alice"]}}
    return ('<script type="application/ld+json">'
            + json.dumps(payload) + '</script>')


def update_source(version: str = "44.0") -> str:
    return ('#!/usr/bin/env python3\n'
            f'VERSION = "{version}"\n'
            'def main(argv=None):\n'
            '    return 0\n'
            + '# padding\n' * 300)


class ConnectionTests(unittest.TestCase):

    def test_a_domain_connection_becomes_a_page(self):
        self.assertEqual(Tdox.connection_url("domain", "guns.lol"),
                         "https://guns.lol")
        self.assertEqual(
            Tdox.connection_url("domain", "", "https://guns.lol/alice"),
            "https://guns.lol/alice")
        self.assertEqual(Tdox.connection_url("unknown", "guns.lol"),
                         "https://guns.lol")

    def test_a_plain_name_is_still_not_a_url(self):
        self.assertEqual(Tdox.connection_url("unknown", "alice"), "")

    def test_known_services_keep_their_template(self):
        self.assertEqual(Tdox.connection_url("github", "alice"),
                         "https://github.com/alice")
        self.assertEqual(Tdox.connection_url("bluesky", "alice"),
                         "https://bsky.app/profile/alice")


class BioUrlTests(unittest.TestCase):

    def test_bare_and_full_bio_links_are_found(self):
        found = Tdox.extract_bio_urls(
            "hi guns.lol/alice and https://linktr.ee/bob")
        self.assertIn("https://guns.lol/alice", found)
        self.assertIn("https://linktr.ee/bob", found)

    def test_a_bio_url_reaches_the_card_links(self):
        hit = Tdox.Hit("discord-profile", "discord", "alice",
                       extra={"bio": "more at guns.lol/alice"})
        self.assertIn("https://guns.lol/alice", Tdox._identity_links(hit))

    def test_platform_handles_are_read(self):
        self.assertEqual(Tdox._handle_from_url("https://tiktok.com/@alice"),
                         "alice")
        self.assertEqual(
            Tdox._handle_from_url("https://youtube.com/@alice"), "alice")
        self.assertEqual(
            Tdox._handle_from_url("https://reddit.com/user/alice"), "alice")
        self.assertEqual(
            Tdox._handle_from_url("https://bsky.app/profile/alice"),
            "alice")

    def test_a_bio_hub_is_a_page_not_a_handle(self):
        self.assertEqual(Tdox._handle_from_url("https://guns.lol/alice"), "")

    def test_a_fediverse_handle_is_not_an_email(self):
        hit = Tdox.Hit("web-profile", "profile", "x",
                       extra={"emails": ["alice@mastodon.social"]})
        self.assertEqual(Tdox._identity_emails(hit), [])

    def test_page_links_read_single_quotes_and_title_attributes(self):
        body = ("<a href='https://github.com/alice'>gh</a>"
                "<a href='https://allmylinks.com/link/out?id=1' "
                "title='https://alice.example'>site</a>")
        links = Tdox._page_links(body, "https://allmylinks.com/alice")
        self.assertIn("https://github.com/alice", links)
        self.assertIn("https://alice.example", links)


class ProfileParserTests(unittest.TestCase):

    def test_guns_lol_flight_data(self):
        profile = Tdox.parse_guns_lol(guns_body())
        self.assertTrue(profile["_has_config"])
        self.assertEqual(profile["name"], "Alice Doe")
        self.assertEqual(profile["location"], "Helsinki, Finland")
        self.assertIn("alice@example.dev", profile["emails"])
        self.assertIn("https://github.com/alice", profile["links"])
        self.assertIn("https://alice.example", profile["links"])

    def test_linktree_next_data(self):
        profile = Tdox.parse_linktree(linktree_body())
        self.assertEqual(profile["name"], "Alice")
        self.assertIn("https://alice.example", profile["links"])
        self.assertIn("https://github.com/alice", profile["links"])

    def test_beacons_json_ld(self):
        profile = Tdox.parse_beacons(beacons_body())
        self.assertEqual(profile["name"], "Alice")
        self.assertIn("https://instagram.com/alice", profile["links"])

    def test_a_missing_guns_profile_is_not_a_hit(self):
        profile = Tdox.parse_guns_lol("<html><title>guns.lol</title></html>")
        self.assertFalse(profile["_has_config"])


class BioLookupTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_guns_page_becomes_an_identity_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, guns_body(), url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.bio_link_lookup(
                None, "https://guns.lol/alice", Tdox.Stream())
        self.assertEqual(hits[0].source, "guns.lol")
        self.assertEqual(hits[0].extra["name"], "Alice Doe")
        self.assertEqual(hits[0].extra["location"], "Helsinki, Finland")
        self.assertIn("alice@example.dev", hits[0].extra["emails"])
        self.assertIn("alice", hits[0].extra["usernames"])

    async def test_a_generic_site_keeps_its_name_and_links(self):
        body = ('<html><head><meta property="og:description" content="bio">'
                '</head><body><h1>Alice Doe</h1>'
                '<a href="https://github.com/alice">gh</a></body></html>')

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.bio_link_lookup(
                None, "https://alice.example", Tdox.Stream())
        self.assertEqual(hits[0].source, "web-profile")
        self.assertEqual(hits[0].extra["name"], "Alice Doe")
        self.assertIn("https://github.com/alice", hits[0].extra["links"])

    async def test_linktree_page_is_read(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, linktree_body(), url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.bio_link_lookup(
                None, "https://linktr.ee/alice", Tdox.Stream())
        self.assertEqual(hits[0].source, "bio-link")
        self.assertEqual(hits[0].extra["name"], "Alice")
        self.assertIn("https://alice.example", hits[0].extra["links"])

    async def test_a_404_is_not_a_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(404, "missing", url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.bio_link_lookup(
                None, "https://guns.lol/nobody", Tdox.Stream())
        self.assertEqual(hits, [])

    async def test_solo_api_gives_name_and_place(self):
        api = {"name": "Alice", "bio": "bio", "location": "Helsinki",
               "avatar": ""}
        page = '<a href="https://github.com/alice">gh</a>'

        async def fake_fetch(session, method, url, **kwargs):
            if "api.solo.to" in url:
                return Tdox.Page(200, json.dumps(api), url,
                                 "application/json")
            return Tdox.Page(200, page, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.solo_lookup(None, "alice", Tdox.Stream())
        self.assertEqual(hits[0].source, "solo.to")
        self.assertEqual(hits[0].extra["name"], "Alice")
        self.assertEqual(hits[0].extra["location"], "Helsinki")
        self.assertIn("https://github.com/alice", hits[0].extra["links"])

    async def test_bio_hub_check_asks_both_hubs(self):
        async def fake_bio(session, url, stream, limiter=None):
            return [Tdox.Hit("guns.lol", "profile:social", "Alice")]

        async def fake_solo(session, username, stream, limiter=None):
            return [Tdox.Hit("solo.to", "profile:social", "Alice")]

        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_bio), \
                mock.patch.object(Tdox, "solo_lookup", side_effect=fake_solo):
            hits = await Tdox.bio_hub_check(None, "alice", Tdox.Stream())
        self.assertEqual([hit.source for hit in hits],
                         ["guns.lol", "solo.to"])


class DiscordDomainTests(unittest.IsolatedAsyncioTestCase):

    async def test_a_domain_connection_is_read(self):
        calls = []

        async def fake_bio(session, url, stream, limiter=None):
            calls.append(url)
            return [Tdox.Hit("bio-link", "profile:social", "Alice")]

        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_bio):
            hits = await Tdox._lookup_connection(
                None, "domain", "guns.lol", "", Tdox.Stream())
        self.assertEqual(calls, ["https://guns.lol"])
        self.assertEqual(hits[0].source, "discord-link")
        self.assertEqual(hits[1].source, "bio-link")


class FollowTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_a_bio_hub_is_followed_as_a_url(self):
        hit = Tdox.Hit("discord-profile", "discord", "alice",
                       extra={"links": ["https://guns.lol/alice"]})
        found = Tdox.trace_candidates([hit], target="alice")
        self.assertIn("https://guns.lol/alice",
                      [row["value"] for row in found["url"]])
        self.assertEqual(found["domain"], [])

    def test_a_bio_hub_is_not_a_domain_pivot(self):
        hit = Tdox.Hit("discord-profile", "discord", "alice",
                       extra={"links": ["https://guns.lol/alice"]})
        self.assertEqual(Tdox._pivot_buckets([hit])["domain"], [])

    async def test_follow_bio_links_skips_platform_pages(self):
        calls = []

        async def fake_bio(session, url, stream, limiter=None):
            calls.append(url)
            return []

        hit = Tdox.Hit("github", "profile", "alice",
                       extra={"links": ["https://github.com/alice",
                                        "https://guns.lol/alice",
                                        "https://linktr.ee/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_bio):
            await Tdox.follow_bio_links(None, [hit], Tdox.Stream())
        self.assertEqual(calls, ["https://guns.lol/alice",
                                 "https://linktr.ee/alice"])

    async def test_auto_pivot_crawls_a_bio_link(self):
        calls = []

        async def fake_bio(session, url, stream, limiter=None):
            calls.append(url)
            return []

        hit = Tdox.Hit("discord-profile", "discord", "alice",
                       extra={"links": ["https://guns.lol/alice"]})
        with mock.patch.object(Tdox, "bio_link_lookup",
                               side_effect=fake_bio):
            await Tdox.auto_pivot(None, [hit], Tdox.Stream(), crawl=1)
        self.assertEqual(calls, ["https://guns.lol/alice"])

    def test_identity_pass_asks_the_bio_hubs(self):
        self.assertIn("bio_hub_check", Tdox.__dict__)
        self.assertIn("bio_hub_check",
                      __import__("inspect").getsource(Tdox.identity_pass))
        self.assertIn("bio_hub_check",
                      __import__("inspect").getsource(Tdox.run_case))
        self.assertIn("guns.lol", Tdox.HUB_HOSTS)
        self.assertIn("solo.to", Tdox.HUB_HOSTS)


class GeoConsensusTests(unittest.TestCase):

    def rows(self):
        return [
            {"source": "ipwhois", "city": "San Jose",
             "country": "United States", "country_code": "US"},
            {"source": "ip-api", "city": "Ashburn",
             "country": "United States", "country_code": "US",
             "flags": ["hosting"]},
            {"source": "ipinfo", "city": "Mountain View", "country": "",
             "country_code": "US"},
            {"source": "ipapi.co", "city": "Mountain View",
             "country": "United States", "country_code": "US"},
            {"source": "geojs", "city": "", "country": "United States",
             "country_code": "US"},
            {"source": "ipapi.is", "city": "Mountain View",
             "country": "United States", "country_code": ""},
        ]

    def test_the_majority_city_wins(self):
        result = Tdox.geo_consensus(self.rows())
        self.assertEqual(result["city"], "Mountain View")
        self.assertEqual(result["country"], "United States")
        self.assertEqual(result["location"], "Mountain View, United States")
        self.assertEqual(result["agreement"]["city"], 3)
        self.assertEqual(result["agreement"]["city_total"], 5)
        self.assertGreaterEqual(result["confidence"], 80)

    def test_disagreement_is_visible(self):
        result = Tdox.geo_consensus(self.rows())
        self.assertIn("Ashburn (1)", result["alternatives"])
        self.assertIn("San Jose (1)", result["alternatives"])

    def test_proxy_flags_mark_an_exit_node(self):
        result = Tdox.geo_consensus(self.rows())
        self.assertTrue(result["exit_node"])
        self.assertIn("hosting", result["flags"])

    def test_a_split_city_is_hidden(self):
        result = Tdox.geo_consensus([
            {"source": "a", "city": "Phoenix",
             "country": "United States", "country_code": "US"},
            {"source": "b", "city": "Washington",
             "country": "United States", "country_code": "US"}])
        self.assertEqual(result["city"], "")
        self.assertTrue(result["city_uncertain"])
        self.assertEqual(result["location"], "United States")
        self.assertIn("Phoenix (1)", result["alternatives"])

    def test_one_provider_is_only_a_lead(self):
        result = Tdox.geo_consensus([
            {"source": "ipwhois", "city": "Helsinki",
             "country": "Finland", "country_code": "FI"}])
        self.assertEqual(result["confidence"], 60)

    def test_provider_parsers(self):
        self.assertEqual(
            Tdox.parse_ip_api_geo({"status": "success", "city": "X",
                                   "country": "Y", "countryCode": "YY",
                                   "proxy": True})["flags"], ["proxy"])
        self.assertEqual(
            Tdox.parse_ipwhois_geo({"success": True, "city": "X",
                                    "country": "Y", "country_code": "YY",
                                    "connection": {"isp": "Z"}})["isp"], "Z")
        self.assertIsNone(Tdox.parse_ipinfo_geo({"error": True}))


class IpCardTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_ip_full_votes_and_the_card_uses_one_place(self):
        payloads = {
            "ipwho.is": {"success": True, "city": "San Jose",
                         "country": "United States", "country_code": "US",
                         "connection": {"isp": "Google"}},
            "ip-api.com": {"status": "success", "city": "Ashburn",
                           "country": "United States", "countryCode": "US",
                           "hosting": True},
            "ipinfo.io": {"city": "Mountain View", "country": "US"},
            "ipapi.co": {"city": "Mountain View",
                         "country_name": "United States",
                         "country_code": "US"},
            "geojs.io": {"country": "United States", "country_code": "US"},
            "api.ipapi.is": {"city": "Mountain View",
                             "country": "United States"},
        }

        async def fake_fetch(session, method, url, **kwargs):
            for marker, payload in payloads.items():
                if marker in url:
                    return Tdox.Page(200, json.dumps(payload), url,
                                     "application/json")
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.ip_full(None, "8.8.8.8", Tdox.Stream())
        consensus = [hit for hit in hits if hit.source == "geo-consensus"]
        self.assertEqual(len(consensus), 1)
        self.assertEqual(consensus[0].extra["location"],
                         "Mountain View, United States")
        self.assertGreaterEqual(consensus[0].confidence, 80)

        case = Tdox.Case(case_id="t", target="8.8.8.8", target_type="ip",
                         created="")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual([row["value"] for row in dossier["locations"]],
                         ["Mountain View, United States"])
        self.assertIn("network estimate", dossier["geo_note"])
        self.assertIn("network estimate", dossier["verdict"])

    async def test_card_confidence_follows_the_vote(self):
        hit = Tdox.Hit("geo-consensus", "ip", "1.1.1.1", confidence=70,
                       extra={"city": "", "country": "United States",
                              "city_uncertain": True})
        case = Tdox.Case(case_id="t", target="1.1.1.1", target_type="ip",
                         created="")
        case.hits = [hit]
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["locations"][0]["value"], "United States")
        self.assertLessEqual(dossier["locations"][0]["confidence"], 70)
        self.assertIn("disagree on the city", dossier["geo_note"])

    async def test_a_server_place_stays_off_a_person_card(self):
        hit = Tdox.Hit("geo-consensus", "ip", "8.8.8.8",
                       extra={"city": "Mountain View",
                              "country": "United States"})
        case = Tdox.Case(case_id="t", target="alice",
                         target_type="username", created="")
        case.hits = [hit]
        self.assertEqual(Tdox.build_identity(case)["locations"], [])


class UpdaterTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_outdir = Tdox.OUTDIR
        self.old_cfg = Tdox.CFG
        Tdox.OUTDIR = Path(self.tmp.name)
        Tdox.CFG = Tdox.Config(quiet=True)

    def tearDown(self):
        Tdox.OUTDIR = self.old_outdir
        Tdox.CFG = self.old_cfg
        self.tmp.cleanup()

    def test_state_roundtrip(self):
        Tdox.write_updater_state({"enabled": True, "last_check": 12.0,
                                  "last_sha": "a" * 40})
        state = Tdox.read_updater_state()
        self.assertTrue(state["enabled"])
        self.assertEqual(state["last_sha"], "a" * 40)

    def test_an_older_commit_does_not_replace_a_newer_build(self):
        self.assertFalse(Tdox._remote_is_newer("2020-01-01T00:00:00Z"))
        self.assertTrue(Tdox._remote_is_newer("2030-01-01T00:00:00Z"))

    def test_validate_rejects_broken_files(self):
        with self.assertRaises(ValueError):
            Tdox.validate_update_source("print(1)")
        with self.assertRaises(ValueError):
            Tdox.validate_update_source(update_source("42.0"))
        broken = update_source().replace("def main(", "def main(")
        broken = broken.replace("return 0", "return 0 (")
        with self.assertRaises(ValueError):
            Tdox.validate_update_source(broken)

    def test_apply_update_backs_up_and_replaces(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("old\n", encoding="utf-8")
        backup = Tdox.apply_update(update_source(), target=target,
                                   backup_dir=Path(self.tmp.name) / "b")
        self.assertEqual(target.read_text(encoding="utf-8"),
                         update_source())
        self.assertTrue(backup.exists())
        self.assertEqual(backup.read_text(encoding="utf-8"), "old\n")

    def test_a_bad_update_leaves_the_file_alone(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("old\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            Tdox.apply_update("broken", target=target)
        self.assertEqual(target.read_text(encoding="utf-8"), "old\n")

    def test_check_only_does_not_write(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("old\n", encoding="utf-8")
        latest = {"sha": "b" * 40, "message": "new", "date": "", "url": ""}
        out = io.StringIO()
        with mock.patch.object(Tdox, "SELF_PATH", target), \
                mock.patch.object(Tdox, "fetch_latest_commit",
                                  return_value=latest), \
                mock.patch.object(Tdox, "download_update",
                                  return_value=(update_source(), "44.0")), \
                contextlib.redirect_stdout(out):
            code = Tdox.self_update_command(check_only=True)
        self.assertEqual(code, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "old\n")
        self.assertIn("update available", out.getvalue())

    def test_update_installs_and_records_the_sha(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("old\n", encoding="utf-8")
        latest = {"sha": "c" * 40, "message": "new", "date": "", "url": ""}
        with mock.patch.object(Tdox, "SELF_PATH", target), \
                mock.patch.object(Tdox, "fetch_latest_commit",
                                  return_value=latest), \
                mock.patch.object(Tdox, "download_update",
                                  return_value=(update_source(), "44.0")):
            code = Tdox.self_update_command()
        self.assertEqual(code, 0)
        self.assertEqual(target.read_text(encoding="utf-8"),
                         update_source())
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "c" * 40)

    def test_auto_update_is_on_by_default(self):
        latest = {"sha": "e" * 40, "message": "new",
                  "date": "2020-01-01T00:00:00Z", "url": ""}
        with mock.patch.object(Tdox, "fetch_latest_commit",
                               return_value=latest) as fetch, \
                mock.patch.object(Tdox, "download_update",
                                  return_value=("new code", "44.0")):
            Tdox.maybe_auto_update()
        fetch.assert_called_once_with(timeout=4.0)
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "e" * 40)

    def test_auto_update_runs_when_due(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("old\n", encoding="utf-8")
        Tdox.write_updater_state({"enabled": True, "last_check": 0})
        latest = {"sha": "d" * 40, "message": "new", "date": "", "url": ""}
        with mock.patch.object(Tdox, "SELF_PATH", target), \
                mock.patch.object(Tdox, "fetch_latest_commit",
                                  return_value=latest), \
                mock.patch.object(Tdox, "download_update",
                                  return_value=(update_source(), "44.0")):
            Tdox.maybe_auto_update()
        self.assertEqual(target.read_text(encoding="utf-8"),
                         update_source())
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "d" * 40)

    def test_auto_update_checks_on_every_start(self):
        Tdox.write_updater_state({"enabled": True,
                                  "last_check": Tdox.time.time(),
                                  "last_sha": "e" * 40})
        latest = {"sha": "e" * 40, "message": "new", "date": "",
                  "url": ""}
        with mock.patch.object(Tdox, "fetch_latest_commit",
                               return_value=latest) as fetch:
            Tdox.maybe_auto_update()
        fetch.assert_called_once_with(timeout=4.0)

    def test_auto_update_can_be_disabled_by_env(self):
        Tdox.write_updater_state({"enabled": True, "last_check": 0})
        with mock.patch.dict(os.environ, {"TDOX_NO_AUTO_UPDATE": "1"}), \
                mock.patch.object(Tdox, "fetch_latest_commit",
                                  side_effect=AssertionError("network")):
            Tdox.maybe_auto_update()

    def test_cli_flags(self):
        self.assertTrue(Tdox.parse_args(["--update"]).update)
        self.assertTrue(Tdox.parse_args(["--check-update"]).check_update)
        self.assertEqual(Tdox.parse_args(["--auto-update", "on"]).auto_update,
                         "on")
        self.assertEqual(Tdox.parse_args(["--auto-update", "off"]).auto_update,
                         "off")
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--update"])

    def test_auto_update_command_toggles_state(self):
        with mock.patch.object(Tdox, "maybe_auto_update"):
            self.assertEqual(Tdox.auto_update_command("on"), 0)
            self.assertTrue(Tdox.read_updater_state()["enabled"])
            self.assertEqual(Tdox.auto_update_command("off"), 0)
            self.assertFalse(Tdox.read_updater_state()["enabled"])


if __name__ == "__main__":
    unittest.main()
