"""Checks for v82: full identity fields, IP rows and auto-update restart."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import Tdox


class FakeStream:
    def __init__(self):
        self.hits = []

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, *args, **kwargs):
        pass


class MenuAndRestartTests(unittest.TestCase):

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

    def test_start_menu_has_no_direct_section_and_shows_build(self):
        out = io.StringIO()
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "db_overview",
                                  return_value={"cases": 0, "targets": 0,
                                                "hits": 0}), \
                mock.patch.object(Tdox, "recent_cases", return_value=[]), \
                mock.patch.object(Tdox, "registry_label",
                                  return_value="bundle (144)"), \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_rule"), \
                mock.patch.object(Tdox, "_ask", return_value="q"), \
                contextlib.redirect_stdout(out):
            Tdox.menu(None)
        text = out.getvalue()
        self.assertIn("1  new investigation", text)
        self.assertIn("build", text)
        self.assertIn(Tdox.BUILD[:10], text)
        for line in ("DIRECT", "f  facebook", "i  instagram",
                     "s  snapchat", "x  x / twitter", "tg telegram",
                     "e  email / gmail", "p  phone", "l  ip / location"):
            self.assertNotIn(line, text)

    def test_auto_update_returns_true_when_it_installs_a_file(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("old\n", encoding="utf-8")
        Tdox.write_updater_state({"enabled": True, "last_check": 0})
        latest = {"sha": "f" * 40, "message": "new", "date": "", "url": ""}
        with mock.patch.object(Tdox, "SELF_PATH", target), \
                mock.patch.object(Tdox, "fetch_latest_commit",
                                  return_value=latest), \
                mock.patch.object(Tdox, "download_update",
                                  return_value=("new code", "44.0")), \
                mock.patch.object(Tdox, "apply_update",
                                  return_value=Path(self.tmp.name) / "b.py"):
            self.assertIs(Tdox.maybe_auto_update(), True)
        self.assertEqual(Tdox.read_updater_state()["last_sha"], "f" * 40)

    def test_auto_update_returns_false_when_file_is_already_current(self):
        target = Path(self.tmp.name) / "Tdox.py"
        target.write_text("same\n", encoding="utf-8")
        Tdox.write_updater_state({"enabled": True, "last_check": 0})
        latest = {"sha": "a" * 40, "message": "new", "date": "", "url": ""}
        with mock.patch.object(Tdox, "SELF_PATH", target), \
                mock.patch.object(Tdox, "fetch_latest_commit",
                                  return_value=latest), \
                mock.patch.object(Tdox, "download_update",
                                  return_value=("same\n", "44.0")):
            self.assertIs(Tdox.maybe_auto_update(), False)

    def test_reexec_runs_the_updated_file_with_the_same_arguments(self):
        with mock.patch.object(Tdox, "SELF_PATH",
                               Path("/opt/tdox/Tdox.py")), \
                mock.patch.object(sys, "argv",
                                  ["Tdox.py", "--no-banner"]), \
                mock.patch.object(Tdox.os, "execv") as execv, \
                mock.patch.object(sys, "stdout", new=io.StringIO()), \
                mock.patch.object(sys, "stderr", new=io.StringIO()):
            self.assertTrue(Tdox._reexec_self())
        execv.assert_called_once_with(
            sys.executable,
            [sys.executable, "/opt/tdox/Tdox.py", "--no-banner"])

    def test_reexec_failure_falls_back_to_the_running_process(self):
        with mock.patch.object(Tdox.os, "execv",
                               side_effect=OSError("no exec")), \
                mock.patch.object(Tdox, "debug_log") as debug, \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(Tdox._reexec_self())
        debug.assert_called_once()


class IdentityFieldTests(unittest.TestCase):

    def case(self, target, target_type, *hits):
        case = Tdox.Case(case_id="c1", target=target, target_type=target_type,
                         created="2026-01-01")
        case.hits = list(hits)
        return case

    def test_discord_global_name_is_a_name_on_the_card(self):
        uid = "1492227287096234117"
        hit = Tdox.Hit(
            "discord-lookup", "discord", "xvx1pvxv", confidence=88,
            extra={"id": uid, "username": "xvx1pvxv",
                   "usernames": ["xvx1pvxv"], "global_name": "V1P",
                   "bio": "", "links": []})
        card = Tdox.build_identity(self.case(uid, "discord_id", hit))
        self.assertTrue(card["found"])
        self.assertEqual(card["names"][0]["value"], "V1P")
        self.assertEqual(card["names"][0]["tier"], "target")

    def test_phone_target_shows_its_number_without_bio_text(self):
        number = "+14155552671"
        hit = Tdox.Hit("phone", "number", number,
                       detail="e164=+14155552671  country=US",
                       confidence=85,
                       extra={"e164": number, "country": "US",
                              "valid": True})
        card = Tdox.build_identity(self.case(number, "phone", hit))
        self.assertEqual([row["value"] for row in card["phones"]], [number])
        self.assertTrue(card["phones"][0]["own"])
        self.assertEqual(card["phones"][0]["confidence"], 90)

    def test_ip_target_shows_ip_and_location_rows(self):
        ip = "1.1.1.1"
        hit = Tdox.Hit(
            "geo-consensus", "ip", ip, confidence=82,
            extra={"city": "Sydney", "country": "Australia",
                   "country_code": "AU", "location": "Sydney, Australia",
                   "ip_estimate": True})
        card = Tdox.build_identity(self.case(ip, "ip", hit))
        self.assertEqual([row["value"] for row in card["ips"]], [ip])
        self.assertTrue(card["ips"][0]["own"])
        self.assertEqual([row["value"] for row in card["locations"]],
                         ["Sydney, Australia"])
        case = self.case(ip, "ip", hit)
        case.dossier = card
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            Tdox.render_dossier(case)
        text = out.getvalue()
        self.assertIn(ip, text)
        self.assertIn("Sydney, Australia", text)

    def test_email_card_keeps_target_address_when_only_infra_hits_exist(self):
        email = "alice@example.dev"
        hit = Tdox.Hit("mail-provider", "provider", "Example Mail",
                       confidence=90,
                       extra={"provider": "Example Mail", "infra": True})
        card = Tdox.build_identity(self.case(email, "email", hit))
        self.assertEqual([row["value"] for row in card["emails"]], [email])
        self.assertTrue(card["emails"][0]["own"])
        self.assertEqual(card["emails"][0]["confidence"], 90)

    def test_person_ip_geo_adds_ip_and_location_with_a_warning(self):
        email = "alice@example.dev"
        ip = "45.83.64.2"
        hits = [
            Tdox.Hit("hudsonrock", "infostealer", "DESKTOP",
                     detail=f"ip={ip}  family=RedLine", confidence=92,
                     extra={"email": email, "ip": ip,
                            "family": "RedLine"}),
            Tdox.Hit("geo-consensus", "ip", ip, confidence=80,
                     scope="linked",
                     via=f"email {email} → ip {ip}",
                     extra={"city": "Oslo", "country": "Norway",
                            "country_code": "NO",
                            "location": "Oslo, Norway", "ip_estimate": True}),
        ]
        card = Tdox.build_identity(self.case(email, "email", *hits))
        self.assertEqual([row["value"] for row in card["ips"]], [ip])
        self.assertEqual([row["value"] for row in card["locations"]],
                         ["Oslo, Norway"])
        self.assertIn("geo-consensus", card["sources"])
        self.assertIn("network estimate", card["geo_note"])
        self.assertIn("network estimate", card["verdict"])

    def test_cdn_and_server_ips_stay_off_the_card(self):
        case = self.case(
            "alice", "username",
            Tdox.Hit("cdn", "ip", "8.8.8.8", confidence=95,
                     extra={"cdn": "Cloudflare", "edge": True,
                            "location_is_datacenter": True}),
            Tdox.Hit("ipwhois", "ip", "142.251.16.27", confidence=80,
                     extra={"city": "San Jose",
                            "country": "United States"}))
        card = Tdox.build_identity(case)
        self.assertEqual(card["ips"], [])
        self.assertEqual(card["locations"], [])

    def test_new_email_and_phone_fields_are_read(self):
        hit = Tdox.Hit("bio-link", "profile:social", "Alice", confidence=86,
                       extra={"public_email": "alice@example.dev",
                              "contact": "call +358401234567",
                              "phone_numbers": ["+358409876543"]})
        self.assertEqual(Tdox._identity_emails(hit), ["alice@example.dev"])
        self.assertEqual(Tdox._identity_phones(hit),
                         ["+358409876543", "+358401234567"])

    def test_pivots_use_description_and_new_contact_keys(self):
        hit = Tdox.Hit("github", "profile", "alice", confidence=95,
                       extra={"description": "mail alice@cashnode.dev",
                              "phone_numbers": ["+358401234567"]})
        buckets = Tdox._pivot_buckets([hit])
        self.assertIn("alice@cashnode.dev", buckets["email"])
        self.assertIn("+358401234567", buckets["phone"])


class LiveDiscoveryShapeTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_phone_full_hit_puts_e164_in_extra(self):
        hits = await Tdox.phone_full(None, "+14155552671",
                                     Tdox.Stream(), None)
        self.assertEqual(hits[0].extra["phone"], "+14155552671")

    async def test_auto_pivot_pivots_extra_ip_and_phone(self):
        async def fake_identity(session, name, stream, limiter=None):
            return []

        async def fake_ip(session, ip, stream, limiter=None):
            return [Tdox.Hit("geo-consensus", "ip", ip, confidence=80,
                             extra={"location": "Oslo, Norway"})]

        async def fake_phone(session, number, stream, limiter=None):
            return []

        async def fake_telegram(session, query, stream, limiter=None):
            return []

        async def fake_email(session, email, stream, limiter=None):
            return []

        async def fake_domain(session, domain, stream, limiter=None):
            return []

        async def fake_steam(session, value, stream, limiter=None):
            return []

        async def fake_roblox(session, value, stream, limiter=None):
            return []

        async def fake_wallet(session, value, stream, limiter=None):
            return []

        async def fake_discord(session, value, stream, limiter=None):
            return []

        async def fake_bio(session, url, stream, limiter=None):
            return []

        async def fake_person(session, name, stream, limiter=None):
            return []

        async def fake_security(session, domain, stream, limiter=None):
            return []

        hit = Tdox.Hit("github", "profile", "alice", confidence=95,
                       scope="linked",
                       extra={"ip": "45.83.64.2",
                              "phone": "+358401234567",
                              "username": "alice"})
        stream = FakeStream()
        with mock.patch.object(Tdox, "identity_pass", new=fake_identity), \
                mock.patch.object(Tdox, "ip_full",
                                  side_effect=fake_ip) as ip_call, \
                mock.patch.object(Tdox, "phone_full", new=fake_phone), \
                mock.patch.object(Tdox, "telegram_search", new=fake_telegram), \
                mock.patch.object(Tdox, "identity_pass_email", new=fake_email), \
                mock.patch.object(Tdox, "dns_full", new=fake_domain), \
                mock.patch.object(Tdox, "steam_full", new=fake_steam), \
                mock.patch.object(Tdox, "roblox_any", new=fake_roblox), \
                mock.patch.object(Tdox, "wallet_full", new=fake_wallet), \
                mock.patch.object(Tdox, "discord_id_full", new=fake_discord), \
                mock.patch.object(Tdox, "bio_link_lookup", new=fake_bio), \
                mock.patch.object(Tdox, "person_name_search", new=fake_person), \
                mock.patch.object(Tdox, "security_txt", new=fake_security):
            extra = await Tdox.auto_pivot(None, [hit], stream, cap=10,
                                          target="alice",
                                          target_type="username")
        ip_call.assert_called_once()
        self.assertTrue(any(h.source == "auto-pivot" for h in extra))
        self.assertTrue(any(h.source == "geo-consensus" for h in extra))


if __name__ == "__main__":
    unittest.main()
