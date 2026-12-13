"""Checks for v43: leak sources, infostealer parsing and IP reputation."""

import unittest

import Tdox


class StealerTests(unittest.TestCase):

    def test_snake_case_record(self):
        row = {
            "computer_name": "DESKTOP-Q4DJT7C (Sara)",
            "malware_path": "C:\\Users\\Aman\\AppData\\Local\\Temp\\x.exe",
            "stealer_family": "Generic Stealer",
            "operating_system": "Windows 11",
            "ip": "152.56.***.***",
            "date_compromised": "2026-12-09T17:02:21.000Z",
            "top_logins": ["a", "b"],
            "top_passwords": ["1", "2", "3"],
            "total_user_services": 34,
        }
        info = Tdox.stealer_summary(row)
        self.assertEqual(info["computer"], "DESKTOP-Q4DJT7C (Sara)")
        self.assertEqual(info["family"], "Generic Stealer")
        self.assertEqual(info["windows_user"], "Aman")
        self.assertEqual(info["services"], 34)
        self.assertEqual(info["date"], "2026-12-09")
        self.assertEqual(info["passwords"], 3)

    def test_old_camel_case_record(self):
        info = Tdox.stealer_summary({"computerName": "PC", "malwarePath": "x"})
        self.assertEqual(info["computer"], "PC")

    def test_empty_record(self):
        self.assertIsNone(Tdox.stealer_summary({}))
        self.assertIsNone(Tdox.stealer_summary("nope"))

    def test_windows_user_skips_public(self):
        self.assertEqual(Tdox.windows_user(r"C:\Users\Public\x"), "")
        self.assertEqual(Tdox.windows_user(r"C:\Users\bob\AppData"), "bob")
        self.assertEqual(Tdox.windows_user("/home/bob/x"), "")


class LeakParseTests(unittest.TestCase):

    def test_leakcheck(self):
        data = {"found": 991,
                "fields": ["name", "phone", "address"],
                "sources": [{"name": "Trello.com", "date": "2024-01"}]}
        parsed = Tdox.parse_leakcheck(data)
        self.assertEqual(parsed["found"], 991)
        self.assertIn("phone", parsed["fields"])
        self.assertEqual(parsed["sources"][0]["name"], "Trello.com")

    def test_leakcheck_empty(self):
        self.assertEqual(Tdox.parse_leakcheck(None)["found"], 0)
        self.assertEqual(Tdox.parse_leakcheck({"found": 0})["sources"], [])

    def test_xposed(self):
        data = {
            "ExposedBreaches": {"breaches_details": [
                {"breach": "Trello", "domain": "trello.com",
                 "details": "<b>Emails</b> and passwords"}]},
            "ExposedPastes": [{}, {}],
            "BreachMetrics": {"risk": [{"risk_label": "High",
                                        "risk_score": 80}]},
        }
        parsed = Tdox.parse_xposed(data)
        self.assertEqual(parsed["breaches"][0]["name"], "Trello")
        self.assertEqual(parsed["breaches"][0]["details"], "Emails and passwords")
        self.assertEqual(parsed["pastes"], 2)
        self.assertEqual(parsed["risk"], "High")

    def test_xposed_empty(self):
        parsed = Tdox.parse_xposed({})
        self.assertEqual(parsed["breaches"], [])
        self.assertEqual(parsed["pastes"], 0)


class DnsblTests(unittest.TestCase):

    def test_codes(self):
        self.assertEqual(Tdox.dnsbl_reason(["127.0.0.4"]), "XBL CBL")
        self.assertEqual(Tdox.dnsbl_reason(["127.0.0.2"]), "SBL")
        self.assertEqual(Tdox.dnsbl_reason(["127.0.1.9"]), "")

    def test_refused_query_is_not_a_listing(self):
        self.assertEqual(Tdox.dnsbl_reason(["127.255.255.254"]), "")
        self.assertEqual(Tdox.dnsbl_reason([]), "")

    def test_four_zones_are_checked(self):
        zones = [zone for zone, _label in Tdox.DNSBL_ZONES]
        self.assertIn("bl.spamcop.net", zones)
        self.assertIn("dnsbl-1.uceprotect.net", zones)
        self.assertEqual(len(zones), 4)


class ExposureTests(unittest.TestCase):

    def case(self, *hits):
        return Tdox.Case(case_id="c", target="alice", target_type="username",
                         created="2026-01-01", hits=list(hits))

    def test_summary(self):
        case = self.case(
            Tdox.Hit("leakcheck", "exposure", "991 leaked records",
                     extra={"records": 991, "fields": ["name", "phone"]}),
            Tdox.Hit("leakcheck", "breach", "Trello"),
            Tdox.Hit("hudsonrock", "infostealer", "PC"),
        )
        summary = Tdox.exposure_summary(case)
        self.assertTrue(summary["found"])
        self.assertEqual(summary["records"], 991)
        self.assertEqual(summary["breaches"], 1)
        self.assertEqual(summary["stealers"], 1)
        self.assertIn("phone", summary["fields"])

    def test_empty(self):
        self.assertFalse(Tdox.exposure_summary(self.case())["found"])

    def test_same_handle_counts_stay_apart(self):
        case = self.case(
            Tdox.Hit("leakcheck", "exposure", "5 leaked records",
                     extra={"records": 5}),
            Tdox.Hit("leakcheck", "breach", "BigOne"),
            Tdox.Hit("leakcheck", "exposure", "40 leaked records",
                     extra={"records": 40, "same_handle": True}),
            Tdox.Hit("hudsonrock", "infostealer", "PC",
                     extra={"same_handle": True}),
        )
        summary = Tdox.exposure_summary(case)
        self.assertEqual(summary["records"], 5)
        self.assertEqual(summary["weak_records"], 40)
        self.assertEqual(summary["breaches"], 1)
        self.assertEqual(summary["stealers"], 0)
        self.assertEqual(summary["weak_stealers"], 1)

    def test_reported_breach_total_is_kept(self):
        case = self.case(
            Tdox.Hit("xposedornot", "exposure", "37 breach sources",
                     extra={"breaches": 37}))
        self.assertEqual(Tdox.exposure_summary(case)["breaches"], 37)


class ReadabilityTests(unittest.TestCase):

    def test_clip_cuts_at_a_word(self):
        clipped = Tdox._clip("The quick brown fox jumps over the lazy dog", 20)
        self.assertLessEqual(len(clipped), 20)
        self.assertTrue(clipped.endswith("…"))
        self.assertNotIn("jum", clipped)

    def test_clip_keeps_short_text(self):
        self.assertEqual(Tdox._clip("short", 20), "short")
        self.assertEqual(Tdox._clip("a\n b", 20), "a b")

    def test_plural(self):
        self.assertEqual(Tdox._plural(1, "leaked record"), "leaked record")
        self.assertEqual(Tdox._plural(2, "leaked record"), "leaked records")

    def test_target_phone_is_not_a_lead(self):
        case = Tdox.Case("c", "+14155550100", "phone", "2026-01-01")
        case.hits = [Tdox.Hit("phone", "number", "+14155550100",
                              detail="number +14155550100",
                              extra={"note": "+14155550100"})]
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["phones"][0]["confidence"], 90)
        self.assertTrue(dossier["phones"][0]["own"])


class ToolTests(unittest.IsolatedAsyncioTestCase):

    def test_leak_tools_registered(self):
        for name in ("leaks", "hibp", "dnsbl"):
            self.assertIn(name, Tdox.TOOLKIT)
        self.assertIn("username", Tdox.TOOLKIT["leaks"]["kinds"])
        self.assertIn("email", Tdox.TOOLKIT["leaks"]["kinds"])
        self.assertIn("domain", Tdox.TOOLKIT["leaks"]["kinds"])

    async def test_hibp_without_key_is_quiet(self):
        import os
        old = os.environ.pop("HIBP_API_KEY", None)
        try:
            hits = await Tdox.hibp_check(None, "a@b.co", Tdox.Stream())
            self.assertEqual(hits, [])
        finally:
            if old is not None:
                os.environ["HIBP_API_KEY"] = old

    def test_version(self):
        self.assertEqual(Tdox.VERSION, "43.0")


if __name__ == "__main__":
    unittest.main()
