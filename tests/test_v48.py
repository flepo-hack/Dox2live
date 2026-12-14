"""Checks for reverse DNS, email pivots, wallet peers and phone guards."""

import json
import unittest
from unittest import mock

import Tdox


class DnsTypeTests(unittest.TestCase):

    def test_ptr_type_is_parsed(self):
        parsed = Tdox.parse_dns({"Answer": [{"type": 12, "data": "x.dev."}]})
        self.assertEqual(parsed["PTR"], ["x.dev."])

    def test_a_record_still_parsed(self):
        parsed = Tdox.parse_dns({"Answer": [{"type": 1,
                                             "data": "93.184.216.34"}]})
        self.assertEqual(parsed["A"], ["93.184.216.34"])


class ReverseDnsTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_ptr_gives_a_link_to_the_domain(self):
        payload = {"Answer": [{"type": 12, "data": "dns.google."}]}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.reverse_dns(None, "8.8.8.8", Tdox.Stream(),
                                          None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].extra["ptr"], ["dns.google"])
        self.assertIn("https://dns.google", hits[0].extra["links"])


class EmailLocalTests(unittest.TestCase):

    def test_plain_name(self):
        self.assertEqual(Tdox.email_local_handles("torvalds@kernel.org"),
                         ["torvalds"])

    def test_generic_mailbox_is_skipped(self):
        for email in ("info@cashnode.dev", "support@cashnode.dev",
                      "noreply@cashnode.dev"):
            self.assertEqual(Tdox.email_local_handles(email), [])

    def test_plus_tag_is_dropped(self):
        self.assertEqual(Tdox.email_local_handles("john+spam@cashnode.dev"),
                         ["john"])

    def test_dotted_name_gives_two_forms(self):
        names = Tdox.email_local_handles("john.doe@cashnode.dev")
        self.assertEqual(names, ["john.doe", "johndoe"])


class PhoneGuardTests(unittest.TestCase):

    def test_bitcoin_amount_is_not_a_phone(self):
        self.assertEqual(
            Tdox.extract_phones("balance=57.83142968 BTC txs=67892"), [])

    def test_ip_is_still_not_a_phone(self):
        self.assertEqual(Tdox.extract_phones("A=198.185.159.145"), [])

    def test_real_number_still_found(self):
        self.assertIn("+14155550123",
                      Tdox.extract_phones("call +1 415-555-0123"))


class PhoneLeakTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_number_is_searched_in_breach_sources(self):
        seen = {}

        async def fake_leak(session, term, stream):
            seen["term"] = term
            return [Tdox.Hit("leakcheck", "exposure", "3 leaked records",
                             detail="records=3", confidence=70,
                             extra={"records": 3})]

        with mock.patch.object(Tdox, "leakcheck", side_effect=fake_leak):
            hits = await Tdox.phone_full(None, "+14155552671",
                                         Tdox.Stream(), None)
        self.assertEqual(seen["term"], "14155552671")
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[1].confidence, 65)
        self.assertTrue(hits[1].extra["same_number"])
        self.assertIn("same number, not proof", hits[1].detail)


class EthereumPeerTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_counterparts_are_counted(self):
        self_addr = "0x" + "a" * 40
        other = "0x" + "b" * 40
        payload = {"operations": [
            {"from": self_addr, "to": other},
            {"from": self_addr, "to": other},
            {"from": self_addr, "to": self_addr},
        ]}

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.ethereum_peers(None, self_addr, Tdox.Stream(),
                                             None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "ethereum-peer")
        self.assertEqual(hits[0].extra["counts"][other], 2)
        self.assertEqual(hits[0].extra["peers"], [other])


class TraceEmailTests(unittest.TestCase):

    def test_local_part_becomes_a_username_lead(self):
        hit = Tdox.Hit("telegram", "channel", "Ops",
                       extra={"emails": ["john.doe@cashnode.dev"]},
                       confidence=90)
        found = Tdox.trace_candidates([hit], target="ops")
        values = [row["value"] for row in found["username"]]
        self.assertIn("john.doe", values)
        self.assertTrue(found["username"][0]["lead"])

    def test_generic_mailbox_adds_no_name(self):
        hit = Tdox.Hit("telegram", "channel", "Ops",
                       extra={"emails": ["info@cashnode.dev"]},
                       confidence=90)
        found = Tdox.trace_candidates([hit], target="ops")
        self.assertEqual(found["username"], [])


class BitcoinPeerTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_counterparts_are_counted(self):
        txs = [
            {"vout": [{"scriptpubkey_address": "bc1peer1"},
                      {"scriptpubkey_address": "bc1peer2"}]},
            {"vout": [{"scriptpubkey_address": "bc1peer1"},
                      {"scriptpubkey_address": "1SELF"}]},
        ]

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, json.dumps(txs), url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.bitcoin_peers(None, "1SELF", Tdox.Stream(),
                                            None)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "bitcoin-peer")
        self.assertEqual(hits[0].extra["counts"]["bc1peer1"], 2)
        self.assertNotIn("1SELF", hits[0].extra["peers"])

    async def test_no_transactions(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, "[]", url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.bitcoin_peers(None, "1SELF", Tdox.Stream(),
                                            None)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
