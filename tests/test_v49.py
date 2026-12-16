"""Automatic pivots: a found email, name, IP or domain is followed."""

import unittest
from unittest import mock

import Tdox


class PivotBucketTests(unittest.TestCase):

    def test_collects_email_name_ip_and_domain(self):
        hit = Tdox.Hit("telegram", "channel", "Ops",
                       detail="mail ops@cashnode.dev 8.8.8.8 "
                              "https://cashnode.dev/about",
                       extra={"username": "cashnodehelp"}, confidence=90)
        found = Tdox._pivot_buckets([hit])
        self.assertEqual(found["email"], ["ops@cashnode.dev"])
        self.assertEqual(found["ip"], ["8.8.8.8"])
        self.assertEqual(found["name"], ["cashnodehelp"])
        self.assertEqual(found["domain"], ["cashnode.dev"])

    def test_searched_name_is_not_repeated(self):
        hit = Tdox.Hit("telegram", "channel", "Ops",
                       extra={"username": "ops", "via": "discord:ops"})
        self.assertEqual(Tdox._pivot_buckets([hit])["name"], [])

    def test_pivot_summary_name_is_not_repeated(self):
        hit = Tdox.Hit("email-pivot", "pivot", "searched 'x'",
                       extra={"username": "x"})
        self.assertEqual(Tdox._pivot_buckets([hit])["name"], [])

    def test_mail_host_ip_is_not_followed(self):
        hit = Tdox.Hit("mail-ip", "ip", "142.251.16.27",
                       detail="mail host smtp.google.com")
        self.assertEqual(Tdox._pivot_buckets([hit])["ip"], [])

    def test_platform_host_is_not_a_domain_clue(self):
        hit = Tdox.Hit("telegram", "channel", "Ops",
                       detail="https://github.com/torvalds", confidence=90)
        self.assertEqual(Tdox._pivot_buckets([hit])["domain"], [])


class AutoPivotTests(unittest.IsolatedAsyncioTestCase):

    async def test_email_and_ip_are_followed(self):
        calls = []

        async def fake_email(session, email, stream, limiter=None):
            calls.append(("email", email))
            return [Tdox.Hit("gravatar", "enriched", email)]

        async def fake_ip(session, ip, stream, limiter=None):
            calls.append(("ip", ip))
            return [Tdox.Hit("ipwhois", "ip", ip)]

        hit = Tdox.Hit("telegram", "channel", "Ops",
                       detail="mail ops@cashnode.dev 8.8.8.8", confidence=90)

        async def fake_none(*args, **kwargs):
            return []

        with mock.patch.object(Tdox, "identity_pass_email",
                               side_effect=fake_email), \
                mock.patch.object(Tdox, "ip_full", side_effect=fake_ip), \
                mock.patch.object(Tdox, "identity_pass",
                                  side_effect=fake_none), \
                mock.patch.object(Tdox, "dns_full",
                                  side_effect=fake_none), \
                mock.patch.object(Tdox, "security_txt",
                                  side_effect=fake_none):
            hits = await Tdox.auto_pivot(None, [hit], Tdox.Stream())
        self.assertIn(("email", "ops@cashnode.dev"), calls)
        self.assertIn(("ip", "8.8.8.8"), calls)
        sources = [row.source for row in hits]
        self.assertIn("gravatar", sources)
        self.assertIn("auto-pivot", sources)

    async def test_target_is_not_searched_again(self):
        calls = []

        async def fake_email(session, email, stream, limiter=None):
            calls.append(email)
            return []

        hit = Tdox.Hit("headers", "meta", "me@example.com", confidence=80)
        with mock.patch.object(Tdox, "identity_pass_email",
                               side_effect=fake_email):
            await Tdox.auto_pivot(None, [hit], Tdox.Stream(),
                                  target="me@example.com")
        self.assertEqual(calls, [])

    async def test_domain_gets_dns_and_security_txt(self):
        calls = []

        async def fake_dns(session, domain, stream, limiter=None):
            calls.append(("dns", domain))
            return [Tdox.Hit("dns", "domain", domain)]

        async def fake_security(session, domain, stream, limiter=None):
            calls.append(("security-txt", domain))
            return []

        hit = Tdox.Hit("telegram", "channel", "Ops",
                       detail="site https://cashnode.dev/about",
                       confidence=90)
        with mock.patch.object(Tdox, "dns_full", side_effect=fake_dns), \
                mock.patch.object(Tdox, "security_txt",
                                  side_effect=fake_security):
            await Tdox.auto_pivot(None, [hit], Tdox.Stream())
        self.assertIn(("dns", "cashnode.dev"), calls)
        self.assertIn(("security-txt", "cashnode.dev"), calls)


if __name__ == "__main__":
    unittest.main()
