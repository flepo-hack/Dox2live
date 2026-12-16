"""Hard parser and verification tests for Tdox (v64)."""

import base64
import hashlib
import json
import unittest
from urllib.parse import urlparse

import Tdox


class HtmlSignalTests(unittest.TestCase):

    def test_parse_signals_handles_malformed_and_hostile_markup(self):
        html = (
            '<html><head><title>  Alice &amp; Co\n Profile </title>'
            '<meta property="og:title" content="  Alice   on Site ">'
            '<meta property="og:description" content="First &amp; best">'
            '<meta property="og:description" content="Second">'
            '<meta name="description" content="Desc">'
            '<link rel="Canonical" href="https://site.test/alice">'
            '<script>var x = "<title>evil</title><h1>evil</h1>";</script>'
            '<style>body{color:red}</style>'
            '</head><body>'
            '<h1>Alice <b>Smith</b></h1><p>Hello\u00a0world</p>'
            '<!-- hidden comment -->'
            '<input type="PASSWORD"><svg><title>svgtitle</title></svg>'
            '<noscript>nojs text</noscript>'
            '</body></html>')
        signals = Tdox.parse_signals(html)
        self.assertEqual(signals.title, "Alice & Co Profile")
        self.assertEqual(signals.h1, "Alice Smith")
        self.assertEqual(signals.meta["og:title"], "Alice on Site")
        self.assertEqual(signals.meta["og:description"], "First & best")
        self.assertEqual(signals.meta["description"], "Desc")
        self.assertEqual(signals.meta["canonical"],
                         "https://site.test/alice")
        self.assertEqual(signals.visible, "Hello world")
        self.assertTrue(signals.has_password)
        self.assertEqual(
            Tdox._get_meta(html, "OG:TITLE"), "Alice on Site")
        self.assertEqual(Tdox._get_title(html), "Alice & Co Profile")
        self.assertEqual(Tdox._get_h1(html), "Alice Smith")

    def test_parse_signals_empty_input_limits_and_whitespace(self):
        self.assertEqual(Tdox.parse_signals(None),
                         Tdox.PageSignals())
        self.assertEqual(Tdox.parse_signals(None),
                         Tdox.parse_signals(""))
        huge = Tdox.parse_signals("<p>" + "ab " * 8000 + "</p>")
        self.assertEqual(len(huge.visible), 20000)
        self.assertTrue(huge.visible.startswith("ab ab"))
        self.assertEqual(Tdox._clean_text(" a\t\n\u00a0b  "), "a b")
        self.assertEqual(Tdox._clean_text(None), "")
        signals = Tdox.parse_signals(
            '<script src="x"/><p>after</p><input type=password />')
        self.assertEqual(signals.visible, "after")
        self.assertTrue(signals.has_password)
        signals = Tdox.parse_signals(
            '<meta name="description" content=""><meta name="description" '
            'content="real"><meta name="description" content="later">')
        self.assertEqual(signals.meta["description"], "real")
        self.assertEqual(
            Tdox._get_meta('<link rel="canonical alternate" '
                           'href="https://x.test/a">', "canonical"), "")

    def test_bio_prefers_og_description_and_truncates(self):
        signals = Tdox.PageSignals(meta={
            "description": "fallback", "og:description": "preferred"})
        self.assertEqual(Tdox.bio_from_signals(signals), "preferred")
        long_bio = "x" * 400
        self.assertEqual(
            Tdox.bio_from_signals(Tdox.PageSignals(
                meta={"description": long_bio})), "x" * 300)
        self.assertEqual(Tdox.extract_bio(
            "<meta name='description' content='a &amp; b'>"), "a & b")
        self.assertEqual(Tdox.extract_bio("<html></html>"), "")

    def test_self_closing_title_does_not_swallow_page_text(self):
        title_only = Tdox.parse_signals("<title/><p>visible words</p>")
        self.assertEqual(title_only.title, "")
        self.assertEqual(title_only.visible, "visible words")
        h1_only = Tdox.parse_signals("<h1/>visible words<p>more</p>")
        self.assertEqual(h1_only.h1, "")
        self.assertIn("visible words", h1_only.visible)


class EmbeddedJsonTests(unittest.TestCase):

    def test_scan_json_object_boundaries_and_escapes(self):
        text = 'x {"a": "b} c"} tail'
        start = text.index("{")
        self.assertEqual(Tdox.scan_json_object(text, start),
                         '{"a": "b} c"}')
        self.assertIsNone(Tdox.scan_json_object(text, -1))
        self.assertIsNone(Tdox.scan_json_object(text, 0))
        self.assertIsNone(Tdox.scan_json_object(text, len(text) + 5))
        self.assertIsNone(Tdox.scan_json_object('{"a": "b', 0))
        self.assertIsNone(Tdox.scan_json_object("no braces", 0))
        escaped = r'{"a": "x\" } y"} tail'
        self.assertEqual(json.loads(Tdox.scan_json_object(escaped, 0)),
                         {"a": 'x" } y'})
        backslashes = r'{"a": "x\\"} tail'
        self.assertEqual(json.loads(Tdox.scan_json_object(backslashes, 0)),
                         {"a": "x\\"})
        nested = '{"a": [{"b": "}"}], "c": {"d": 1}}'
        self.assertEqual(json.loads(Tdox.scan_json_object(nested, 0)),
                         json.loads(nested))

    def test_parse_embedded_json_skips_invalid_blocks_and_honours_start(self):
        text = ('var a = {bad} then var b = {"ok": {"y": "}"}};'
                'and var c = {"second": 2}')
        self.assertEqual(
            Tdox.parse_embedded_json(text, r"var [abc] ="), {"ok": {"y": "}"}})
        self.assertEqual(
            Tdox.parse_embedded_json(text, r"var [abc] =", text.index("var c")),
            {"second": 2})
        self.assertIsNone(Tdox.parse_embedded_json("no marker", "="))
        self.assertIsNone(Tdox.parse_embedded_json("a = [1, 2]", "="))
        self.assertIsNone(Tdox.parse_embedded_json("", "="))
        self.assertIsNone(Tdox.parse_embedded_json(None, "="))
        broken = 'x = {"unclosed": 1'
        self.assertIsNone(Tdox.parse_embedded_json(broken, "="))

    def test_iter_dicts_is_breadth_first_and_caps_lists(self):
        tree = {"a": {"b": {"c": 1}}, "d": {"e": 1}}
        order = list(Tdox.iter_dicts(tree))
        self.assertEqual(order, [tree, tree["a"], tree["d"],
                                 tree["a"]["b"]])
        self.assertEqual(list(Tdox.iter_dicts("text")), [])
        self.assertEqual(list(Tdox.iter_dicts(5)), [])
        many = {"items": [{"i": i} for i in range(250)]}
        found = [item for item in Tdox.iter_dicts(many)
                 if "i" in item]
        self.assertEqual(len(found), 200)
        self.assertEqual(found[0]["i"], 0)
        self.assertEqual(found[-1]["i"], 199)


class BotWallAndRedirectTests(unittest.TestCase):

    def test_bot_wall_strong_weak_and_size_limit(self):
        self.assertEqual(Tdox.bot_wall(""), "")
        self.assertEqual(Tdox.bot_wall(None), "")
        self.assertEqual(Tdox.bot_wall("CLIENT CHALLENGE here"),
                         "client challenge")
        strong = "client challenge " + "x" * 30000
        self.assertEqual(Tdox.bot_wall(strong), "client challenge")
        weak_small = "captcha" + "x" * (20000 - len("captcha") - 1)
        self.assertEqual(len(weak_small), 19999)
        self.assertEqual(Tdox.bot_wall(weak_small), "captcha")
        weak_limit = "captcha" + "x" * (20000 - len("captcha"))
        self.assertEqual(len(weak_limit), 20000)
        self.assertEqual(Tdox.bot_wall(weak_limit), "")
        late_strong = "x" * 20001 + "just a moment"
        self.assertEqual(Tdox.bot_wall(late_strong), "")

    def test_home_redirect_rules_ignore_query_and_trailing_slash(self):
        def home(target, final):
            return Tdox._is_home_redirect(urlparse(target), urlparse(final))

        self.assertFalse(home("https://x.test/alice",
                              "https://x.test/alice/"))
        self.assertFalse(home("https://x.test/", "https://x.test/"))
        self.assertTrue(home("https://x.test/alice", "https://x.test/"))
        self.assertTrue(home("https://x.test/alice/", "https://x.test/home/"))
        self.assertTrue(home("https://x.test/alice", "https://x.test/login"))
        self.assertTrue(home("https://x.test/alice?x=1",
                             "https://x.test/home?y=2"))
        self.assertTrue(home("https://x.test/", "https://x.test/index"))
        self.assertFalse(home("https://x.test/alice", "https://x.test/blog"))
        self.assertFalse(home("https://x.test/", "https://x.test/blog"))


class HandleProofTests(unittest.TestCase):

    def test_json_value_matches_only_values(self):
        self.assertFalse(Tdox._json_value_matches({"alice": ["x"]}, "alice"))
        self.assertFalse(Tdox._json_value_matches({"user": "alice smith"},
                                                  "alice"))
        self.assertTrue(Tdox._json_value_matches(
            ["x", "  @ALICE  "], "alice"))
        self.assertTrue(Tdox._json_value_matches({"a": ["alice"]}, "alice"))
        self.assertTrue(Tdox._json_value_matches({"n": 123}, "123"))
        self.assertFalse(Tdox._json_value_matches({"b": True}, "true"))
        self.assertFalse(Tdox._json_value_matches(None, "alice"))
        self.assertFalse(Tdox._json_value_matches([], ""))
        self.assertTrue(Tdox._json_value_matches("alice", "alice"))

    def test_json_echoes_handle_and_wmn_proof(self):
        self.assertFalse(Tdox._json_echoes_handle("", "alice"))
        self.assertFalse(Tdox._json_echoes_handle("{bad", "alice"))
        self.assertTrue(Tdox._json_echoes_handle(
            '  {"user": "@alice"}  ', "alice"))
        self.assertTrue(Tdox._json_echoes_handle('"alice"', "alice"))
        self.assertFalse(Tdox._json_echoes_handle('{"alice": 1}', "alice"))
        self.assertTrue(Tdox._wmn_handle_proof(
            '{"user": "alice"}', "alice"))
        self.assertFalse(Tdox._wmn_handle_proof('{"alice": 1}', "alice"))
        self.assertTrue(Tdox._wmn_handle_proof(
            "<title>alice profile</title>", "alice"))
        self.assertTrue(Tdox._wmn_handle_proof(
            '<meta property="profile:username" content="alice">', "alice"))
        self.assertFalse(Tdox._wmn_handle_proof(
            "<body>alice</body>", "alice"))
        self.assertFalse(Tdox._wmn_handle_proof("{bad", "alice"))
        self.assertFalse(Tdox._wmn_handle_proof(
            "<title>alice2</title>", "alice"))
        self.assertFalse(Tdox._wmn_handle_proof("alice", ""))


class VerifyProfileTests(unittest.TestCase):

    URL = "https://site.test/alice"

    def verify(self, body, username="alice", target=None, final=None,
               name="demo", content_type="text/html"):
        target = target or self.URL
        final = final or target
        return Tdox.verify_profile_signals(
            body, username, target, final, name, content_type)

    def test_verify_profile_signals_rejections(self):
        cases = [
            ("", {}, "empty-body"),
            ("<title>alice</title><p>Just a moment...</p>", {}, "bot-wall"),
            ("<title>User not found alice</title>", {}, "soft-404"),
            ("<title>alice</title>",
             {"final": "https://other.test/alice"}, "redirect-domain"),
            ("<title>alice</title>",
             {"final": "https://site.test/login"}, "redirect-home"),
            ("<title>Welcome</title><p>short</p>", {},
             "no-identity-signal"),
            ("<title>bob profile</title><p>x</p>", {}, "no-identity-signal"),
            ("<title>alice - Page not found</title>", {}, "negative-title"),
            ("<title>alice</title><p>this profile is not available</p>",
             {}, "soft-404"),
            ("<title>Profile</title>",
             {"name": "github", "target": "https://github.com/alice"},
             "no-echo"),
            ('{"message": "weird"}',
             {"name": "github", "content_type": "application/json"},
             "no-echo"),
        ]
        for body, kwargs, reason in cases:
            with self.subTest(reason=reason, body=body[:40]):
                ok, got_reason, conf, signals = self.verify(body, **kwargs)
                self.assertFalse(ok)
                self.assertEqual(got_reason, reason)
                self.assertEqual(conf, 0)
                self.assertIsInstance(signals, Tdox.PageSignals)

    def test_verify_profile_reports_no_identity_for_short_blank_page(self):
        ok, reason, conf, signals = self.verify("<p>short</p>")
        self.assertFalse(ok)
        self.assertEqual(reason, "no-identity")
        self.assertEqual(conf, 0)
        self.assertEqual(signals.visible, "short")

    def test_verify_profile_signals_login_and_json_errors(self):
        ok, reason, conf, _ = self.verify(
            "<title>Sign in to continue</title><p>alice</p>")
        self.assertFalse(ok)
        self.assertEqual(reason, "login-wall")
        self.assertEqual(conf, 0)
        ok, reason, _, _ = self.verify(
            '{"error": true}', name="reddit",
            content_type="application/json; charset=utf-8")
        self.assertFalse(ok)
        self.assertEqual(reason, "json-error")
        # A JSON error body is not trusted when the server calls it text.
        ok, reason, _, _ = self.verify(
            '{"error": true}', content_type="text/plain")
        self.assertFalse(ok)
        self.assertEqual(reason, "no-identity")
        # A login marker is ignored when the page identity names the handle.
        ok, reason, _, _ = self.verify(
            "<title>alice \u2014 Sign in to continue</title>")
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_verify_profile_signals_proofs_and_confidence_cap(self):
        ok, reason, conf, signals = self.verify(
            "<title>alice</title>")
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        self.assertGreaterEqual(conf, 35)
        self.assertEqual(signals.title, "alice")
        strong = (
            "<title>alice</title><h1>alice</h1>"
            '<meta property="og:title" content="alice">'
            '<meta name="twitter:title" content="alice">'
            '<meta name="description" content="alice bio">'
            '<link rel="canonical" href="https://site.test/alice">'
            + "alice visible text " * 80)
        ok, reason, conf, _ = self.verify(strong)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        self.assertEqual(conf, 99)
        ok, reason, conf, _ = self.verify(
            "<title>bob</title>"
            '<link rel="canonical" href="https://site.test/alice">')
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        self.assertGreaterEqual(conf, 35)
        # www and bare host are the same site.
        ok, reason, _, _ = self.verify(
            "<title>alice</title>", target="https://www.site.test/alice",
            final="https://site.test/alice")
        self.assertTrue(ok)
        ok, reason, conf = Tdox.verify_profile(
            "<title>alice</title>", "alice", self.URL, self.URL,
            "demo", "text/html")
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        self.assertGreaterEqual(conf, 35)
        ok, reason, conf, _ = self.verify(
            '{"user": "alice"}', name="reddit",
            content_type="application/json")
        self.assertTrue(ok)
        self.assertEqual(reason, "trust-404")
        self.assertEqual(conf, 88)

    def test_verify_profile_path_requires_enough_visible_text(self):
        body_long = "<title>Welcome</title><p>" + "x" * 250 + "</p>"
        ok, reason, _, _ = self.verify(body_long)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        body_short = "<title>Welcome</title><p>" + "x" * 190 + "</p>"
        ok, reason, _, _ = self.verify(body_short)
        self.assertFalse(ok)
        self.assertEqual(reason, "no-identity-signal")
        canonical = ('<link rel="canonical" '
                     'href="https://site.test/alice">')
        ok, reason, _, _ = self.verify(canonical)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        # A negative title blocks proof from the canonical link.
        ok, reason, _, _ = self.verify(canonical + "<title>404</title>")
        self.assertFalse(ok)
        self.assertIn(reason, ("negative-title", "soft-404",
                               "no-identity-signal"))


class PgpSshTests(unittest.TestCase):

    def test_pgp_packet_body_new_format(self):
        self.assertEqual(Tdox._pgp_packet_body(b""), (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\xc6"), (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\x00\x03abc"), (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\xc6\x03abc"),
                         (6, b"abc"))
        two = bytes([0xc6, 192, 0]) + b"z" * 192
        self.assertEqual(Tdox._pgp_packet_body(two), (6, b"z" * 192))
        self.assertEqual(Tdox._pgp_packet_body(b"\xc6\xc0"), (0, b""))
        self.assertEqual(
            Tdox._pgp_packet_body(b"\xc6\xff\x00\x00\x00\x02hi"),
            (6, b"hi"))
        self.assertEqual(Tdox._pgp_packet_body(b"\xc6\xff\x00"), (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\xc6\xe0abc"),
                         (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\xc6\x09abc"),
                         (6, b"abc"))

    def test_pgp_packet_body_old_format(self):
        self.assertEqual(Tdox._pgp_packet_body(b"\x98\x02hi"), (6, b"hi"))
        self.assertEqual(Tdox._pgp_packet_body(b"\x99\x00\x02hi"),
                         (6, b"hi"))
        self.assertEqual(
            Tdox._pgp_packet_body(b"\x9a\x00\x00\x00\x02hi"), (6, b"hi"))
        self.assertEqual(Tdox._pgp_packet_body(b"\x9bhi"), (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\x99\x00"), (0, b""))
        self.assertEqual(Tdox._pgp_packet_body(b"\x9a\x00\x00"), (0, b""))

    def test_pgp_fingerprint_synthetic_v4_key_and_edges(self):
        body = b"\x04\x01\x02\x03\x04\x05\x06"
        packet = b"\xc6" + bytes([len(body)]) + body
        encoded = base64.b64encode(packet).decode("ascii")
        expected = hashlib.sha1(
            b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
        armor = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
                 "Version: Test\nComment: x\n\n"
                 + encoded + "\n-----END PGP PUBLIC KEY BLOCK-----\n")
        self.assertEqual(Tdox.pgp_fingerprint(armor), expected)
        self.assertEqual(Tdox.pgp_fingerprint(
            armor.replace("\n", "\r\n")), expected)
        self.assertEqual(Tdox.pgp_fingerprint(
            "noise\n" + armor + "\nnoise"), expected)
        begin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
        end = "-----END PGP PUBLIC KEY BLOCK-----"
        self.assertEqual(Tdox.pgp_fingerprint(begin + "\n\n" + encoded), "")
        self.assertEqual(Tdox.pgp_fingerprint(end + "\n" + begin), "")
        self.assertEqual(Tdox.pgp_fingerprint(begin + "\n\n\n" + end), "")
        v3 = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
              + base64.b64encode(b"\xc6\x07\x03" + b"\x01" * 6).decode()
              + "\n-----END PGP PUBLIC KEY BLOCK-----")
        self.assertEqual(Tdox.pgp_fingerprint(v3), "")
        tag5 = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
                + base64.b64encode(b"\xc5\x07" + body).decode()
                + "\n-----END PGP PUBLIC KEY BLOCK-----")
        self.assertEqual(Tdox.pgp_fingerprint(tag5), "")

    def test_ssh_fingerprint_and_strip_tags_edges(self):
        blob = b"hello"
        encoded = base64.b64encode(blob).decode("ascii")
        expected = "SHA256:" + base64.b64encode(
            hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
        line = "sk-ssh-ed25519@openssh.com %s comment here" % encoded
        self.assertEqual(Tdox.ssh_fingerprint(line), expected)
        self.assertEqual(
            Tdox.ssh_fingerprint("  ssh-ed25519 %s  " % encoded), expected)
        self.assertEqual(Tdox.ssh_fingerprint(
            "rsa " + encoded), "")
        self.assertEqual(Tdox.ssh_fingerprint("ssh-ed25519 "), "")
        self.assertEqual(Tdox.ssh_fingerprint("ssh-ed25519 !!!"), "")
        self.assertEqual(Tdox.ssh_fingerprint(""), "")
        self.assertEqual(Tdox.strip_tags(None), "")
        self.assertEqual(Tdox.strip_tags(" a &amp; <b>b</b> \n c "), "a & b c")
        self.assertEqual(Tdox.strip_tags("<p>one</p><p>two</p>"),
                         "one two")


class ContactAndRegexTests(unittest.TestCase):

    def test_extract_phones_boundaries_dedupe_and_cap(self):
        self.assertEqual(Tdox.extract_phones(None), [])
        cases = [
            ("+1234567", []),
            ("+12345678", ["+12345678"]),
            ("123456789", []),
            ("1234567890123456", []),
            ("415-555-0100", ["4155550100"]),
            ("2021-01-02", []),
            ("57.83142968", []),
            ("1.2.3.4", []),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(Tdox.extract_phones(text), expected)
        self.assertEqual(
            Tdox.extract_phones(
                "call +1 (415) 555-0100 or +1 415-555-0100"),
            ["+14155550100"])
        many = " ".join("+3584012345%d" % i for i in range(7))
        self.assertEqual(len(Tdox.extract_phones(many)), 5)

    def test_extract_phones_does_not_join_ip_and_decimal(self):
        self.assertEqual(Tdox.extract_phones("1.2.3.4 57.83142968"), [])
        self.assertEqual(Tdox.extract_phones("A=198.185.159.145 1.2.3.4"), [])

    def test_btc_and_eth_regex_validators(self):
        self.assertTrue(Tdox.BTC_RE.fullmatch("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"))
        self.assertTrue(Tdox.BTC_RE.fullmatch("bc1" + "q" * 11))
        self.assertFalse(Tdox.BTC_RE.fullmatch("bc1" + "q" * 10))
        self.assertFalse(Tdox.BTC_RE.fullmatch("bc1" + "b" * 11))
        self.assertFalse(Tdox.BTC_RE.fullmatch("1" + "0" * 30))
        self.assertFalse(Tdox.BTC_RE.fullmatch(
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT0"))
        self.assertTrue(Tdox.ETH_RE.fullmatch(
            "0x742D35CC6634C0532925A3B844BC454E4438F44E"))
        self.assertTrue(Tdox.ETH_RE.fullmatch(
            "0x742d35cc6634c0532925a3b844bc454e4438f44e"))
        self.assertFalse(Tdox.ETH_RE.fullmatch("0x1234"))
        self.assertFalse(Tdox.ETH_RE.fullmatch(
            "742D35CC6634C0532925A3B844BC454E4438F44E"))
        self.assertFalse(Tdox.ETH_RE.fullmatch(
            "0X742d35cc6634c0532925a3b844bc454e4438f44e"))

    def test_btc_base58_validator_rejects_wrong_case_and_l(self):
        valid = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
        self.assertTrue(Tdox.BTC_RE.fullmatch(valid))
        self.assertFalse(Tdox.BTC_RE.fullmatch(valid.swapcase()))
        self.assertFalse(Tdox.BTC_RE.fullmatch("1" + "l" * 30))


class DnsEmailParserTests(unittest.TestCase):

    def test_parse_dns_hostile_entries_and_unknown_types(self):
        self.assertEqual(Tdox.parse_dns(None), {})
        self.assertEqual(Tdox.parse_dns([]), {})
        self.assertEqual(Tdox.parse_dns({"Answer": None}), {})
        self.assertEqual(Tdox.parse_dns({"Answer": "abc"}), {})
        data = {"Answer": [
            None, "x",
            {"type": "bad", "data": "x"},
            {"type": 1, "data": " 1.2.3.4 "},
            {"type": 99, "data": "v"},
            {"type": 16, "data": "txt"},
            {"type": 16, "data": "  "},
            {"type": 1, "data": "1.2.3.4"},
        ]}
        self.assertEqual(Tdox.parse_dns(data), {
            "A": ["1.2.3.4", "1.2.3.4"], "99": ["v"], "TXT": ["txt"]})
        self.assertEqual(Tdox.parse_dns({"Answer": []}), {})

    def test_parse_dns_null_data_is_ignored(self):
        parsed = Tdox.parse_dns({"Answer": [
            {"type": 1, "data": None},
            {"type": 1, "data": "1.2.3.4"},
        ]})
        self.assertEqual(parsed, {"A": ["1.2.3.4"]})

    def test_parse_dmarc_duplicates_and_malformed_parts(self):
        self.assertEqual(Tdox.parse_dmarc(None), {})
        self.assertEqual(Tdox.parse_dmarc(""), {})
        self.assertEqual(Tdox.parse_dmarc(";;;"), {})
        record = ("v=DMARC1; p=Reject ; rua=mailto:a@x.fi?subject=x;"
                  "badpart; =x; p=quarantine; aspf=r")
        self.assertEqual(Tdox.parse_dmarc(record), {
            "v": "DMARC1", "p": "quarantine",
            "rua": "mailto:a@x.fi?subject=x", "aspf": "r"})
        self.assertEqual(Tdox.parse_dmarc("p=reject;p=none")["p"], "none")

    def test_parse_spf_ips_global_only_and_dedupe(self):
        record = (
            "v=spf1 ip4:8.8.8.8/32 IP4:8.8.8.8 ip4:10.0.0.1 "
            "ip4:192.168.1.1 ip4:100.64.0.1 ip4:203.0.113.5 "
            "ip6:2001:4860:4860::8888/128 ip6:::1 ip4:999.1.1.1 "
            "ip4:1.1.1.1 ip4:8.8.4.4/24 -all")
        self.assertEqual(Tdox.parse_spf_ips(record), [
            "8.8.8.8", "2001:4860:4860::8888", "1.1.1.1", "8.8.4.4"])
        self.assertEqual(Tdox.parse_spf_ips(None), [])
        self.assertEqual(Tdox.parse_spf_ips("v=spf1 -all"), [])
        self.assertEqual(Tdox.parse_spf_ips("ip4:127.0.0.1 ip4:0.0.0.0"),
                         [])

    def test_spf_includes_rules(self):
        record = (
            "v=spf1 include:_spf.google.com include:mail.example.com. "
            "redirect=Example.COM. include:bad include:-x.com "
            "include:*.x.com include:_spf.google.com ~all")
        self.assertEqual(Tdox.spf_includes(record), [
            "_spf.google.com", "mail.example.com", "example.com"])
        self.assertEqual(Tdox.spf_includes(None), [])
        self.assertEqual(Tdox.spf_includes("v=spf1 a mx -all"), [])
        self.assertEqual(Tdox.spf_includes("include:"), [])


class RdapTests(unittest.TestCase):

    def test_parse_rdap_hostile_fields_and_events(self):
        self.assertEqual(Tdox.parse_rdap(None)["nameservers"], [])
        self.assertEqual(Tdox.parse_rdap([])["status"], [])
        data = {
            "events": [
                None,
                {"eventAction": "registration", "eventDate": "2020-01-01"},
                {"eventAction": "registration", "eventDate": "2021-01-01"},
                {"eventAction": "last changed", "eventDate": "2022"},
                {"eventAction": "expiration", "eventDate": ""},
                {"eventAction": "transfer", "eventDate": "2023"},
            ],
            "entities": [
                None,
                {"roles": ["registrar"], "vcardArray": "bad"},
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn"]]]},
                {"roles": ["registrar"], "vcardArray": [
                    "vcard", [["fn", {}, "text", "Good Reg"]]]},
            ],
            "nameservers": [
                {"ldhName": "NS1.X.COM"}, {"ldhName": "NS2.X.COM"},
                {"ldhName": ""}, None, {"x": 1},
            ],
            "status": ["active", "client transfer prohibited"],
        }
        info = Tdox.parse_rdap(data)
        self.assertEqual(info["created"], "2021-01-01")
        self.assertEqual(info["updated"], "2022")
        self.assertEqual(info["expires"], "")
        self.assertEqual(info["registrar"], "Good Reg")
        self.assertEqual(info["nameservers"], ["ns1.x.com", "ns2.x.com"])
        self.assertEqual(info["status"], ["active",
                                          "client transfer prohibited"])

    def test_parse_rdap_status_string_is_not_split_into_characters(self):
        info = Tdox.parse_rdap({"status": "active"})
        self.assertEqual(info["status"], ["active"])

    def test_rdap_vcard_null_name_is_ignored(self):
        entity = {"vcardArray": ["vcard", [["fn", {}, "text", None]]]}
        self.assertEqual(Tdox._rdap_vcard(entity), ("", []))

    def test_rdap_vcard_and_entity_rows_nested_roles(self):
        entity = {"vcardArray": ["vcard", [
            None, ["short"], ["FN", {}, "text", "Alice"],
            ["email", {}, "text", "Alice@Example.dev"],
            ["EMAIL", {}, "text", "alice@example.dev"],
            ["email", {}, "text", "not-an-email"],
        ]]}
        name, emails = Tdox._rdap_vcard(entity)
        self.assertEqual(name, "Alice")
        self.assertEqual(emails, ["alice@example.dev"])
        self.assertEqual(Tdox._rdap_vcard(None), ("", []))
        self.assertEqual(Tdox._rdap_vcard({"vcardArray": ["vcard"]}),
                         ("", []))
        self.assertEqual(Tdox._rdap_entity_rows(None), [])
        self.assertEqual(Tdox._rdap_entity_rows("x"), [])

        entities = [
            {"handle": "ROOT", "roles": ["registrant"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Root"]]],
             "entities": [
                 {"vcardArray": ["vcard", [["fn", {}, "text", "Child"]]]},
                 {"roles": ["abuse"], "vcardArray": [
                     "vcard", [["email", {}, "text", "Abuse@X.co"]]]},
             ]},
            {"handle": "NAMELESS", "entities": [
                {"roles": ["technical"], "vcardArray": [
                    "vcard", [["fn", {}, "text", "Leaf"]]]},
            ]},
        ]
        rows = Tdox._rdap_entity_rows(entities)
        got = [(row["name"], row["emails"], row["roles"], row["handle"])
               for row in rows]
        self.assertEqual(got, [
            ("Root", [], ["registrant"], "ROOT"),
            ("Child", [], ["registrant"], ""),
            ("", ["abuse@x.co"], ["abuse"], ""),
            ("Leaf", [], ["technical"], ""),
        ])

    def test_rdap_entity_rows_string_roles_are_not_split(self):
        rows = Tdox._rdap_entity_rows([{
            "roles": "abuse",
            "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"]]],
        }])
        self.assertEqual(rows[0]["roles"], ["abuse"])

    def test_parse_ip_rdap_cidrs_abuse_and_org_priority(self):
        self.assertEqual(Tdox.parse_ip_rdap(None)["abuse"], [])
        self.assertEqual(Tdox.parse_ip_rdap("x")["network"], "")
        data = {
            "name": "  NET  ",
            "handle": " H1 ",
            "country": " US ",
            "startAddress": "1.2.3.4",
            "cidr0_cidrs": [
                {"v6prefix": "2001:db8::", "length": 32},
                {"v4prefix": "1.2.3.0"},
                {"v4prefix": "1.2.3.0", "length": 0},
                {"v4prefix": "1.2.3.0", "length": 0},
                None, "bad",
            ],
            "entities": [
                {"roles": ["technical"], "vcardArray": [
                    "vcard", [["fn", {}, "text", "Tech"]]]},
                {"roles": ["abuse"], "vcardArray": [
                    "vcard", [["email", {}, "text", "Abuse@X.co"],
                              ["email", {}, "text", "abuse@x.co"]]]},
                {"roles": ["registrant"], "vcardArray": [
                    "vcard", [["fn", {}, "text", "Owner LLC"]]]},
                {"roles": ["billing"], "vcardArray": [
                    "vcard", [["fn", {}, "text", "Bill"]]]},
            ],
        }
        info = Tdox.parse_ip_rdap(data)
        self.assertEqual(info["network"], "NET")
        self.assertEqual(info["handle"], "H1")
        self.assertEqual(info["country"], "US")
        self.assertEqual(info["range"], "")
        self.assertEqual(info["cidrs"], ["2001:db8::/32", "1.2.3.0/0"])
        self.assertEqual(info["abuse"], ["abuse@x.co"])
        self.assertEqual(info["org"], "Owner LLC")

        fallback = Tdox.parse_ip_rdap({
            "startAddress": "1.2.3.4", "endAddress": "1.2.3.9",
            "entities": [{
                "roles": ["owner"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Fallback"]]],
            }],
        })
        self.assertEqual(fallback["network"], "Fallback")
        self.assertEqual(fallback["org"], "Fallback")
        self.assertEqual(fallback["range"], "1.2.3.4-1.2.3.9")
        self.assertEqual(Tdox.parse_ip_rdap({})["network"], "")


class RapidDnsTests(unittest.TestCase):

    def test_parse_rapiddns_hostile_rows(self):
        self.assertEqual(Tdox.parse_rapiddns(None), [])
        self.assertEqual(Tdox.parse_rapiddns(""), [])
        page = (
            "<table>"
            "<tr><td>A.EXAMPLE.COM</td><td>A</td></tr>"
            "<tr><td>a.example.com.</td><td>A</td></tr>"
            "<tr><td>single</td></tr>"
            "<tr><td>bad_host.example.com</td><td>A</td></tr>"
            "<tr><td>-bad.com</td><td>A</td></tr>"
            "<tr><td>8.8.8.8</td><td>A</td></tr>"
            "<tr><td>sub.<b>example</b>.org</td><td>A</td></tr>"
            "<tr><td>only</td></tr>"
            "</table>"
            "<td>orphan.example.net</td><td>A</td>"
            "<table><tr><td>x.com<td>A</tr></table>"
        )
        self.assertEqual(Tdox.parse_rapiddns(page),
                         ["a.example.com", "sub.example.org"])


class BioProfileTests(unittest.TestCase):

    def test_bio_host_and_extract_bio_urls_rules(self):
        for host in ("guns.lol", "WWW.Guns.LoL", "foo.guns.lol",
                     "www.about.me"):
            with self.subTest(host=host):
                self.assertTrue(Tdox._is_bio_host(host))
        for host in ("notguns.lol", "guns.lol.evil.com", "", None,
                     "guns.lol."):
            with self.subTest(host=host):
                self.assertFalse(Tdox._is_bio_host(host))
        text = ("See https://site.test/a). also guns.lol/alice, "
                "mail x@guns.lol/bob and https://site.test/img.png "
                "https://x.com/intent/follow?u=1 "
                "https://site.test/me?utm_source=x "
                "https://site.test/doc.pdf https://site.test/share?u=1 "
                "(linktr.ee/bob)")
        self.assertEqual(Tdox.extract_bio_urls(text), [
            "https://site.test/a", "https://guns.lol/alice",
            "https://linktr.ee/bob"])
        self.assertEqual(Tdox.extract_bio_urls(
            "https://guns.lol/alice and guns.lol/alice"),
            ["https://guns.lol/alice"])
        self.assertEqual(Tdox.extract_bio_urls(
            "https://site.test/" + "a" * 210 + " https://ok.test/x"),
            ["https://ok.test/x"])
        many = " ".join("https://s%d.test/u" % i for i in range(15))
        found = Tdox.extract_bio_urls(many)
        self.assertEqual(len(found), 12)
        self.assertEqual(found[0], "https://s0.test/u")
        self.assertEqual(Tdox.extract_bio_urls(None), [])

    def test_json_script_jsonld_and_next_flight_helpers(self):
        self.assertIsNone(Tdox._json_script("<script>{}</script>", ""))
        self.assertIsNone(Tdox._json_script(None, "X"))
        self.assertIsNone(Tdox._json_script(
            '<script id="X">{bad</script>', "X"))
        self.assertIsNone(Tdox._json_script(
            '<script id="X">{"a": 1}', "X"))
        body = ("<SCRIPT TYPE='application/json' ID='DATA'>"
                "{&quot;a&quot;: 1}</SCRIPT>")
        self.assertEqual(Tdox._json_script(body, "DATA"), {"a": 1})
        body = ('<script id="X" type="text/plain">\n[1, 2]\n</script>')
        self.assertEqual(Tdox._json_script(body, "X"), [1, 2])

        ld = ('<script type="application/ld+json">[{"a": 1}, {"b": 2}]'
              '</script><script type="application/ld+json">bad</script>'
              '<script TYPE="application/ld+json">{&quot;c&quot;: 3}</script>')
        self.assertEqual(Tdox._jsonld_objects(ld),
                         [{"a": 1}, {"b": 2}, {"c": 3}])
        self.assertEqual(Tdox._jsonld_objects(None), [])

        flight = (
            '<script>self.__next_f.push([1,"{\\"name\\":\\"Alice\\"}"])'
            '</script>'
            '<script>self.__next_f.push([1,"x\\u00e4"])</script>'
            '<script>self.__next_f.push([0,"skip"])</script>'
            '<script>self.__next_f.push([1,"bad\\q"])</script>'
        )
        self.assertEqual(Tdox._next_flight_text(flight),
                         '{"name":"Alice"}\nx\u00e4')
        self.assertEqual(Tdox._next_flight_text(None), "")

    def test_profile_from_payload_and_find_embedded_profile(self):
        self.assertIsNone(Tdox._profile_from_payload(None))
        self.assertIsNone(Tdox._profile_from_payload({}))
        self.assertIsNone(Tdox._profile_from_payload({"config": {}}))
        found = Tdox._profile_from_payload({
            "config": {"display_name": "A"}, "username": "a",
            "uid": 7, "discord": "bad"})
        self.assertEqual(found, {
            "username": "a", "config": {"display_name": "A"},
            "uid": 7, "account_created": None, "discord": {}})
        found = Tdox._profile_from_payload({
            "props": {"pageProps": {
                "account": {"pageTitle": "Alice"},
                "links": [1], "socialLinks": None}}})
        self.assertEqual(found, {
            "account": {"pageTitle": "Alice"}, "links": [1],
            "socialLinks": []})
        found = Tdox._profile_from_payload({
            "data": {"username": "u", "config": {"socials": []}}})
        self.assertEqual(found["username"], "u")
        self.assertEqual(found["config"], {"socials": []})

        text = ('noise {"bad": 1} more {"data": {"x": 1}} then '
                '{"config": {"display_name": "Alice"}, '
                '"username": "alice"} tail')
        embedded = Tdox._find_embedded_profile(text)
        self.assertEqual(embedded["username"], "alice")
        self.assertEqual(embedded["config"], {"display_name": "Alice"})
        self.assertIsNone(Tdox._find_embedded_profile("nothing"))
        self.assertIsNone(Tdox._find_embedded_profile(None))

    def test_decode_social_email_and_add_social(self):
        self.assertEqual(Tdox._decode_social_email("alice@example.dev"),
                         "alice@example.dev")
        encoded = base64.b64encode(b"alice@example.dev").decode("ascii")
        self.assertEqual(Tdox._decode_social_email(encoded.rstrip("=")),
                         "alice@example.dev")
        self.assertEqual(Tdox._decode_social_email(encoded),
                         "alice@example.dev")
        for value in ("not-an-email", "!!!", "", None,
                      "bm90LWFuLWVtYWls"):
            with self.subTest(value=value):
                self.assertEqual(Tdox._decode_social_email(value), "")

        out = Tdox._empty_profile("t")
        Tdox._add_social(out, "Email", encoded)
        Tdox._add_social(out, "mail", "alice@example.dev")
        Tdox._add_social(out, "github", "@alice")
        Tdox._add_social(out, "github", "alice")
        Tdox._add_social(out, "discord", "123456789012345678")
        Tdox._add_social(out, "discord", "bob")
        Tdox._add_social(out, "custom", "example.com")
        Tdox._add_social(out, "unknown", "carol")
        Tdox._add_social(out, "roblox", "abc")
        Tdox._add_social(out, "roblox", "123")
        Tdox._add_social(out, "website", "https://site.test/me")
        Tdox._add_social(out, "github", "")
        Tdox._add_social(out, "github", "bad name")
        self.assertEqual(out["emails"], ["alice@example.dev"])
        self.assertEqual(out["handles"], ["alice", "bob", "carol", "123"])
        self.assertEqual(out["links"], [
            "https://github.com/alice",
            "https://discord.com/users/123456789012345678",
            "https://example.com",
            "https://www.roblox.com/users/123/profile",
            "https://site.test/me",
        ])

    def test_parse_guns_lol_dict_socials_and_flight_fallback(self):
        empty = Tdox.parse_guns_lol("<html></html>")
        self.assertFalse(empty["_has_config"])
        self.assertEqual(empty["platform"], "guns.lol")
        payload = {
            "username": "alice",
            "config": {
                "display_name": "Alice", "description": "bio",
                "location": "Helsinki", "avatar": "https://cdn/a.png",
                "socials": {
                    "discord": "123456789012345678",
                    "github": "alice",
                    "email": "YWxpY2VAZXhhbXBsZS5kZXY=",
                    "custom": "example.com",
                },
            },
            "discord": {"id": "999999999999999999",
                        "username": "alice_dc"},
        }
        inner = json.dumps({"data": {"props": {"pageProps": payload}}})
        flight = ('<script>self.__next_f.push([1,'
                  + json.dumps(inner) + "])</script>")
        info = Tdox.parse_guns_lol(flight)
        self.assertTrue(info["_has_config"])
        self.assertEqual(info["name"], "Alice")
        self.assertEqual(info["bio"], "bio")
        self.assertEqual(info["location"], "Helsinki")
        self.assertEqual(info["avatar"], "https://cdn/a.png")
        self.assertEqual(info["username"], "alice")
        self.assertEqual(info["emails"], ["alice@example.dev"])
        self.assertEqual(set(info["handles"]), {"alice", "alice_dc"})
        self.assertEqual(set(info["links"]), {
            "https://discord.com/users/123456789012345678",
            "https://github.com/alice",
            "https://example.com",
            "https://discord.com/users/999999999999999999",
        })

    def test_parse_linktree_beacons_and_solo_hostile(self):
        next_data = {"props": {"pageProps": {
            "account": {"pageTitle": "Alice", "description": "bio",
                        "username": "alice"},
            "links": [None, "x", {"url": "javascript:alert(1)"},
                      {"url": "https://a.test"}, {"url": "https://a.test"}],
            "socialLinks": [{"url": "https://b.test"},
                            {"url": "http://c.test"}]}}}
        page = ('<script id="__NEXT_DATA__" type="application/json">'
                + json.dumps(next_data) + "</script>")
        info = Tdox.parse_linktree(page)
        self.assertEqual(info["name"], "Alice")
        self.assertEqual(info["username"], "alice")
        self.assertEqual(info["links"], [
            "https://a.test", "https://b.test", "http://c.test"])
        for broken in ("<html></html>",
                       '<script id="__NEXT_DATA__">{bad</script>'):
            with self.subTest(broken=broken[:20]):
                self.assertEqual(Tdox.parse_linktree(broken)["name"], "")
        self.assertEqual(Tdox.parse_linktree(
            page.replace('"pageTitle": "Alice"',
                         '"title": "Fallback Title"'))["name"],
            "Fallback Title")

        graph = {"@graph": [
            {"@type": "ProfilePage", "name": "Alice", "description": "bio",
             "significantLink": "https://a.test",
             "mainEntity": {"@type": "Person", "identifier": "alice",
                            "sameAs": ["https://b.test", "ftp://c", 5]}},
            {"@type": "ProfilePage", "name": "Other",
             "description": "other",
             "mainEntity": {"identifier": "bob"}},
        ]}
        beacon = ('<script type="application/ld+json">'
                  + json.dumps(graph) + "</script>")
        info = Tdox.parse_beacons(beacon)
        self.assertEqual(info["name"], "Alice")
        self.assertEqual(info["bio"], "bio")
        self.assertEqual(info["username"], "alice")
        self.assertEqual(info["links"], ["https://a.test", "https://b.test"])
        self.assertEqual(Tdox.parse_beacons(
            '<script type="application/ld+json">{bad</script>')["name"], "")
        self.assertEqual(Tdox.parse_beacons(None)["links"], [])

        for bad in (None, {"error": "no"}):
            with self.subTest(bad=bad):
                self.assertEqual(Tdox.parse_solo_profile(bad)["name"], "")
        solo = Tdox.parse_solo_profile(
            {"name": "Alice", "bio": "hi", "location": "Turku",
             "avatar": "https://a.test/a.png", "extra": 1})
        self.assertEqual(solo["name"], "Alice")
        self.assertEqual(solo["bio"], "hi")
        self.assertEqual(solo["location"], "Turku")
        self.assertEqual(solo["platform"], "solo.to")
        self.assertNotIn("extra", solo)

    def test_parse_generic_profile_name_and_links(self):
        body = (
            "<html><head><title>Alice | Home</title>"
            '<meta property="profile:username" content="alice">'
            '<meta name="og:description" content="bio a@b.co">'
            '<meta property="og:image" content="https://cdn/a.png"></head>'
            '<body><h1>Alice Smith</h1>'
            '<a href="https://github.com/alice">gh</a>'
            '<a href="https://twitter.com/intent/follow?x=1">tw</a>'
            '<a href="https://site.test/other">self</a></body></html>')
        info = Tdox.parse_generic_profile(body, "https://www.site.test/alice")
        self.assertEqual(info["platform"], "site.test")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "bio a@b.co")
        self.assertEqual(info["username"], "alice")
        self.assertEqual(info["avatar"], "https://cdn/a.png")
        self.assertEqual(info["links"], ["https://github.com/alice"])
        self.assertEqual(info["emails"], ["a@b.co"])

        self.assertEqual(Tdox.parse_generic_profile(
            "<h1>Alice</h1>", "https://site.test/alice")["name"], "")
        self.assertEqual(Tdox.parse_generic_profile(
            "<h1>Alice</h1><meta property='profile:username' "
            "content='alice'>", "https://site.test/alice")["name"], "Alice")
        self.assertEqual(Tdox.parse_generic_profile(
            "<h1>Alice Profile</h1>", "https://site.test/alice")["name"], "")
        self.assertEqual(Tdox.parse_generic_profile(
            "<h1>One Two Three Four Five</h1>",
            "https://site.test/a")["name"], "")
        self.assertEqual(Tdox.parse_generic_profile(
            "<h1>Alice Smith</h1>", "https://site.test/a")["name"],
            "Alice Smith")
        self.assertEqual(Tdox.parse_generic_profile(
            "<title>Alice Smith</title>", "https://site.test/a")["name"], "")
        self.assertEqual(Tdox.parse_generic_profile(
            "<title>Alice | Site</title>", "https://site.test/a",
            trust_title=True)["name"], "Alice")
        self.assertEqual(Tdox.parse_generic_profile(
            "<title>Alice - Home</title><h1>Bob Jones</h1>",
            "https://site.test/a", trust_title=True)["name"], "Bob Jones")

    def test_merge_profile_rules(self):
        primary = {"name": "A", "bio": "", "links": ["x"], "platform": "p"}
        fallback = {"name": "B", "bio": "bioB", "links": ["x", "y"],
                    "emails": ["e"], "platform": "f"}
        merged = Tdox._merge_profile(primary, fallback)
        self.assertEqual(merged, {
            "name": "A", "bio": "bioB", "links": ["x", "y"],
            "platform": "p", "emails": ["e"]})
        self.assertEqual(primary, {"name": "A", "bio": "", "links": ["x"],
                                   "platform": "p"})
        self.assertEqual(fallback["links"], ["x", "y"])
        merged["links"].append("z")
        self.assertEqual(primary["links"], ["x"])
        self.assertEqual(Tdox._merge_profile(None, {"a": 1}), {"a": 1})
        filled = Tdox._merge_profile(
            {"a": "", "b": None, "c": "", "keep": "yes"},
            {"a": "A", "b": "B", "c": "C", "keep": "no"})
        self.assertEqual(filled, {"a": "A", "b": "B", "c": "C",
                                  "keep": "yes"})


if __name__ == "__main__":
    unittest.main()
