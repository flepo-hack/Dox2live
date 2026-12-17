"""Checks for v42: identity card, real fields and the dossier command."""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import Tdox

ROOT = Path(__file__).resolve().parent.parent


def hit(source, kind="identity", **extra):
    return Tdox.Hit(source, kind, "t", detail=extra.get("detail", ""),
                    extra=extra)


class IdentityTests(unittest.TestCase):

    def case(self, *hits):
        return Tdox.Case(case_id="c1", target="octocat",
                         target_type="username", created="2026-01-01",
                         hits=list(hits))

    def test_curated_source_wins(self):
        case = self.case(
            hit("steam-pivot", name="WTF Gaming", location="Indonesia"),
            hit("github", name="The Octocat", location="San Francisco",
                blog="https://github.blog"),
        )
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["names"][0]["value"], "The Octocat")
        self.assertEqual(dossier["locations"][0]["value"], "San Francisco")
        self.assertIn("github", dossier["names"][0]["sources"])
        self.assertIn("https://github.blog",
                      [row["value"] for row in dossier["links"]])
        self.assertGreater(dossier["confidence"], 50)

    def test_handle_and_url_are_rejected(self):
        case = self.case(hit("github", name="octocat",
                             location="https://x.test/a"))
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["names"], [])
        self.assertEqual(dossier["locations"], [])

    def test_email_and_phone(self):
        case = self.case(hit("codeberg", email="a@b.co",
                             bio="call +14155550100"))
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["emails"][0]["value"], "a@b.co")
        self.assertIn("+14155550100",
                      [row["value"] for row in dossier["phones"]])

    def test_noreply_email_is_dropped(self):
        case = self.case(hit("github-commits",
                             email="1+octocat@users.noreply.github.com"))
        self.assertEqual(Tdox.build_identity(case)["emails"], [])

    def test_empty_case(self):
        dossier = Tdox.build_identity(self.case())
        self.assertFalse(dossier["found"])
        self.assertEqual(dossier["confidence"], 0)

    def test_render_empty_is_quiet(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            Tdox.render_dossier(self.case())
        self.assertEqual(buf.getvalue(), "")

    def test_render_shows_name_and_source(self):
        case = self.case(hit("github", name="The Octocat",
                             location="San Francisco"))
        case.dossier = Tdox.build_identity(case)
        buf = io.StringIO()
        with redirect_stdout(buf):
            Tdox.render_dossier(case)
        text = buf.getvalue()
        self.assertIn("The Octocat", text)
        self.assertIn("github", text)
        self.assertIn("IDENTITY", text)

    def test_ssh_fingerprint(self):
        key = ("ssh-ed25519 "
               "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl")
        self.assertEqual(Tdox.ssh_fingerprint(key),
                         "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
        self.assertEqual(Tdox.ssh_fingerprint("garbage"), "")
        self.assertEqual(Tdox.ssh_fingerprint("ssh-rsa !!!"), "")

    def test_phone_pattern(self):
        self.assertTrue(Tdox.PHONE_RE.fullmatch("+14155550100"))
        self.assertFalse(Tdox.PHONE_RE.fullmatch("octocat"))

    def test_extract_phones_skips_years(self):
        self.assertEqual(Tdox.extract_phones("call +1 (415) 555-0100 or 2021"),
                         ["+14155550100"])

    def test_extract_phones_skips_bare_ids(self):
        self.assertEqual(Tdox.extract_phones("id 1527953510 rating 2400"), [])
        self.assertEqual(Tdox.extract_phones("tel 415-555-0100"),
                         ["4155550100"])

    def test_strip_tags(self):
        self.assertEqual(Tdox.strip_tags("a <img src=x> b"), "a b")

    def test_schemeless_blog_gets_https(self):
        case = self.case(hit("github", blog="danabra.mov"))
        links = [row["value"] for row in Tdox.build_identity(case)["links"]]
        self.assertEqual(links, ["https://danabra.mov"])

    def test_bad_link_is_dropped(self):
        case = self.case(hit("mastodon",
                             links=["http://www", "https://ok.example/a"]))
        links = [row["value"] for row in Tdox.build_identity(case)["links"]]
        self.assertEqual(links, ["https://ok.example/a"])

    def test_identity_tool_takes_three_kinds(self):
        spec = Tdox.TOOLKIT["identity"]
        for kind in ("username", "email", "phone"):
            self.assertIn(kind, spec["kinds"])

    def test_payload_carries_dossier(self):
        case = self.case(hit("github", name="The Octocat"))
        case.dossier = Tdox.build_identity(case)
        payload = Tdox.case_payload(case)
        self.assertIn("dossier", payload)
        self.assertEqual(payload["dossier"]["names"][0]["value"],
                         "The Octocat")


class DossierFlagTests(unittest.TestCase):

    def test_dossier_flag(self):
        self.assertTrue(Tdox.parse_args(["octocat", "--dossier"]).dossier)

    def test_dossier_is_not_default(self):
        self.assertFalse(Tdox.parse_args(["octocat"]).dossier)

    def test_dossier_accepts_every_target_type(self):
        self.assertIn("domain", Tdox.DOSSIER_TYPES)
        self.assertIn("steam", Tdox.DOSSIER_TYPES)

    def test_dossier_rejects_an_unknown_type(self):
        self.assertEqual(Tdox.dossier_command("example.com", "nonsense"), 2)


class VersionTests(unittest.TestCase):

    def test_version(self):
        self.assertEqual(Tdox.VERSION, "44.0")

    def test_readme_matches(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("TDOX 44.0", text)


if __name__ == "__main__":
    unittest.main()
