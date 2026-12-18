"""Checks for v77: Instagram PicMany fallback and reliable email/phone hits."""

import contextlib
import inspect
import io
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


PICMANY_HTML = """<!doctype html><html><head>
<title>NASA (@nasa) Instagram Followers, Posts &amp; Reels</title>
<meta property="og:title" content="NASA (@nasa) Instagram Followers, Posts &amp; Reels">
<meta property="og:description" content="NASA (@nasa) on Instagram: Making the seemingly impossible, possible. · 104.3M followers · 5.1K posts">
<script type="application/ld+json">
{"@context": "https://schema.org", "@graph": [
  {"@type": "WebSite", "name": "PicMany"},
  {"@type": "Person", "name": "NASA", "alternateName": "@nasa",
   "description": "Making the seemingly impossible, possible. \\u2728",
   "identifier": {"@type": "PropertyValue", "propertyID": "Instagram user ID", "value": "5281959998"},
   "image": "https://picmany.com/i/nasa.jpg",
   "sameAs": ["https://www.instagram.com/nasa/", "https://www.threads.com/@nasa"]}
]}
</script>
</head><body>
<h1><span dir="auto">NASA</span><span class="h1-handle">@nasa<svg class="verified" aria-label="Verified"></svg></span></h1>
<div class="stats">
  <div class="stat"><b title="5,058">5.1K</b><span>Posts</span></div>
  <div class="stat"><b title="104,333,849">104.3M</b><span>Followers</span></div>
  <div class="stat"><b title="92">92</b><span>Following</span></div>
</div>
<p>Making the seemingly impossible, possible. &#10024;</p>
<a href="https://www.nasa.gov/">NASA.gov</a>
<a href="https://www.instagram.com/nasa/">Instagram</a>
<a href="https://www.picmany.com/nasa">PicMany</a>
<h2>Story highlights</h2>
<a href="https://example.test/not-a-bio-link">Story</a>
</body></html>"""

PICMANY_MD = """Title: NASA (@nasa) Instagram Followers, Posts & Reels

URL Source: https://picmany.com/nasa

Markdown Content:
# NASA@nasa

**5.1K**Posts

**104.3M**Followers

**92**Following

Making the seemingly impossible, possible. \u2728

[NASA.gov Homepage](https://www.nasa.gov/)[Instagram](https://www.instagram.com/nasa/)

## Story highlights

Some highlight text.

## About NASA

NASA has 104,333,849 followers on Instagram, follows 92 accounts and has 5,058 posts. NASA is a government organization. Instagram shows the account as verified.
"""


class FakeStream:
    def __init__(self):
        self.hits = []

    async def emit(self, hit):
        self.hits.append(hit)


def commit_item(login, author_email, author_name, url=None):
    return {
        "author": {"login": login} if login else None,
        "commit": {"author": {"email": author_email, "name": author_name}},
        "html_url": url or f"https://github.com/{login or 'x'}/repo/commit/abc",
    }


class PicManyTests(unittest.TestCase):

    def test_html_profile_is_parsed_exactly(self):
        info = Tdox.parse_picmany_profile(PICMANY_HTML, "nasa")
        self.assertEqual(info["username"], "nasa")
        self.assertEqual(info["name"], "NASA")
        self.assertEqual(info["followers"], "104333849")
        self.assertEqual(info["following"], "92")
        self.assertEqual(info["posts"], "5058")
        self.assertEqual(info["id"], "5281959998")
        self.assertIn("impossible", info["bio"])
        self.assertTrue(info["verified"])
        self.assertEqual(info["links"], ["https://www.nasa.gov/"])
        self.assertIn("https://picmany.com/i/nasa.jpg", info["avatar"])

    def test_html_rejects_wrong_handle_and_error_pages(self):
        self.assertEqual(Tdox.parse_picmany_profile(PICMANY_HTML, "zuck"), {})
        for body in (
            "<html><title>Profile not found | PicMany</title>"
            "<h1>We couldn\u2019t find @zzzz_nomatch_zzzz</h1></html>",
            "<html><body>Instagram profile is temporarily unavailable</body></html>",
            "Profile not found | PicMany",
            "",
        ):
            self.assertEqual(Tdox.parse_picmany_profile(body, "nasa"), {}, body)

    def test_markdown_profile_uses_exact_about_counts(self):
        info = Tdox.parse_picmany_profile(PICMANY_MD, "nasa")
        self.assertEqual(info["username"], "nasa")
        self.assertEqual(info["name"], "NASA")
        self.assertEqual(info["followers"], "104333849")
        self.assertEqual(info["following"], "92")
        self.assertEqual(info["posts"], "5058")
        self.assertTrue(info["verified"])
        self.assertEqual(info["links"], ["https://www.nasa.gov/"])
        self.assertEqual(Tdox.parse_picmany_profile(PICMANY_MD, "other"), {})

    def test_bio_email_is_extracted(self):
        html = PICMANY_HTML.replace(
            "Making the seemingly impossible, possible.",
            "Business mail hello@studio.fi")
        info = Tdox.parse_picmany_profile(html, "nasa")
        self.assertEqual(info["emails"], ["hello@studio.fi"])


class InstagramPicManyFallbackTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)
        self.stream = FakeStream()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_picmany_is_the_live_fallback_after_login_wall(self):
        seen = []

        async def fake_fetch(session, method, url, **kwargs):
            seen.append(url)
            if url.startswith("https://r.jina.ai/https://picmany.com/"):
                self.assertEqual(kwargs["headers"].get("X-Return-Format"),
                                 "html")
                return Tdox.Page(200, PICMANY_HTML, url, "text/plain")
            return Tdox.Page(200, "<title>Log in \u2022 Instagram</title>",
                             url, "text/html")

        async def fake_post(*args, **kwargs):
            raise AssertionError("TrueScrape must not run after PicMany works")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_json_page",
                                  new=mock.AsyncMock(return_value=None)), \
                mock.patch.object(Tdox, "_post_json", side_effect=fake_post):
            hits = await Tdox.instagram_lookup(
                None, "nasa", self.stream, None)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "instagram")
        self.assertEqual(hit.confidence, 82)
        self.assertEqual(hit.extra["resolver"], "picmany")
        self.assertEqual(hit.extra["name"], "NASA")
        self.assertEqual(hit.extra["followers"], "104333849")
        self.assertEqual(hit.extra["posts"], "5058")
        self.assertEqual(hit.extra["links"], ["https://www.nasa.gov/"])
        self.assertEqual(hit.url, "https://www.instagram.com/nasa/")
        self.assertIn("https://r.jina.ai/https://picmany.com/nasa", seen)

    async def test_picmany_not_found_does_not_create_a_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            if "r.jina.ai" in url:
                return Tdox.Page(
                    200,
                    "<html><title>Profile not found | PicMany</title></html>",
                    url, "text/plain")
            return Tdox.Page(200, "<title>Log in</title>", url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_json_page",
                                  new=mock.AsyncMock(return_value=None)), \
                mock.patch.object(Tdox, "_post_json",
                                  new=mock.AsyncMock(return_value=None)):
            hits = await Tdox.instagram_lookup(
                None, "zzzz_nomatch_zzzz", self.stream, None)
        self.assertEqual(hits, [])


class GithubEmailTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)
        self.stream = FakeStream()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_commit_parser_requires_exact_email_and_real_login(self):
        data = {"items": [
            commit_item("torvalds", "torvalds@linux-foundation.org",
                        "Linus Torvalds"),
            commit_item("torvalds", "Torvalds@Linux-Foundation.org",
                        "Linus Torvalds"),
            commit_item("someone", "other@linux-foundation.org", "Other"),
            commit_item("invalid-email-address", "octocat@github.com", "O"),
            commit_item("web-flow", "torvalds@linux-foundation.org", "GitHub"),
            commit_item("dependabot[bot]", "torvalds@linux-foundation.org",
                        "dependabot[bot]"),
        ]}
        match = Tdox.parse_github_email_commits(
            data, "torvalds@linux-foundation.org")
        self.assertEqual(match["login"], "torvalds")
        self.assertEqual(match["name"], "Linus Torvalds")
        self.assertEqual(match["count"], 2)
        self.assertEqual(match["total"], 2)
        self.assertEqual(
            Tdox.parse_github_email_commits(data, "nobody@example.com")["login"],
            "")

    async def test_exact_commit_match_becomes_identity_with_caveat(self):
        commits = {"items": [
            commit_item("torvalds", "torvalds@linux-foundation.org",
                        "Linus Torvalds"),
        ]}
        profile = {"login": "torvalds", "type": "User",
                   "name": "Linus Torvalds", "company": "Linux Foundation",
                   "location": "Portland, OR",
                   "blog": "https://www.linuxfoundation.org/",
                   "twitter_username": None}

        async def fake_json(session, url, **kwargs):
            if url == "https://api.github.com/search/commits":
                return commits
            if url == "https://api.github.com/users/torvalds":
                return profile
            return None

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.github_email_search(
                None, "torvalds@linux-foundation.org",
                self.stream, None)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "github-email")
        self.assertEqual(hit.kind, "identity")
        self.assertEqual(hit.confidence, 84)
        self.assertEqual(hit.extra["usernames"], ["torvalds"])
        self.assertEqual(hit.extra["name"], "Linus Torvalds")
        self.assertEqual(hit.extra["match"], "commit")
        self.assertIn("can be forged", hit.detail)
        self.assertIn("not proof", hit.detail)

    async def test_org_profile_is_only_a_contact_not_a_person_name(self):
        async def fake_json(session, url, **kwargs):
            if url == "https://api.github.com/search/commits":
                return {"items": [], "total_count": 0}
            if url == "https://api.github.com/search/users":
                return {"items": [{"login": "libJNI"}]}
            if url == "https://api.github.com/users/libJNI":
                return {"login": "libJNI", "type": "Organization",
                        "name": "Exusiai Archive",
                        "email": "torvalds@linux-foundation.org"}
            return None

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.github_email_search(
                None, "torvalds@linux-foundation.org",
                self.stream, None)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.kind, "contact")
        self.assertEqual(hit.confidence, 65)
        self.assertNotIn("name", hit.extra)
        self.assertNotIn("display_name", hit.extra)
        self.assertEqual(hit.extra["organization"], "Exusiai Archive")
        case = Tdox.Case(case_id="c1", target="torvalds@linux-foundation.org",
                         target_type="email", created="2026-01-01",
                         hits=[hit])
        dossier = Tdox.build_identity(case)
        names = [row["value"] for row in dossier["names"]]
        self.assertNotIn("Exusiai Archive", names)
        self.assertEqual(names, [])

    async def test_user_index_fallback_is_marked_unverified(self):
        async def fake_json(session, url, **kwargs):
            if url == "https://api.github.com/search/commits":
                return None
            if url == "https://api.github.com/search/users":
                return {"items": [{"login": "octocat"}]}
            if url == "https://api.github.com/users/octocat":
                return {"login": "octocat", "type": "User",
                        "name": "The Octocat", "email": None}
            return None

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.github_email_search(
                None, "octocat@github.com", self.stream, None)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.kind, "identity")
        self.assertEqual(hit.confidence, 74)
        self.assertEqual(hit.extra["match"], "index")
        self.assertIn("user-index match", hit.detail)
        self.assertIn("not proof", hit.detail)


class PhoneTests(unittest.TestCase):

    def test_phone_branch_searches_public_telegram_and_skips_leakcheck(self):
        source = inspect.getsource(Tdox.phone_full)
        self.assertNotIn("leakcheck", source)
        run_source = inspect.getsource(Tdox.run_case)
        phone_part = run_source.split('elif target_type == "phone":', 1)[1]
        phone_part = phone_part.split("elif target_type", 1)[0]
        self.assertIn("phone_lookup", phone_part)
        helper = inspect.getsource(Tdox.phone_lookup)
        self.assertIn("phone_full", helper)
        self.assertIn("telegram_search", helper)
        self.assertNotIn("phone", Tdox.TOOLKIT["leakcheck"]["kinds"])


class DummySession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class DirectPhoneIpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.COLOR)
        Tdox.OUTDIR = self.dir
        Tdox.CASE_DB = self.dir / "cases.db"
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)
        self.conn = Tdox.db_init()

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.COLOR = self.old
        self.tmp.cleanup()

    @staticmethod
    def _capture(func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            result = func(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()

    def test_direct_phone_saves_metadata_and_searches_telegram(self):
        calls = []

        async def fake_phone(session, target, stream, limiter=None):
            calls.append(("phone", target))
            return [Tdox.Hit("phone", "number", target,
                             detail="country=US  line=fixed-line or mobile",
                             confidence=85,
                             extra={"e164": target, "country": "US"})]

        async def fake_tg(session, target, stream, limiter=None):
            calls.append(("tsearch", target))
            return []

        with mock.patch.object(Tdox, "phone_full", new=fake_phone), \
                mock.patch.object(Tdox, "telegram_search", new=fake_tg), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=DummySession()), \
                mock.patch.object(Tdox, "_ask",
                                  return_value="+1 202 358 0001"), \
                mock.patch.object(Tdox, "_pause"), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            _, out, _ = self._capture(Tdox._direct_phone, self.conn)
        self.assertEqual(calls, [("phone", "+12023580001"),
                                 ("tsearch", "+12023580001")])
        self.assertIn("source   phone direct", out)
        board.assert_called_once()
        actions.assert_called_once()
        saved = [case for case in Tdox.load_cases(self.conn)
                 if case.target == "+12023580001"]
        self.assertTrue(saved)
        self.assertEqual(saved[-1].target_type, "phone")
        self.assertEqual(saved[-1].hits[0].source, "phone")

    def test_direct_ip_saves_geo_consensus_case(self):
        calls = []

        async def fake_ip(session, target, stream, limiter=None):
            calls.append(target)
            return [Tdox.Hit("geo-consensus", "ip", target,
                             detail="Mountain View, United States",
                             confidence=82,
                             extra={"location": "Mountain View, United States"})]

        with mock.patch.object(Tdox, "ip_lookup", new=fake_ip), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  return_value=DummySession()), \
                mock.patch.object(Tdox, "_ask", return_value="8.8.8.8"), \
                mock.patch.object(Tdox, "_pause"), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            _, out, _ = self._capture(Tdox._direct_ip, self.conn)
        self.assertEqual(calls, ["8.8.8.8"])
        self.assertIn("source   ip direct", out)
        board.assert_called_once()
        actions.assert_called_once()
        saved = [case for case in Tdox.load_cases(self.conn)
                 if case.target == "8.8.8.8"]
        self.assertTrue(saved)
        self.assertEqual(saved[-1].target_type, "ip")
        self.assertEqual(saved[-1].hits[0].source, "geo-consensus")

    def test_menu_shows_and_dispatches_phone_and_ip(self):
        with mock.patch.object(Tdox, "discord_token_source",
                               return_value=""), \
                mock.patch.object(Tdox, "_ask", return_value="q"):
            _, out, _ = self._capture(Tdox.menu, self.conn)
        self.assertIn("1  new investigation", out)
        for text in ("p  phone", "l  ip / location"):
            self.assertNotIn(text, out)
        for key in ("p", "l"):
            with self.subTest(key=key), \
                    mock.patch.object(Tdox, "_direct_phone") as phone, \
                    mock.patch.object(Tdox, "_direct_ip") as ip, \
                    mock.patch.object(Tdox, "discord_token_source",
                                      return_value=""), \
                    mock.patch.object(Tdox, "_ask",
                                      side_effect=[key, "q"]):
                self._capture(Tdox.menu, self.conn)
            if key == "p":
                phone.assert_called_once_with(self.conn)
                ip.assert_not_called()
            else:
                ip.assert_called_once_with(self.conn)
                phone.assert_not_called()


if __name__ == "__main__":
    unittest.main()
