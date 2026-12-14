"""Public profile sources: developer, study, social and PGP checks."""

import inspect
import json
import unittest
from pathlib import Path
from unittest import mock

import Tdox

FIXTURES = Path(__file__).parent / "fixtures"

DEVTO = {
    "username": "ben", "name": "Ben Halpern",
    "summary": "A Canadian software developer who thinks he is funny.",
    "location": "NY", "website_url": "http://benhalpern.com",
    "twitter_username": "bendhalpern", "github_username": "benhalpern",
    "joined_at": "Dec 27, 2016",
    "profile_image": "https://dev.to/avatar.png",
}

CODEFORCES = {
    "status": "OK",
    "result": [{
        "handle": "tourist", "firstName": "Gennady",
        "lastName": "Korotkevich", "country": "Belarus", "city": "Gomel",
        "organization": "ITMO University", "rating": 3408,
        "maxRating": 4009, "rank": "legendary grandmaster",
        "registrationTimeSeconds": 1265961600,
        "titlePhoto": "https://codeforces.com/photo.jpg",
    }],
}

LEETCODE = {
    "data": {"matchedUser": {
        "username": "alice",
        "profile": {"realName": "Alice Liddell", "countryName": "Finland",
                    "company": "ACME", "school": "Aalto", "aboutMe": "hi",
                    "userAvatar": "https://leetcode.com/a.png"},
        "githubUrl": "https://github.com/alice",
        "twitterUrl": "https://twitter.com/alice",
        "linkedinUrl": "https://www.linkedin.com/in/alice",
    }},
}

HUGGINGFACE = {
    "user": "julien-c", "fullname": "Julien Chaumond",
    "numModels": 53, "numDatasets": 27, "numSpaces": 53,
    "numFollowers": 1200, "createdAt": "2019-11-23T10:00:00.000Z",
    "avatarUrl": "https://huggingface.co/avatar.jpeg",
    "orgs": [{"name": "huggingface"}, {"name": "safetensors"}],
}

CRATES = {"user": {"id": 1, "login": "alexcrichton", "name": "Alex Crichton",
                   "url": "https://github.com/alexcrichton",
                   "created_at": "2009-03-19T19:31:50Z",
                   "avatar": "https://avatars.githubusercontent.com/u/64996"}}

TWITCH = {"data": {"user": {
    "displayName": "shroud", "description": "I'm back baby",
    "createdAt": "2012-11-03T15:50:32.87847Z",
    "followers": {"totalCount": 11282435},
    "profileImageURL": "https://twitch.tv/a.png",
}}}

DUOLINGO = {"users": [
    {"username": "someone_else", "name": "Other"},
    {"username": "duolingo", "name": "Luis von Ahn",
     "bio": "Learning for free", "profileCountry": "Guatemala",
     "streak": 12, "totalXp": 1648, "creationDate": 1741000755,
     "picture": "https://duolingo.com/a.png",
     "courses": [{"learningLanguage": "it"}, {"learningLanguage": "zh"}]},
]}

THREADS = """
<title>Threads</title>
<meta property="og:title" content="Mark Zuckerberg (@zuck) &#8226; Threads">
<meta property="og:description" content="5.8M Followers &#8226; 182 Threads &#8226; Mostly superintelligence and MMA takes. See the latest conversations with @zuck.">
"""

SOUNDCLOUD = """
<title>ODESZA</title>
<meta property="og:title" content="ODESZA">
<meta property="og:description" content="Americas Booking: jmoss@teamwass.com">
"""

SNAPCHAT = """
<title>Snapchat</title>
<meta property="og:title" content="Daniel Coble on Snapchat">
<meta property="og:description" content="Daniel Coble is on Snapchat!">
"""


class ParserTests(unittest.TestCase):

    def test_devto_fields(self):
        info = Tdox.parse_devto(DEVTO)
        self.assertEqual(info["name"], "Ben Halpern")
        self.assertEqual(info["location"], "NY")
        self.assertEqual(info["joined"], "2016-12-27")
        self.assertIn("https://github.com/benhalpern",
                      Tdox._social_links_from(info))
        self.assertIn("https://x.com/bendhalpern",
                      Tdox._social_links_from(info))

    def test_devto_empty(self):
        self.assertEqual(Tdox.parse_devto({}), {})
        self.assertEqual(Tdox.parse_devto(None), {})

    def test_codeforces_fields(self):
        info = Tdox.parse_codeforces(CODEFORCES)
        self.assertEqual(info["name"], "Gennady Korotkevich")
        self.assertEqual(info["location"], "Gomel, Belarus")
        self.assertEqual(info["organization"], "ITMO University")
        self.assertEqual(info["joined"], "2010-02-12")

    def test_codeforces_refused_handle(self):
        self.assertEqual(Tdox.parse_codeforces({"status": "FAILED"}), {})

    def test_leetcode_fields(self):
        info = Tdox.parse_leetcode(LEETCODE)
        self.assertEqual(info["name"], "Alice Liddell")
        self.assertEqual(info["location"], "Finland")
        self.assertEqual(info["organization"], "ACME")
        self.assertEqual(info["school"], "Aalto")
        self.assertIn("https://github.com/alice",
                      Tdox._social_links_from(info))

    def test_leetcode_missing_user(self):
        self.assertEqual(
            Tdox.parse_leetcode({"data": {"matchedUser": None}}), {})

    def test_huggingface_fields(self):
        info = Tdox.parse_huggingface(HUGGINGFACE)
        self.assertEqual(info["name"], "Julien Chaumond")
        self.assertEqual(info["models"], 53)
        self.assertEqual(info["orgs"], ["huggingface", "safetensors"])
        self.assertEqual(info["joined"], "2019-11-23")

    def test_crates_fields(self):
        info = Tdox.parse_crates(CRATES)
        self.assertEqual(info["name"], "Alex Crichton")
        self.assertEqual(info["website"], "https://github.com/alexcrichton")
        self.assertEqual(info["joined"], "2009-03-19")

    def test_twitch_fields(self):
        info = Tdox.parse_twitch(TWITCH)
        self.assertEqual(info["username"], "shroud")
        self.assertEqual(info["followers"], 11282435)
        self.assertEqual(info["bio"], "I'm back baby")

    def test_duolingo_needs_the_exact_user(self):
        self.assertEqual(Tdox.parse_duolingo(DUOLINGO, "nobody"), {})
        info = Tdox.parse_duolingo(DUOLINGO, "duolingo")
        self.assertEqual(info["name"], "Luis von Ahn")
        self.assertEqual(info["location"], "Guatemala")
        self.assertEqual(info["courses"], ["it", "zh"])
        self.assertEqual(info["joined"], "2025-03-03")

    def test_threads_name_and_bio(self):
        info = Tdox.parse_threads(THREADS, "zuck")
        self.assertEqual(info["name"], "Mark Zuckerberg")
        self.assertEqual(info["followers"], "5.8M")
        self.assertTrue(info["bio"].startswith("Mostly superintelligence"))

    def test_threads_other_handle_is_not_a_match(self):
        self.assertEqual(Tdox.parse_threads(THREADS, "someoneelse"), {})

    def test_soundcloud_finds_the_contact_email(self):
        info = Tdox.parse_soundcloud(SOUNDCLOUD)
        self.assertEqual(info["name"], "ODESZA")
        self.assertEqual(info["emails"], ["jmoss@teamwass.com"])

    def test_snapchat_display_name(self):
        info = Tdox.parse_snapchat(SNAPCHAT)
        self.assertEqual(info["name"], "Daniel Coble")

    def test_pgp_fingerprint_matches_the_key(self):
        armor = (FIXTURES / "tj.asc").read_text(encoding="utf-8")
        self.assertEqual(Tdox.pgp_fingerprint(armor),
                         "697C63013E65270255EBC2608744DC1EB26B5A9A")

    def test_pgp_fingerprint_rejects_junk(self):
        self.assertEqual(Tdox.pgp_fingerprint("not a key"), "")

    def test_iso_date_accepts_epoch_and_iso(self):
        self.assertEqual(Tdox._iso_date(1741000755), "2025-03-03")
        self.assertEqual(Tdox._iso_date("2019-11-23T10:00:00Z"), "2019-11-23")
        self.assertEqual(Tdox._iso_date(None), "")


class ToolTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_offline = Tdox.CFG.offline
        Tdox.CFG.offline = False

    def tearDown(self):
        Tdox.CFG.offline = self.old_offline

    async def test_devto_tool_emits_a_hit(self):
        with mock.patch.object(Tdox, "_json_page",
                               new=mock.AsyncMock(return_value=DEVTO)):
            hits = await Tdox.devto_full(None, "ben", Tdox.Stream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "devto")
        self.assertEqual(hits[0].extra["name"], "Ben Halpern")

    async def test_leetcode_tool_posts_the_query(self):
        called = {}

        async def fake_post(session, url, payload, **kwargs):
            called["url"] = url
            called["payload"] = payload
            return LEETCODE

        with mock.patch.object(Tdox, "_post_json", side_effect=fake_post):
            hits = await Tdox.leetcode_full(None, "alice", Tdox.Stream())
        self.assertEqual(called["url"], "https://leetcode.com/graphql")
        self.assertEqual(called["payload"]["variables"], {"u": "alice"})
        self.assertEqual(hits[0].extra["name"], "Alice Liddell")

    async def test_threads_tool_reads_the_page(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, THREADS, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.threads_full(None, "zuck", Tdox.Stream())
        self.assertEqual(hits[0].source, "threads")
        self.assertEqual(hits[0].extra["name"], "Mark Zuckerberg")

    async def test_snapchat_404_is_a_miss(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(404, SNAPCHAT, url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.snapchat_full(None, "nobody", Tdox.Stream())
        self.assertEqual(hits, [])

    async def test_openpgp_tool_reports_the_fingerprint(self):
        armor = (FIXTURES / "tj.asc").read_text(encoding="utf-8")

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, armor, url, "application/pgp-keys")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.openpgp_check(
                None, "tj@kernel.org", Tdox.Stream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "openpgp")
        self.assertIn("697C63013E65270255EBC2608744DC1EB26B5A9A",
                      hits[0].detail)
        self.assertEqual(hits[0].extra["email"], "tj@kernel.org")

    async def test_openpgp_404_is_a_miss(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(404, "No key found", url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.openpgp_check(
                None, "nobody@example.org", Tdox.Stream())
        self.assertEqual(hits, [])


class ToolRegistryTests(unittest.TestCase):

    def test_new_tools_are_registered(self):
        for name in ("devto", "codeforces", "leetcode", "huggingface",
                     "crates", "twitch", "duolingo", "threads",
                     "soundcloud", "snapchat", "openpgp"):
            self.assertIn(name, Tdox.TOOLKIT)
            self.assertTrue(callable(Tdox.TOOLKIT[name]["func"]))
        self.assertEqual(Tdox.TOOLKIT["openpgp"]["kinds"], ("email",))

    def test_identity_pass_includes_the_new_sources(self):
        source = inspect.getsource(Tdox.identity_pass)
        for name in ("devto_full", "leetcode_full", "huggingface_full",
                     "soundcloud_full", "snapchat_full"):
            self.assertIn(name, source)
        email_source = inspect.getsource(Tdox.identity_pass_email)
        self.assertIn("openpgp_check", email_source)


class IdentityCardTests(unittest.TestCase):

    def test_a_new_source_fills_the_card(self):
        case = Tdox.Case(case_id="t", target="ben", target_type="username",
                         created="")
        case.hits = [Tdox.Hit("devto", "profile:code", "ben",
                              extra={"name": "Ben Halpern",
                                     "location": "NY"})]
        card = Tdox.build_identity(case)
        self.assertEqual(card["names"][0]["value"], "Ben Halpern")
        self.assertEqual(card["names"][0]["sources"], ["devto"])
        self.assertEqual(card["locations"][0]["value"], "NY")


if __name__ == "__main__":
    unittest.main()
