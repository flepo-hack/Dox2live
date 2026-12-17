"""Checks for v72: Instagram, X, Facebook, Discord and Spotify lookups."""

import asyncio
import inspect
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402

UID = "123456789012345678"


class FakeStream:
    def __init__(self):
        self.hits = []
        self.site_results = {}

    async def emit(self, hit):
        self.hits.append(hit)

    async def site_done(self, name, reason):
        self.site_results[name] = reason


class SocialTestBase(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg


class InstagramTests(SocialTestBase):

    def test_username_forms_and_reserved_paths(self):
        self.assertEqual(Tdox.instagram_username("alice_ig"), "alice_ig")
        self.assertEqual(Tdox.instagram_username("@alice.ig"), "alice.ig")
        self.assertEqual(
            Tdox.instagram_username("https://www.instagram.com/Alice_ig/?hl=en"),
            "Alice_ig")
        self.assertEqual(
            Tdox.instagram_username("instagram.com/alice_ig/"), "alice_ig")
        for bad in ("", "https://instagram.com/p/abc", "instagram.com/explore/",
                    "bad handle", "this_name_is_far_too_long_for_instagram",
                    "alice.", "a..b", None):
            self.assertEqual(Tdox.instagram_username(bad), "", bad)

    def test_parse_user_fields_links_and_emails(self):
        payload = {"data": {"user": {
            "username": "alice_ig", "full_name": "Alice Smith",
            "biography": "hello mail hello@studio.fi",
            "external_url": "https://alice.fi",
            "bio_links": [
                {"url": "https://l.instagram.com/?u=https%3A%2F%2Fgithub.com"
                        "%2Falice&e=abc"},
                {"url": "https://instagram.com/alice_ig"},
            ],
            "business_email": "business@studio.fi",
            "public_email": "noreply@studio.fi",
            "edge_followed_by": {"count": 42},
            "edge_follow": {"count": 7},
            "edge_owner_to_timeline_media": {"count": 3},
            "is_verified": True, "is_private": False,
            "category_name": "Artist",
            "profile_pic_url_hd": "https://img.test/a.jpg",
            "id": "123",
        }}}
        info = Tdox.parse_instagram_user(payload, "alice_ig")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "hello mail hello@studio.fi")
        self.assertEqual(info["followers"], "42")
        self.assertEqual(info["following"], "7")
        self.assertEqual(info["posts"], "3")
        self.assertTrue(info["verified"])
        self.assertEqual(info["links"],
                         ["https://alice.fi", "https://github.com/alice"])
        self.assertEqual(info["emails"],
                         ["hello@studio.fi", "business@studio.fi"])
        self.assertEqual(info["avatar"], "https://img.test/a.jpg")
        self.assertEqual(info["id"], "123")
        self.assertEqual(info["category"], "Artist")
        self.assertEqual(Tdox.parse_instagram_user(payload, "bob"), {})
        self.assertEqual(Tdox.parse_instagram_user(None), {})
        self.assertEqual(Tdox.parse_instagram_user({"data": {"user": {}}}), {})

    def test_parse_page_meta_and_embedded_json(self):
        body = (
            '<html><head>'
            '<meta property="og:title" content="Alice Smith (@alice_ig) '
            '• Instagram photos and videos">'
            '<meta property="og:description" content="1,234 Followers, '
            '56 Following, 78 Posts - See Instagram photos and videos from '
            'Alice (@alice_ig)">'
            '<meta property="og:image" content="https://img.test/a.jpg">'
            '</head><body><script>{"full_name":"Alice Smith","biography":'
            '"bio here","external_url":"https://alice.fi"}</script>'
            '</body></html>')
        info = Tdox.parse_instagram_page(body, "alice_ig")
        self.assertEqual(info["username"], "alice_ig")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "bio here")
        self.assertEqual(info["links"], ["https://alice.fi"])
        self.assertEqual(info["followers"], "1,234")
        self.assertEqual(info["following"], "56")
        self.assertEqual(info["posts"], "78")
        self.assertEqual(info["avatar"], "https://img.test/a.jpg")
        self.assertEqual(Tdox.parse_instagram_page(body, "bob"), {})
        self.assertEqual(
            Tdox.parse_instagram_page("<title>Log in • Instagram</title>",
                                      "alice_ig"), {})

    async def test_lookup_api_primary_and_page_fallback(self):
        payload = {"data": {"user": {
            "username": "alice_ig", "full_name": "Alice",
            "biography": "bio", "edge_followed_by": {"count": 4}}}}
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append(url)
            self.assertEqual(kwargs["params"], {"username": "alice_ig"})
            self.assertEqual(kwargs["headers"]["x-ig-app-id"],
                             "936619743392459")
            return payload

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.instagram_lookup(None, "alice_ig", stream)
        self.assertEqual(calls, [
            "https://www.instagram.com/api/v1/users/web_profile_info/"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "instagram")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://www.instagram.com/alice_ig/")
        self.assertEqual(hit.confidence, 90)
        self.assertEqual(hit.extra["followers"], "4")
        self.assertEqual(hit.extra["username"], "alice_ig")
        self.assertEqual(hit.extra["profile_url"], hit.url)
        self.assertEqual(stream.hits, [hit])

        async def no_json(*args, **kwargs):
            return None

        page = Tdox.Page(
            200,
            '<meta property="og:title" content="Alice (@alice_ig) '
            '• Instagram photos and videos">'
            '<meta property="og:description" content="10 Followers, '
            '2 Following, 1 Posts - See Instagram photos and videos from '
            'Alice (@alice_ig)">',
            "https://www.instagram.com/alice_ig/", "text/html")
        fetch = mock.AsyncMock(return_value=page)
        with mock.patch.object(Tdox, "_json_page", new=no_json), \
                mock.patch.object(Tdox, "fetch_page", new=fetch):
            hits = await Tdox.instagram_lookup(None, "alice_ig", FakeStream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].confidence, 86)
        self.assertEqual(hits[0].extra["followers"], "10")

    async def test_lookup_invalid_does_not_hit_the_network(self):
        lookup = mock.AsyncMock(side_effect=AssertionError("network"))
        with mock.patch.object(Tdox, "_json_page", new=lookup):
            self.assertEqual(
                await Tdox.instagram_lookup(None, "bad handle", FakeStream()),
                [])
        lookup.assert_not_awaited()

    def test_parse_true_and_scrapier_profile_and_canonical_check(self):
        ts_payload = {"success": True, "data": {
            "platform": "instagram", "id": "123", "handle": "alice_ig",
            "displayName": "Alice Smith",
            "bio": "hello mail hello@studio.fi",
            "avatarUrl": "https://img.test/a.jpg",
            "url": "https://www.instagram.com/alice_ig/",
            "verified": True, "isPrivate": False,
            "followerCount": 42, "followingCount": 7, "postCount": 3,
            "category": "Artist",
            "externalLinks": ["https://alice.fi",
                              "https://instagram.com/alice_ig"],
        }}
        info = Tdox.parse_instagram_truescrape(ts_payload, "alice_ig")
        self.assertEqual(info["username"], "alice_ig")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "hello mail hello@studio.fi")
        self.assertEqual(info["followers"], "42")
        self.assertEqual(info["following"], "7")
        self.assertEqual(info["posts"], "3")
        self.assertTrue(info["verified"])
        self.assertEqual(info["links"], ["https://alice.fi"])
        self.assertEqual(info["emails"], ["hello@studio.fi"])
        self.assertEqual(info["avatar"], "https://img.test/a.jpg")
        self.assertEqual(info["id"], "123")
        self.assertEqual(info["category"], "Artist")
        self.assertEqual(Tdox.parse_instagram_truescrape(ts_payload, "bob"), {})
        self.assertEqual(Tdox.parse_instagram_truescrape(
            {"success": False}), {})
        self.assertEqual(Tdox.parse_instagram_truescrape(
            {"success": True, "data": {"platform": "tiktok",
                                       "handle": "alice_ig"}}), {})
        self.assertEqual(Tdox.parse_instagram_truescrape(None), {})

        payload = {"ok": True, "data": {
            "username": "alice_ig", "fullName": "Alice Smith",
            "biography": "hello mail hello@studio.fi",
            "externalUrls": [
                {"url": "https://alice.fi", "title": "Site"},
                {"lynx_url": "https://l.instagram.com/?u=https%3A%2F%2F"
                             "github.com%2Falice&e=abc"},
                {"url": "https://instagram.com/alice_ig"},
            ],
            "followersCount": 42, "followsCount": 7, "postsCount": 3,
            "verified": True, "private": False,
            "businessCategoryName": "Artist",
            "profilePicUrl": "https://img.test/a.jpg", "id": "123",
        }}
        info = Tdox.parse_instagram_scrapier(payload, "alice_ig")
        self.assertEqual(info["username"], "alice_ig")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "hello mail hello@studio.fi")
        self.assertEqual(info["followers"], "42")
        self.assertEqual(info["following"], "7")
        self.assertEqual(info["posts"], "3")
        self.assertTrue(info["verified"])
        self.assertEqual(info["links"],
                         ["https://alice.fi", "https://github.com/alice"])
        self.assertEqual(info["emails"], ["hello@studio.fi"])
        self.assertEqual(info["avatar"], "https://img.test/a.jpg")
        self.assertEqual(info["id"], "123")
        self.assertEqual(info["category"], "Artist")
        self.assertEqual(Tdox.parse_instagram_scrapier(payload, "bob"), {})
        self.assertEqual(Tdox.parse_instagram_scrapier({"ok": False}), {})
        self.assertEqual(Tdox.parse_instagram_scrapier(None), {})

    async def test_lookup_truescrape_fallback_when_direct_routes_fail(self):
        async def none(*args, **kwargs):
            return None

        page = Tdox.Page(200, "<title>Log in • Instagram</title>",
                         "https://www.instagram.com/accounts/login/",
                         "text/html")
        payload = {"success": True, "data": {
            "platform": "instagram", "handle": "alice_ig",
            "displayName": "Alice Smith",
            "bio": "bio hello@studio.fi",
            "avatarUrl": "https://img.test/a.jpg",
            "url": "https://www.instagram.com/alice_ig/",
            "verified": True, "followerCount": 42,
            "followingCount": 7, "postCount": 3,
            "externalLinks": ["https://alice.fi"], "id": "123"}}
        calls = []

        async def fake_post(session, url, body, **kwargs):
            calls.append((url, body, kwargs))
            return payload

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=none), \
                mock.patch.object(Tdox, "fetch_page",
                                  new=mock.AsyncMock(return_value=page)), \
                mock.patch.object(Tdox, "_post_json", new=fake_post):
            hits = await Tdox.instagram_lookup(None, "alice_ig", stream)
        self.assertEqual(len(calls), 1)
        url, body, kwargs = calls[0]
        self.assertEqual(url, Tdox.TRUESCRAPE_TOOL_URL)
        self.assertEqual(body, {
            "tool": "instagram-profile-viewer",
            "endpoint": "instagram.profile",
            "params": {"handle": "alice_ig"}})
        self.assertIn("truescrape.com/tools/instagram-profile-viewer",
                      kwargs["headers"]["Referer"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "instagram")
        self.assertEqual(hit.title, "Alice Smith")
        self.assertEqual(hit.url, "https://www.instagram.com/alice_ig/")
        self.assertEqual(hit.confidence, 84)
        self.assertEqual(hit.extra["resolver"], "truescrape")
        self.assertEqual(hit.extra["followers"], "42")
        self.assertEqual(hit.extra["posts"], "3")
        self.assertEqual(hit.extra["links"], ["https://alice.fi"])
        self.assertEqual(hit.extra["emails"], ["hello@studio.fi"])
        self.assertEqual(stream.hits, [hit])

    async def test_lookup_scrapier_secondary_fallback(self):
        async def none(*args, **kwargs):
            return None

        page = Tdox.Page(200, "<title>Log in • Instagram</title>",
                         "https://www.instagram.com/accounts/login/",
                         "text/html")
        payload = {"ok": True, "data": {
            "username": "alice_ig", "fullName": "Alice Smith",
            "biography": "bio", "externalUrls": [{"url": "https://alice.fi"}],
            "followersCount": 42, "followsCount": 7, "postsCount": 3,
            "profilePicUrl": "https://img.test/a.jpg", "id": "123"}}
        calls = []

        async def fake_post(session, url, body, **kwargs):
            calls.append((url, body))
            if url == Tdox.TRUESCRAPE_TOOL_URL:
                return {"success": False, "status": 429}
            return payload

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=none), \
                mock.patch.object(Tdox, "fetch_page",
                                  new=mock.AsyncMock(return_value=page)), \
                mock.patch.object(Tdox, "_post_json", new=fake_post):
            hits = await Tdox.instagram_lookup(None, "alice_ig", stream)
        self.assertEqual([url for url, _ in calls],
                         [Tdox.TRUESCRAPE_TOOL_URL,
                          Tdox.SCRAPIER_IG_TOOL_URL])
        self.assertEqual(calls[1][1], {"handle": "alice_ig"})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].confidence, 84)
        self.assertEqual(hits[0].extra["resolver"], "scrapier")
        self.assertEqual(stream.hits, hits)

    async def test_lookup_rejects_fallback_wrong_account(self):
        async def none(*args, **kwargs):
            return None

        page = Tdox.Page(200, "<title>Log in • Instagram</title>",
                         "https://www.instagram.com/alice_ig/", "text/html")
        wrong = {"ok": True, "data": {"username": "bob", "fullName": "Bob",
                                         "followersCount": 9}}
        calls = []

        async def fake_post(session, url, *args, **kwargs):
            calls.append(url)
            return wrong

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=none), \
                mock.patch.object(Tdox, "fetch_page",
                                  new=mock.AsyncMock(return_value=page)), \
                mock.patch.object(Tdox, "_post_json", new=fake_post):
            self.assertEqual(
                await Tdox.instagram_lookup(None, "alice_ig", stream), [])
        self.assertEqual(calls,
                         [Tdox.TRUESCRAPE_TOOL_URL,
                          Tdox.SCRAPIER_IG_TOOL_URL])
        self.assertEqual(stream.hits, [])

    async def test_lookup_empty_when_api_page_and_fallbacks_fail(self):
        async def none(*args, **kwargs):
            return None

        page = Tdox.Page(200, "<title>Log in • Instagram</title>",
                         "https://www.instagram.com/alice_ig/", "text/html")
        fallback = mock.AsyncMock(return_value=None)
        with mock.patch.object(Tdox, "_json_page", new=none), \
                mock.patch.object(Tdox, "fetch_page",
                                  new=mock.AsyncMock(return_value=page)), \
                mock.patch.object(Tdox, "_post_json", new=fallback):
            self.assertEqual(
                await Tdox.instagram_lookup(None, "alice_ig", FakeStream()),
                [])
        self.assertEqual(fallback.await_count, 2)


class TwitterTests(SocialTestBase):

    def test_username_forms_and_reserved_paths(self):
        self.assertEqual(Tdox.twitter_username("alice_x"), "alice_x")
        self.assertEqual(Tdox.twitter_username("@alice_x"), "alice_x")
        self.assertEqual(
            Tdox.twitter_username("https://x.com/alice_x?s=20"), "alice_x")
        self.assertEqual(
            Tdox.twitter_username("https://mobile.twitter.com/alice_x"),
            "alice_x")
        for bad in ("", "a/b", "@bad name", "sixteen_char_xxx",
                    "https://x.com/intent/follow?u=1",
                    "https://x.com/i/status/1", None):
            self.assertEqual(Tdox.twitter_username(bad), "", bad)

    def test_parse_fxtwitter_fields(self):
        data = {"code": 200, "user": {
            "id": "11", "screen_name": "alice_x", "name": "Alice",
            "description": "bio mail hi@studio.fi https://alice.fi",
            "location": "Helsinki", "followers": 10, "following": 3,
            "joined": "Mon Jun 01 12:00:00 +0000 2020",
            "verified": True, "protected": False,
            "avatar_url": "https://img.test/x.jpg",
            "website": "https://alice.fi",
        }}
        info = Tdox.parse_fxtwitter(data, "alice_x")
        self.assertEqual(info["username"], "alice_x")
        self.assertEqual(info["name"], "Alice")
        self.assertEqual(info["followers"], "10")
        self.assertEqual(info["following"], "3")
        self.assertEqual(info["joined"], "2020-06-01")
        self.assertEqual(info["location"], "Helsinki")
        self.assertTrue(info["verified"])
        self.assertEqual(info["emails"], ["hi@studio.fi"])
        self.assertEqual(info["links"], ["https://alice.fi"])
        self.assertEqual(info["avatar"], "https://img.test/x.jpg")
        self.assertEqual(Tdox.parse_fxtwitter(data, "bob"), {})
        self.assertEqual(Tdox.parse_fxtwitter([], ""), {})

    def test_parse_twitter_page_meta(self):
        body = (
            '<html><head>'
            '<meta property="og:title" content="Alice (@alice_x) / X">'
            '<meta property="og:description" content="My bio 10 Followers '
            '3 Following">'
            '<meta property="og:image" content="https://img.test/x.jpg">'
            '</head></html>')
        info = Tdox.parse_twitter_page(body, "alice_x")
        self.assertEqual(info["name"], "Alice")
        self.assertEqual(info["bio"], "My bio 10 Followers 3 Following")
        self.assertEqual(info["followers"], "10")
        self.assertEqual(info["following"], "3")
        self.assertEqual(info["avatar"], "https://img.test/x.jpg")
        self.assertEqual(Tdox.parse_twitter_page(body, "bob"), {})
        login = ('<meta property="og:title" content="Log in to X">')
        self.assertEqual(Tdox.parse_twitter_page(login, "alice_x"), {})

    async def test_lookup_api_primary_and_page_fallback(self):
        data = {"user": {"screen_name": "alice_x", "name": "Alice",
                         "description": "bio"}}
        json_calls = []

        async def fake_json(session, url, **kwargs):
            json_calls.append(url)
            return data

        fetch = mock.AsyncMock(side_effect=AssertionError("page fetched"))
        with mock.patch.object(Tdox, "_json_page", new=fake_json), \
                mock.patch.object(Tdox, "fetch_page", new=fetch):
            hits = await Tdox.twitter_lookup(None, "alice_x", FakeStream())
        self.assertEqual(json_calls, ["https://api.fxtwitter.com/alice_x"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "twitter")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "Alice")
        self.assertEqual(hit.url, "https://x.com/alice_x")
        self.assertEqual(hit.confidence, 90)
        self.assertEqual(hit.extra["username"], "alice_x")
        fetch.assert_not_awaited()

        async def no_json(*args, **kwargs):
            return None

        page = Tdox.Page(
            200,
            '<meta property="og:title" content="Alice (@alice_x) / X">'
            '<meta property="og:description" content="Bio text 5 Followers">',
            "https://x.com/alice_x", "text/html")
        with mock.patch.object(Tdox, "_json_page", new=no_json), \
                mock.patch.object(Tdox, "fetch_page",
                                  new=mock.AsyncMock(return_value=page)):
            hits = await Tdox.twitter_lookup(None, "alice_x", FakeStream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].confidence, 84)
        self.assertEqual(hits[0].extra["bio"], "Bio text 5 Followers")

    async def test_lookup_invalid_does_not_hit_the_network(self):
        lookup = mock.AsyncMock(side_effect=AssertionError("network"))
        with mock.patch.object(Tdox, "_json_page", new=lookup):
            self.assertEqual(
                await Tdox.twitter_lookup(None, "bad name", FakeStream()), [])
        lookup.assert_not_awaited()


class FacebookTests(SocialTestBase):

    def test_username_forms_and_reserved_paths(self):
        self.assertEqual(Tdox.facebook_username("alice.smith"), "alice.smith")
        self.assertEqual(
            Tdox.facebook_username("https://www.facebook.com/alice.smith/"),
            "alice.smith")
        self.assertEqual(
            Tdox.facebook_username("https://m.facebook.com/alice.smith"),
            "alice.smith")
        self.assertEqual(
            Tdox.facebook_username(
                "https://www.facebook.com/profile.php?id=100001234567890"),
            "100001234567890")
        self.assertEqual(
            Tdox.facebook_username(
                "https://www.facebook.com/people/Alice-Smith/100001234567890/"),
            "100001234567890")
        self.assertEqual(Tdox.facebook_username("nasa"), "nasa")
        self.assertEqual(
            Tdox.facebook_username("https://www.facebook.com/nike"),
            "nike")
        for bad in ("", "https://facebook.com/groups/test", "abc",
                    "https://facebook.com/login", "bad name",
                    "https://facebook.com/profile.php", None):
            self.assertEqual(Tdox.facebook_username(bad), "", bad)

    def test_parse_page_and_canonical_check(self):
        body = (
            '<html><head>'
            '<meta property="og:title" content="Alice Smith | Facebook">'
            '<meta property="og:description" content="Lives in Helsinki. '
            'Coffee and code. Write to alice@studio.fi 1,234 followers">'
            '<meta property="og:url" content="https://www.facebook.com/'
            'alice.smith">'
            '<meta property="og:image" content="https://img.test/fb.jpg">'
            '<meta property="al:android:url" '
            'content="fb://profile/100001234567890">'
            '<script>{"website":"https://alice.fi"}</script>'
            '</head></html>')
        info = Tdox.parse_facebook_page(body, "alice.smith")
        self.assertEqual(info["username"], "alice.smith")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["location"], "Helsinki")
        self.assertEqual(info["bio"], "Lives in Helsinki. Coffee and code. "
                         "Write to alice@studio.fi 1,234 followers")
        self.assertEqual(info["emails"], ["alice@studio.fi"])
        self.assertEqual(info["followers"], "1,234")
        self.assertEqual(info["links"], ["https://alice.fi"])
        self.assertEqual(info["avatar"], "https://img.test/fb.jpg")
        self.assertEqual(info["id"], "100001234567890")
        self.assertEqual(Tdox.parse_facebook_page(body, "bob"), {})

        generic = ('<meta property="og:title" content="Alice Smith | '
                   'Facebook"><meta property="og:description" content="Alice '
                   'Smith is on Facebook. Join Facebook to connect with Alice '
                   'Smith."><meta property="og:url" content="https://www.'
                   'facebook.com/alice.smith">')
        info = Tdox.parse_facebook_page(generic, "alice.smith")
        self.assertEqual(info["bio"], "")

        login = ('<meta property="og:title" content="Log in or sign up to '
                 'view"><meta property="og:url" content="https://www.'
                 'facebook.com/login/">')
        self.assertEqual(Tdox.parse_facebook_page(login, "alice.smith"), {})

        numeric = (
            '<meta property="og:title" content="Alice | Facebook">'
            '<meta property="og:url" content="https://www.facebook.com/'
            'profile.php?id=100001234567890">')
        self.assertEqual(
            Tdox.parse_facebook_page(numeric, "100001234567890")["id"],
            "100001234567890")

    async def test_lookup_primary_and_mobile_fallback(self):
        body = (
            '<meta property="og:title" content="Alice Smith | Facebook">'
            '<meta property="og:description" content="Bio text">'
            '<meta property="og:url" content="https://www.facebook.com/'
            'alice.smith">')
        page = Tdox.Page(200, body, "https://www.facebook.com/alice.smith",
                         "text/html")
        fetch = mock.AsyncMock(return_value=page)
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            hits = await Tdox.facebook_lookup(None, "alice.smith",
                                               FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "facebook")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "Alice Smith")
        self.assertEqual(hit.url, "https://www.facebook.com/alice.smith")
        self.assertEqual(hit.confidence, 88)
        self.assertEqual(hit.extra["bio"], "Bio text")
        self.assertEqual(fetch.await_count, 1)

        login = Tdox.Page(200, "<title>Log in</title>",
                          "https://www.facebook.com/login/", "text/html")
        mobile = Tdox.Page(200, body,
                           "https://m.facebook.com/alice.smith", "text/html")
        pages = [login, mobile]
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            return pages.pop(0)

        with mock.patch.object(Tdox, "fetch_page", new=fake_fetch):
            hits = await Tdox.facebook_lookup(None, "alice.smith",
                                               FakeStream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].confidence, 84)
        self.assertEqual(calls, ["https://www.facebook.com/alice.smith",
                                 "https://m.facebook.com/alice.smith"])

    async def test_lookup_invalid_does_not_hit_the_network(self):
        lookup = mock.AsyncMock(side_effect=AssertionError("network"))
        with mock.patch.object(Tdox, "fetch_page", new=lookup):
            self.assertEqual(
                await Tdox.facebook_lookup(None, "bad name", FakeStream()),
                [])
        lookup.assert_not_awaited()

    def test_parse_true_and_scrapier_page_and_canonical_check(self):
        ts_payload = {"success": True, "data": {
            "platform": "facebook", "id": "100044561550831",
            "handle": "alice.smith", "displayName": "Alice Smith",
            "bio": "Bio text write alice@studio.fi",
            "category": "Artist", "location": "Helsinki",
            "verified": True, "avatarUrl": "https://img.test/fb.jpg",
            "url": "https://www.facebook.com/alice.smith",
            "externalLinks": ["https://alice.fi", "https://studio.fi"],
            "followerCount": 1234, "followingCount": 5,
        }}
        info = Tdox.parse_facebook_truescrape(ts_payload, "alice.smith")
        self.assertEqual(info["username"], "alice.smith")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "Bio text write alice@studio.fi")
        self.assertEqual(info["location"], "Helsinki")
        self.assertEqual(info["followers"], "1234")
        self.assertEqual(info["links"],
                         ["https://alice.fi", "https://studio.fi"])
        self.assertEqual(info["emails"], ["alice@studio.fi"])
        self.assertEqual(info["avatar"], "https://img.test/fb.jpg")
        self.assertEqual(info["id"], "100044561550831")
        self.assertEqual(info["category"], "Artist")
        self.assertEqual(
            Tdox.parse_facebook_truescrape(ts_payload, "100044561550831")
            ["id"], "100044561550831")
        self.assertEqual(Tdox.parse_facebook_truescrape(ts_payload, "bob"), {})
        self.assertEqual(Tdox.parse_facebook_truescrape(
            {"success": False}), {})
        self.assertEqual(Tdox.parse_facebook_truescrape(
            {"success": True, "data": {"platform": "instagram",
                                       "handle": "alice.smith"}}), {})
        short = {"success": True, "data": {
            "platform": "facebook", "handle": "nasa", "displayName": "NASA",
            "id": "100044561550831",
            "url": "https://www.facebook.com/nasa", "followerCount": 10}}
        self.assertEqual(
            Tdox.parse_facebook_truescrape(short, "nasa")["username"],
            "nasa")
        generic = {"success": True, "data": {
            "platform": "facebook", "handle": "alice.smith",
            "displayName": "Alice Smith",
            "bio": "Alice Smith is on Facebook. Join Facebook to connect "
                   "with Alice Smith.",
            "id": "100044561550831",
            "url": "https://www.facebook.com/alice.smith",
            "followerCount": 5}}
        self.assertEqual(
            Tdox.parse_facebook_truescrape(generic, "alice.smith")["bio"],
            "")

        payload = {"ok": True, "data": {"page": {
            "id": "100044561550831", "name": "Alice Smith",
            "username": "alice.smith",
            "url": "https://www.facebook.com/alice.smith/",
            "avatar": "https://img.test/fb.jpg",
            "category": "Artist",
            "intro": "Bio text write alice@studio.fi",
            "followers": 1234, "following": 5,
            "website": "alice.fi",
            "websites": ["https://alice.fi", "https://studio.fi"],
            "email": "hello@studio.fi", "address": "Helsinki",
        }}}
        info = Tdox.parse_facebook_scrapier(payload, "alice.smith")
        self.assertEqual(info["username"], "alice.smith")
        self.assertEqual(info["name"], "Alice Smith")
        self.assertEqual(info["bio"], "Bio text write alice@studio.fi")
        self.assertEqual(info["location"], "Helsinki")
        self.assertEqual(info["followers"], "1234")
        self.assertEqual(info["links"],
                         ["https://alice.fi", "https://studio.fi"])
        self.assertEqual(info["emails"],
                         ["alice@studio.fi", "hello@studio.fi"])
        self.assertEqual(info["avatar"], "https://img.test/fb.jpg")
        self.assertEqual(info["id"], "100044561550831")
        self.assertEqual(info["category"], "Artist")
        self.assertEqual(
            Tdox.parse_facebook_scrapier(payload, "100044561550831")["id"],
            "100044561550831")
        self.assertEqual(Tdox.parse_facebook_scrapier(payload, "bob"), {})
        self.assertEqual(Tdox.parse_facebook_scrapier({"ok": False}), {})
        self.assertEqual(Tdox.parse_facebook_scrapier(None), {})

    async def test_lookup_truescrape_fallback_when_direct_pages_fail(self):
        login = Tdox.Page(200, "<title>Log in</title>",
                          "https://www.facebook.com/login/", "text/html")
        payload = {"success": True, "data": {
            "platform": "facebook", "id": "100044561550831",
            "handle": "alice.smith", "displayName": "Alice Smith",
            "bio": "Bio text write alice@studio.fi",
            "location": "Helsinki",
            "avatarUrl": "https://img.test/fb.jpg",
            "url": "https://www.facebook.com/alice.smith",
            "externalLinks": ["https://alice.fi"],
            "followerCount": 1234}}
        fetch = mock.AsyncMock(return_value=login)
        calls = []

        async def fake_post(session, url, body, **kwargs):
            calls.append((url, body, kwargs))
            return payload

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", new=fetch), \
                mock.patch.object(Tdox, "_post_json", new=fake_post):
            hits = await Tdox.facebook_lookup(None, "alice.smith", stream)
        self.assertEqual(fetch.await_count, 2)
        self.assertEqual(len(calls), 1)
        url, body, kwargs = calls[0]
        self.assertEqual(url, Tdox.TRUESCRAPE_TOOL_URL)
        self.assertEqual(body, {
            "tool": "facebook-profile-viewer",
            "endpoint": "facebook.profile",
            "params": {"url": "https://www.facebook.com/alice.smith"}})
        self.assertIn("truescrape.com/tools/facebook-profile-viewer",
                      kwargs["headers"]["Referer"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "facebook")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "Alice Smith")
        self.assertEqual(hit.url, "https://www.facebook.com/alice.smith")
        self.assertEqual(hit.confidence, 84)
        self.assertEqual(hit.extra["resolver"], "truescrape")
        self.assertEqual(hit.extra["followers"], "1234")
        self.assertEqual(hit.extra["bio"], "Bio text write alice@studio.fi")
        self.assertEqual(hit.extra["emails"], ["alice@studio.fi"])
        self.assertEqual(stream.hits, [hit])

    async def test_lookup_scrapier_secondary_fallback(self):
        login = Tdox.Page(200, "<title>Log in</title>",
                          "https://www.facebook.com/login/", "text/html")
        payload = {"ok": True, "data": {"page": {
            "id": "100044561550831", "name": "Alice Smith",
            "username": "alice.smith",
            "url": "https://www.facebook.com/alice.smith/",
            "intro": "Bio text", "followers": 1234,
            "websites": ["https://alice.fi"],
            "email": "hello@studio.fi",
            "avatar": "https://img.test/fb.jpg"}}}
        calls = []

        async def fake_post(session, url, body, **kwargs):
            calls.append((url, body))
            if url == Tdox.TRUESCRAPE_TOOL_URL:
                return {"success": False, "status": 429}
            return payload

        fetch = mock.AsyncMock(return_value=login)
        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", new=fetch), \
                mock.patch.object(Tdox, "_post_json", new=fake_post):
            hits = await Tdox.facebook_lookup(None, "alice.smith", stream)
        self.assertEqual(fetch.await_count, 2)
        self.assertEqual([url for url, _ in calls],
                         [Tdox.TRUESCRAPE_TOOL_URL,
                          Tdox.SCRAPIER_FB_TOOL_URL])
        self.assertEqual(calls[1][1],
                         {"page": "https://www.facebook.com/alice.smith"})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].confidence, 82)
        self.assertEqual(hits[0].extra["resolver"], "scrapier")
        self.assertEqual(hits[0].extra["followers"], "1234")
        self.assertEqual(stream.hits, hits)

    async def test_lookup_rejects_fallback_wrong_page(self):
        login = Tdox.Page(200, "<title>Log in</title>",
                          "https://www.facebook.com/login/", "text/html")
        wrong = {"ok": True, "data": {"page": {
            "id": "999", "name": "Bob", "username": "bob",
            "url": "https://www.facebook.com/bob/"}}}

        async def fake_post(*args, **kwargs):
            return wrong

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=login)), \
                mock.patch.object(Tdox, "_post_json", new=fake_post):
            self.assertEqual(
                await Tdox.facebook_lookup(None, "alice.smith", stream), [])
        self.assertEqual(stream.hits, [])


class DiscordLookupTests(SocialTestBase):

    async def test_lookup_rejects_non_discord_values(self):
        token = mock.patch.object(Tdox, "discord_token", return_value=None)
        public = mock.AsyncMock(side_effect=AssertionError("lookup"))
        with token, mock.patch.object(Tdox, "discord_public_lookup",
                                      new=public):
            for value in ("alice", "", "https://discord.gg/abc",
                          "https://discord.com/channels/1/2", None):
                self.assertEqual(
                    await Tdox.discord_lookup(None, value, FakeStream()), [])
        public.assert_not_awaited()

    async def test_public_lookup_and_connections_are_emitted(self):
        profile = Tdox.Hit(
            "discord-lookup", "discord", "alice", detail="public",
            url=f"https://discord.com/users/{UID}", confidence=90, scope="",
            extra={"id": UID, "username": "alice"})
        link_hits = [
            Tdox.Hit("discord-connection", "connection", "github: alice",
                     confidence=95, scope="linked",
                     extra={"type": "github", "name": "alice", "id": "42",
                            "verified": True, "weak_link": False}),
            Tdox.Hit("discord-connection", "connection", "twitter: bob",
                     confidence=85, scope="handle",
                     extra={"type": "twitter", "name": "bob", "id": "7",
                            "verified": False, "weak_link": True}),
        ]
        connections = [
            {"type": "github", "name": "alice", "id": "42",
             "verified": True},
            {"type": "twitter", "name": "bob", "id": "7",
             "verified": False},
        ]

        async def fake_public(session, user_id, stream, scope="target"):
            self.assertEqual(user_id, UID)
            self.assertEqual(scope, "")
            return {"id": UID, "username": "alice"}, [profile]

        async def fake_connections(session, user_id, stream):
            return connections, link_hits

        seen_connections = []

        async def fake_connection_lookup(session, ctype, name, cid, stream):
            seen_connections.append((ctype, name, cid))
            if ctype == "github":
                return [Tdox.Hit("github", "enriched", name, confidence=95)]
            return [Tdox.Hit("twitter", "profile:social", "Bob",
                             confidence=90)]

        stream = FakeStream()
        with mock.patch.object(Tdox, "discord_token", return_value=None), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_connections), \
                mock.patch.object(Tdox, "_lookup_connection",
                                  new=fake_connection_lookup):
            hits = await Tdox.discord_lookup(
                None, f"https://discord.com/users/{UID}", stream)
        self.assertEqual(seen_connections, [("github", "alice", "42"),
                                            ("twitter", "bob", "7")])
        self.assertEqual([hit.source for hit in hits],
                         ["discord-lookup", "discord-connection",
                          "discord-connection", "github", "twitter"])
        self.assertEqual(hits[0].scope, "")
        github = hits[3]
        bob = hits[4]
        self.assertEqual(github.scope, "linked")
        self.assertEqual(bob.scope, "handle")
        self.assertTrue(bob.extra["weak_link"])
        self.assertIn("discord connection twitter: bob", bob.via)

    async def test_token_path_filters_snowflake_and_skips_public_profile(self):
        snow = Tdox.Hit("snowflake", "discord", "account created")
        profile = Tdox.Hit("discord-profile", "discord", "alice",
                           confidence=95, scope="",
                           extra={"id": UID, "username": "alice"})
        conn = Tdox.Hit(
            "discord-connection", "connection", "github: alice",
            confidence=95, scope="linked",
            extra={"type": "github", "name": "alice", "id": "42",
                   "verified": True, "weak_link": False})

        async def fake_profile(session, user_id, stream, *args, **kwargs):
            self.assertEqual(kwargs.get("scope"), "")
            return [snow, profile, conn]

        public = mock.AsyncMock(side_effect=AssertionError("public lookup"))
        connections = mock.AsyncMock(
            side_effect=AssertionError("public connections"))
        with mock.patch.object(Tdox, "discord_token", return_value="tok"), \
                mock.patch.object(Tdox, "discord_profile_full",
                                  new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=public), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=connections):
            hits = await Tdox.discord_lookup(None, UID, FakeStream())
        self.assertEqual([hit.source for hit in hits],
                         ["discord-profile", "discord-connection"])
        self.assertEqual(hits[0].scope, "")
        public.assert_not_awaited()
        connections.assert_not_awaited()

    async def test_public_connection_error_is_safe(self):
        profile = Tdox.Hit("discord-lookup", "discord", "alice", scope="")

        async def fake_public(session, user_id, stream, scope="target"):
            return {"id": UID}, [profile]

        async def boom(session, user_id, stream):
            raise RuntimeError("connections down")

        with mock.patch.object(Tdox, "discord_token", return_value=None), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=boom):
            hits = await Tdox.discord_lookup(None, UID, FakeStream())
        self.assertEqual(hits, [profile])


THREADS_META = (
    '<title>Threads</title>'
    '<meta property="og:title" '
    'content="Mark Zuckerberg (@zuck) &#8226; Threads">'
    '<meta property="og:description" '
    'content="5.8M Followers &#8226; 182 Threads &#8226; Mostly '
    'superintelligence and MMA takes. See the latest conversations '
    'with @zuck.">')
THREADS_TRUESCRAPE = {
    "success": True,
    "data": {
        "id": "39283092279", "platform": "threads",
        "handle": "tchieu47", "displayName": "Tr\u1ea7n Hi\u1ebfu",
        "bio": "", "verified": False,
        "avatarUrl": "https://img.test/avatar.jpg",
        "externalLinks": ["https://kayari.site",
                         "https://guns.lol/hano47",
                         "https://www.threads.com/@tchieu47"],
        "followerCount": 0, "followingCount": None, "postCount": None,
    },
}


SNAPCHAT_TRUESCRAPE = {
    "success": True,
    "data": {
        "platform": "snapchat", "id": "djkhaled305",
        "handle": "djkhaled305", "displayName": "DJ Khaled",
        "bio": "FATHER | CEO | MOGUL  djkhaled@djkhaled.test",
        "avatarUrl": "https://img.test/snap.jpg",
        "url": "https://www.snapchat.com/@djkhaled305",
        "verified": True, "followerCount": 11154800,
        "followingCount": None, "postCount": 12, "isPrivate": False,
        "externalLinks": ["https://djkhaled.test",
                          "https://www.snapchat.com/@djkhaled305"],
        "location": "Miami", "createdAt": "2019-05-16T15:46:50.483Z",
    },
}

SNAPCHAT_JINA_HTML = (
    '<html><head>'
    '<title>DJ Khaled (@djkhaled305) | Snapchat Stories, Spotlight '
    '&amp; Lenses</title>'
    '<meta property="og:title" content="DJ Khaled on Snapchat">'
    '<meta property="og:description" content="DJ Khaled is on Snapchat!">'
    '<meta name="description" content="DJ Khaled is on Snapchat! (@djkhaled305) '
    '| 11.2m Subscribers | FATHER | CEO | MOGUL | Last updated: 12/17/2026">'
    '<meta property="og:url" content="https://www.snapchat.com/@djkhaled305">'
    '<link rel="canonical" href="https://www.snapchat.com/@djkhaled305">'
    '<meta property="og:image" content="https://img.test/snap.jpg">'
    '</head><body>'
    '<p data-testid="profile-bio">FATHER | CEO | MOGUL</p>'
    '<span aria-label="Verified profile badge"></span>'
    '<script>{"subscriberCount":11154800,'
    '"websiteUrl":"https://djkhaled.test"}</script>'
    '</body></html>'
)


class SnapchatTests(SocialTestBase):

    def test_parse_direct_and_jina_pages_and_verify_handle(self):
        direct = ('<meta property="og:title" content="Daniel Coble on Snapchat">'
                  '<meta property="og:description" '
                  'content="Daniel Coble is on Snapchat!">')
        info = Tdox.parse_snapchat(direct)
        self.assertEqual(info["name"], "Daniel Coble")
        jina = Tdox.parse_snapchat(SNAPCHAT_JINA_HTML, "djkhaled305")
        self.assertEqual(jina["username"], "djkhaled305")
        self.assertEqual(jina["name"], "DJ Khaled")
        self.assertEqual(jina["bio"], "FATHER | CEO | MOGUL")
        self.assertEqual(jina["followers"], "11154800")
        self.assertEqual(jina["links"], ["https://djkhaled.test"])
        self.assertTrue(jina["verified"])
        self.assertEqual(Tdox.parse_snapchat(SNAPCHAT_JINA_HTML,
                                            "someoneelse"), {})
        generic = ('<title>Snapchat</title>'
                   '<meta property="og:title" content="Snapchat">')
        self.assertEqual(Tdox.parse_snapchat(generic, "nobody"), {})

    def test_parse_truescrape_profile_and_reject_other_handles(self):
        info = Tdox.parse_snapchat_truescrape(SNAPCHAT_TRUESCRAPE,
                                              "djkhaled305")
        self.assertEqual(info["username"], "djkhaled305")
        self.assertEqual(info["name"], "DJ Khaled")
        self.assertEqual(info["followers"], "11154800")
        self.assertEqual(info["posts"], "12")
        self.assertEqual(info["links"], ["https://djkhaled.test"])
        self.assertEqual(info["emails"], ["djkhaled@djkhaled.test"])
        self.assertEqual(info["location"], "Miami")
        self.assertTrue(info["verified"])
        self.assertEqual(Tdox.parse_snapchat_truescrape(
            SNAPCHAT_TRUESCRAPE, "someoneelse"), {})
        wrong = {"success": True,
                 "data": {"platform": "instagram", "handle": "djkhaled305"}}
        self.assertEqual(Tdox.parse_snapchat_truescrape(wrong,
                                                        "djkhaled305"), {})
        self.assertEqual(Tdox.parse_snapchat_truescrape(
            {"success": False, "error": "upstream_not_found"}), {})

    async def test_snapchat_falls_back_to_truescrape_after_403(self):
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            return Tdox.Page(403, "403 Forbidden", url, "text/html")

        async def fake_post(session, url, body, **kwargs):
            calls.append((url, body, kwargs))
            return SNAPCHAT_TRUESCRAPE

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_post_json", side_effect=fake_post):
            hits = await Tdox.snapchat_full(
                None, "djkhaled305", stream)
        self.assertEqual([url for url in calls[:1]],
                         ["https://www.snapchat.com/add/djkhaled305"])
        url, body, kwargs = calls[1]
        self.assertEqual(url, Tdox.TRUESCRAPE_TOOL_URL)
        self.assertEqual(body, {
            "tool": "snapchat-profile-viewer",
            "endpoint": "snapchat.profile",
            "params": {"handle": "djkhaled305"}})
        self.assertIn("snapchat-profile-viewer", kwargs["headers"]["Referer"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "snapchat")
        self.assertEqual(hit.title, "DJ Khaled")
        self.assertEqual(hit.confidence, 84)
        self.assertEqual(hit.extra["resolver"], "truescrape")
        self.assertEqual(hit.extra["followers"], "11154800")
        self.assertEqual(hit.extra["emails"], ["djkhaled@djkhaled.test"])
        self.assertEqual(stream.hits, hits)

    async def test_snapchat_jina_secondary_fallback(self):
        fetched = []

        async def fake_fetch(session, method, url, **kwargs):
            fetched.append(url)
            if url.startswith(Tdox.JINA_READER_URL):
                return Tdox.Page(200, SNAPCHAT_JINA_HTML, url, "text/html")
            return Tdox.Page(403, "403 Forbidden", url, "text/html")

        async def fake_post(*args, **kwargs):
            return {"success": False, "status": 429}

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_post_json", side_effect=fake_post):
            hits = await Tdox.snapchat_full(None, "djkhaled305", stream)
        self.assertEqual(fetched, [
            "https://www.snapchat.com/add/djkhaled305",
            "https://r.jina.ai/https://www.snapchat.com/add/djkhaled305"])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].confidence, 80)
        self.assertEqual(hits[0].extra["resolver"], "jina")
        self.assertEqual(hits[0].extra["followers"], "11154800")
        self.assertEqual(hits[0].extra["bio"], "FATHER | CEO | MOGUL")
        self.assertEqual(stream.hits, hits)

    async def test_snapchat_wrong_jina_handle_and_invalid_handle_skip(self):
        wrong = SNAPCHAT_JINA_HTML.replace("@djkhaled305", "@someoneelse")

        async def fake_fetch(session, method, url, **kwargs):
            if url.startswith(Tdox.JINA_READER_URL):
                return Tdox.Page(200, wrong, url, "text/html")
            return Tdox.Page(403, "403 Forbidden", url, "text/html")

        async def fake_post(*args, **kwargs):
            return None

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_post_json", side_effect=fake_post):
            self.assertEqual(await Tdox.snapchat_full(
                None, "djkhaled305", FakeStream()), [])
        fetch = mock.AsyncMock(side_effect=AssertionError("network"))
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            self.assertEqual(await Tdox.snapchat_full(
                None, "bad name", FakeStream()), [])
        fetch.assert_not_awaited()


class ThreadsTests(SocialTestBase):

    def test_parse_truescrape_profile_and_reject_other_handles(self):
        info = Tdox.parse_threads_truescrape(THREADS_TRUESCRAPE, "tchieu47")
        self.assertEqual(info["username"], "tchieu47")
        self.assertEqual(info["name"], "Tr\u1ea7n Hi\u1ebfu")
        self.assertEqual(info["followers"], "0")
        self.assertEqual(info["posts"], "")
        self.assertEqual(info["links"],
                         ["https://kayari.site",
                          "https://guns.lol/hano47"])
        self.assertEqual(info["id"], "39283092279")
        self.assertEqual(Tdox.parse_threads_truescrape(
            THREADS_TRUESCRAPE, "someoneelse"), {})
        wrong = {"success": True,
                 "data": {"platform": "instagram", "handle": "tchieu47"}}
        self.assertEqual(Tdox.parse_threads_truescrape(wrong, "tchieu47"), {})
        self.assertEqual(Tdox.parse_threads_truescrape(
            {"success": False, "error": "upstream_not_found"}), {})

    async def test_threads_falls_back_to_truescrape_after_429(self):
        calls = []

        async def fake_fetch(session, method, url, **kwargs):
            calls.append(url)
            return Tdox.Page(429, "", url, "text/html")

        async def fake_post(session, url, body, **kwargs):
            self.assertEqual(url, Tdox.TRUESCRAPE_TOOL_URL)
            self.assertEqual(body, {
                "tool": "threads-profile-viewer",
                "endpoint": "threads.profile",
                "params": {"handle": "tchieu47"}})
            self.assertEqual(kwargs["headers"]["Origin"],
                             "https://truescrape.com")
            self.assertIn("threads-profile-viewer",
                          kwargs["headers"]["Referer"])
            return THREADS_TRUESCRAPE

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_post_json", side_effect=fake_post):
            hits = await Tdox.threads_full(None, "tchieu47", stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "threads")
        self.assertEqual(hit.extra["name"], "Tr\u1ea7n Hi\u1ebfu")
        self.assertEqual(hit.extra["followers"], "0")
        self.assertEqual(hit.extra["resolver"], "truescrape")
        self.assertEqual(hit.extra["links"],
                         ["https://kayari.site",
                          "https://guns.lol/hano47"])
        self.assertEqual(hit.confidence, 84)
        self.assertEqual(stream.hits, hits)

    async def test_threads_falls_back_to_jina_html_when_tools_fail(self):
        async def fake_fetch(session, method, url, **kwargs):
            if url.startswith("https://r.jina.ai/"):
                self.assertEqual(
                    url, "https://r.jina.ai/https://www.threads.com/@zuck")
                self.assertEqual(kwargs["headers"].get("X-Return-Format"),
                                 "html")
                return Tdox.Page(200, THREADS_META, url, "text/html")
            return Tdox.Page(429, "", url, "text/html")

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_post_json", return_value=None):
            hits = await Tdox.threads_full(None, "zuck", stream)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].extra["resolver"], "jina")
        self.assertEqual(hits[0].extra["name"], "Mark Zuckerberg")
        self.assertEqual(hits[0].extra["followers"], "5.8M")
        self.assertEqual(hits[0].confidence, 80)

    async def test_threads_rejects_wrong_account_from_fallbacks(self):
        payload = {"success": True, "data": {
            "platform": "threads", "handle": "someoneelse",
            "displayName": "Other"}}

        async def fake_fetch(session, method, url, **kwargs):
            if url.startswith("https://r.jina.ai/"):
                return Tdox.Page(200, THREADS_META, url, "text/html")
            return Tdox.Page(429, "", url, "text/html")

        fetch = mock.AsyncMock(side_effect=AssertionError("network"))
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.object(Tdox, "_post_json", return_value=payload):
            self.assertEqual(await Tdox.threads_full(
                None, "tchieu47", FakeStream()), [])
        with mock.patch.object(Tdox, "fetch_page", new=fetch):
            self.assertEqual(await Tdox.threads_full(
                None, "bad name", FakeStream()), [])
        fetch.assert_not_awaited()

    async def test_hub_social_lookup_emits_threads_profile_not_hub_link(self):
        seen = []

        async def fake_threads(session, value, stream, limiter=None):
            seen.append(value)
            hit = Tdox.Hit("threads", "profile:social", "Tr\u1ea7n Hi\u1ebfu",
                           confidence=84,
                           extra={"name": "Tr\u1ea7n Hi\u1ebfu",
                                  "followers": "0",
                                  "resolver": "truescrape"})
            await stream.emit(hit)
            return [hit]

        parent = Tdox.Hit("guns.lol", "profile:social", "Tr\u1ea7n Hi\u1ebfu",
                          url="https://guns.lol/trnchieu", confidence=86,
                          extra={"links": [
                              "https://www.threads.com/@tchieu47"]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "threads_full", new=fake_threads):
            hits = await Tdox.hub_social_lookup(None, [parent], stream)
        self.assertEqual([hit.source for hit in hits], ["threads"])
        self.assertEqual(seen, ["tchieu47"])
        self.assertEqual(hits[0].extra["resolver"], "truescrape")
        self.assertTrue(hits[0].via.endswith(" link on guns.lol"))
        self.assertEqual(stream.hits, hits)


class HubAndConnectionTests(SocialTestBase):

    async def test_hub_targets_parse_new_platform_urls(self):
        parent = Tdox.Hit("guns.lol", "profile:social", "Alice",
                          extra={"links": [
                              "https://www.instagram.com/alice_ig/",
                              "https://mobile.twitter.com/alice_x",
                              "https://m.facebook.com/alice.smith",
                              "https://discordapp.com/users/" + UID,
                              "https://open.spotify.com/user/alice_sp",
                              "https://www.facebook.com/profile.php?id="
                              "100001234567890",
                          ]})
        rows = Tdox.hub_social_targets([parent], limit=10)
        self.assertEqual(
            [(row["platform"], row["value"]) for row in rows],
            [("instagram", "alice_ig"), ("twitter", "alice_x"),
             ("facebook", "alice.smith"), ("discord", UID),
             ("spotify", "alice_sp"),
             ("facebook", "100001234567890")])

    async def test_hub_social_lookup_calls_the_new_modules(self):
        calls = []

        def fake(source):
            async def lookup(session, value, stream, *args, **kwargs):
                calls.append((source, value))
                return [Tdox.Hit(source, "profile:social",
                                 "Alice " + source, confidence=90,
                                 extra={"username": value})]
            return lookup

        parent = Tdox.Hit("guns.lol", "profile:social", "Alice",
                          url="https://guns.lol/alice", confidence=86,
                          extra={"links": [
                              "https://instagram.com/alice_ig",
                              "https://x.com/alice_x",
                              "https://facebook.com/alice.smith",
                              "https://discord.com/users/" + UID,
                              "https://open.spotify.com/user/alice_sp",
                              "https://open.spotify.com/artist/abc",
                          ]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "instagram_lookup",
                               new=fake("instagram")), \
                mock.patch.object(Tdox, "twitter_lookup",
                                  new=fake("twitter")), \
                mock.patch.object(Tdox, "facebook_lookup",
                                  new=fake("facebook")), \
                mock.patch.object(Tdox, "discord_lookup",
                                  new=fake("discord")), \
                mock.patch.object(Tdox, "spotify_lookup",
                                  new=fake("spotify-pivot")):
            hits = await Tdox.hub_social_lookup(
                None, [parent], stream, limit=8)
        self.assertEqual(calls, [
            ("instagram", "alice_ig"), ("twitter", "alice_x"),
            ("facebook", "alice.smith"), ("discord", UID),
            ("spotify-pivot", "alice_sp")])
        self.assertEqual([hit.source for hit in hits],
                         ["instagram", "twitter", "facebook", "discord",
                          "spotify-pivot", "hub-link"])
        for hit in hits[:-1]:
            self.assertEqual(hit.scope, "handle")
            self.assertTrue(hit.extra["weak_link"])
            self.assertTrue(hit.via.endswith(" link on guns.lol"))

    async def test_hub_trusted_parent_keeps_nested_weak_connection(self):
        async def fake_discord(session, value, stream, limiter=None):
            return [
                Tdox.Hit("discord-profile", "discord", "alice",
                         confidence=95, scope=""),
                Tdox.Hit("discord-connection", "connection", "twitter: bob",
                         confidence=85, scope="handle",
                         extra={"type": "twitter", "name": "bob",
                                "weak_link": True}),
            ]

        parent = Tdox.Hit("discord-connection", "connection", "github: alice",
                          confidence=95, scope="linked",
                          extra={"links": [
                              "https://discord.com/users/" + UID]})
        with mock.patch.object(Tdox, "discord_lookup", new=fake_discord):
            hits = await Tdox.hub_social_lookup(None, [parent], FakeStream())
        self.assertEqual([hit.source for hit in hits],
                         ["discord-profile", "discord-connection"])
        self.assertEqual(hits[0].scope, "linked")
        self.assertNotIn("weak_link", hits[0].extra)
        self.assertEqual(hits[1].scope, "handle")
        self.assertTrue(hits[1].extra["weak_link"])

    async def test_hub_falls_back_to_link_hits_for_new_platforms(self):
        async def empty(*args, **kwargs):
            return []

        parent = Tdox.Hit("guns.lol", "profile:social", "Alice",
                          confidence=86,
                          extra={"links": [
                              "https://instagram.com/alice_ig",
                              "https://x.com/alice_x",
                              "https://facebook.com/alice.smith",
                              "https://discord.com/users/" + UID,
                              "https://open.spotify.com/user/alice_sp",
                          ]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "instagram_lookup", new=empty), \
                mock.patch.object(Tdox, "twitter_lookup", new=empty), \
                mock.patch.object(Tdox, "facebook_lookup", new=empty), \
                mock.patch.object(Tdox, "discord_lookup", new=empty), \
                mock.patch.object(Tdox, "spotify_lookup", new=empty):
            hits = await Tdox.hub_social_lookup(None, [parent], stream,
                                                limit=8)
        self.assertEqual([hit.source for hit in hits], ["hub-link"] * 5)
        self.assertEqual(hits[3].extra["discord_id"], UID)
        self.assertEqual(stream.hits, hits)
        self.assertTrue(all(hit.scope == "handle" for hit in hits))

    async def test_lookup_connection_routes_new_platforms(self):
        calls = []

        def fake(source):
            async def lookup(session, value, stream, limiter=None):
                calls.append((source, value))
                hit = Tdox.Hit(source, "profile:social", "Alice")
                await stream.emit(hit)
                return [hit]
            return lookup

        stream = FakeStream()
        with mock.patch.object(Tdox, "twitter_lookup",
                               new=fake("twitter")), \
                mock.patch.object(Tdox, "instagram_lookup",
                                  new=fake("instagram")), \
                mock.patch.object(Tdox, "facebook_lookup",
                                  new=fake("facebook")):
            for ctype, name in (("twitter", "alice_x"),
                                ("x", "alice_x"),
                                ("instagram", "alice_ig"),
                                ("facebook", "alice.smith")):
                hits = await Tdox._lookup_connection(
                    None, ctype, name, "", stream)
                self.assertEqual(hits[0].source,
                                 "twitter" if ctype in ("twitter", "x")
                                 else ctype)
        self.assertEqual(calls, [("twitter", "alice_x"),
                                 ("twitter", "alice_x"),
                                 ("instagram", "alice_ig"),
                                 ("facebook", "alice.smith")])
        self.assertEqual(len(stream.hits), 4)

    async def test_lookup_connection_falls_back_to_a_link_hit(self):
        async def empty(*args, **kwargs):
            return []

        cases = [
            ("twitter", "alice_x", "twitter: @alice_x",
             "https://twitter.com/alice_x"),
            ("instagram", "alice_ig", "instagram: alice_ig",
             "https://instagram.com/alice_ig"),
            ("facebook", "alice.smith", "facebook: alice.smith",
             "https://facebook.com/alice.smith"),
        ]
        with mock.patch.object(Tdox, "twitter_lookup", new=empty), \
                mock.patch.object(Tdox, "instagram_lookup", new=empty), \
                mock.patch.object(Tdox, "facebook_lookup", new=empty):
            for ctype, name, title, url in cases:
                with self.subTest(ctype=ctype):
                    stream = FakeStream()
                    hits = await Tdox._lookup_connection(
                        None, ctype, name, "", stream)
                    self.assertEqual(len(hits), 1)
                    hit = hits[0]
                    self.assertEqual(hit.source, "discord-link")
                    self.assertEqual(hit.title, title)
                    self.assertEqual(hit.url, url)
                    self.assertEqual(hit.confidence, 80
                                     if ctype != "twitter" else 85)
                    self.assertEqual(stream.hits, hits)

    async def test_lookup_connection_invalid_handles_do_not_call_lookups(self):
        lookup = mock.AsyncMock(side_effect=AssertionError("network"))
        with mock.patch.object(Tdox, "twitter_lookup", new=lookup), \
                mock.patch.object(Tdox, "instagram_lookup", new=lookup), \
                mock.patch.object(Tdox, "facebook_lookup", new=lookup):
            for ctype, name in (("twitter", "bad name"),
                                ("instagram", "bad name"),
                                ("facebook", "abc"),
                                ("facebook", "bad name")):
                self.assertEqual(
                    await Tdox._lookup_connection(
                        None, ctype, name, "", FakeStream()), [])
        lookup.assert_not_awaited()

    def test_identity_pass_asks_new_social_lookups(self):
        source = inspect.getsource(Tdox.identity_pass)
        for name in ("instagram_lookup(", "twitter_lookup(",
                     "facebook_lookup("):
            self.assertIn(name, source)

    def test_version_is_bumped_to_44(self):
        self.assertEqual(Tdox.VERSION, "44.0")


class BotWallFixTests(unittest.TestCase):

    def test_scripts_do_not_trigger_weak_bot_wall(self):
        script = ('<html><head><title>mixi</title></head><body>'
                  '<p>Alice profile</p><script>recaptcha captcha</script>'
                  '</body></html>')
        self.assertEqual(Tdox.bot_wall(script), "")
        self.assertEqual(Tdox.bot_wall(
            '<p>Please solve the captcha</p>'), "captcha")
        turnstile = ('<title>Alice</title>'
                     '<script src="https://challenges.cloudflare.com/'
                     'turnstile/v0/api.js"></script>' + "x" * 25000)
        self.assertEqual(Tdox.bot_wall(turnstile), "")
        cloudflare = ('<title>Just a moment...</title>'
                      '<script>window._cf_chl_opt = {}</script>')
        self.assertTrue(Tdox.bot_wall(cloudflare))

    def test_wmn_absent_wins_over_data_script_on_404(self):
        site = {"e_code": 200, "e_string": "member since",
                "m_code": 404, "m_string": "<title>Not found</title>"}
        page = Tdox.Page(
            404, "<title>Not found</title><script>datadome</script>",
            "https://x.test/alice", "text/html")
        self.assertEqual(Tdox.wmn_verdict(page, site, "alice"),
                         (False, "wmn-absent", 0))
        wall = Tdox.Page(
            403, "<title>Just a moment...</title> member since",
            "https://x.test/alice", "text/html")
        self.assertEqual(Tdox.wmn_verdict(wall, site, "alice"),
                         (False, "bot-wall", 0))


class Soft404AndMessageTests(SocialTestBase):

    def test_available_handle_and_unregistered_forum_are_soft_404(self):
        available = (
            '<html><head><title>alice · RDLTR</title></head><body>'
            + 'reading list text ' * 20
            + '<p>This page is up for grabs</p></body></html>')
        self.assertEqual(
            Tdox.verify_profile(available, 'alice',
                                'https://rdltr.app/@alice',
                                'https://rdltr.app/@alice', 'rdltr.app',
                                'text/html'),
            (False, 'soft-404', 0))
        forum = (
            '<html><head><title>Newdigital World</title></head><body>'
            + 'forum navigation ' * 80
            + '<div>This user has not registered and therefore does not '
              'have a profile to view.</div></body></html>')
        self.assertEqual(
            Tdox.verify_profile(forum, 'alice',
                                'http://forum.test/members/alice.html',
                                'http://forum.test/members/alice.html',
                                'forum.test', 'text/html'),
            (False, 'soft-404', 0))

    async def test_absence_only_message_site_needs_handle_proof(self):
        Tdox.CFG.strict = False
        site = {'name': 'absdemo', 'url_tpl': 'https://abs.test/{u}',
                'url_main': '', 'check': 'message', 'presence': [],
                'absence': ['No such member'], 'category': 'other'}
        shell = ('<html><head><title>App shell</title></head><body>'
                 + 'menu item ' * 100 + '</body></html>')
        page = Tdox.Page(200, shell, 'https://abs.test/alice', 'text/html')
        stream = FakeStream()
        with mock.patch.object(Tdox, 'fetch_page', return_value=page):
            hit = await Tdox.check_site(
                None, site, 'alice', asyncio.Semaphore(1), stream)
        self.assertIsNone(hit)
        self.assertEqual(stream.site_results['absdemo'],
                         'no-identity-signal')
        self.assertEqual(
            Tdox._page_verdict(page, site, 'alice',
                               'https://abs.test/alice'),
            (False, 'no-identity-signal', 0))
        profile = Tdox.Page(
            200,
            ('<html><head><title>alice · abs</title></head><body>'
             + 'profile details ' * 30 + '</body></html>'),
            'https://abs.test/alice', 'text/html')
        stream2 = FakeStream()
        with mock.patch.object(Tdox, 'fetch_page', return_value=profile):
            hit = await Tdox.check_site(
                None, site, 'alice', asyncio.Semaphore(1), stream2)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.source, 'absdemo')
        self.assertEqual(stream2.site_results['absdemo'], 'ok')


class OrderSitesPriorityTests(unittest.TestCase):

    def test_wmn_sites_run_before_maigret_tail(self):
        sites = [
            {'name': 'mg1'},
            {'name': 'wmn1', 'registry': 'wmn'},
            {'name': 'mg2'},
            {'name': 'wmn2', 'registry': 'wmn'},
        ]
        stats = {
            'mg1': {'checked': 10, 'hits': 9, 'last_reason': 'ok'},
            'wmn1': {'checked': 10, 'hits': 8, 'last_reason': 'ok'},
            'wmn2': {'checked': 10, 'hits': 0, 'last_reason': 'http-403'},
        }
        ordered = [s['name'] for s in Tdox.order_sites(sites, stats)]
        self.assertEqual(ordered, ['wmn1', 'wmn2', 'mg1', 'mg2'])


class _FakeChunks:
    def __init__(self, data):
        self.data = data

    async def iter_chunked(self, size):
        step = max(1, min(int(size), 1024 * 1024))
        for start in range(0, len(self.data), step):
            yield self.data[start:start + step]


class _FakeRegistryResponse:
    def __init__(self, status, body=b""):
        self.status = status
        self.content = _FakeChunks(body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeRegistrySession:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class RegistryReloadTests(unittest.IsolatedAsyncioTestCase):

    async def test_large_maigret_body_and_stale_cache_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "maigret.json"
            old = {"sites": {"old": {"url": "https://old.test/{username}"}}}
            cache.write_text(json.dumps(old), encoding="utf-8")
            old_time = time.time() - 3 * 86400
            os.utime(cache, (old_time, old_time))
            big = {
                "sites": {"fresh": {"url": "https://fresh.test/{username}"}},
                "padding": "x" * (8 * 1024 * 1024 + 1024),
            }
            payload = json.dumps(big).encode("utf-8")
            self.assertGreater(len(payload), 8 * 1024 * 1024)
            self.assertLessEqual(len(payload), Tdox.REGISTRY_MAX_BYTES)
            session = _FakeRegistrySession(
                _FakeRegistryResponse(200, payload))
            old_cfg = Tdox.CFG
            Tdox.CFG = Tdox.Config(quiet=True)
            try:
                with mock.patch.object(Tdox, "MAIGRET_CACHE", cache):
                    data = await Tdox.fetch_maigret_data(session, None)
                self.assertIn("fresh", data["sites"])
                os.utime(cache, (old_time, old_time))
                failed = _FakeRegistrySession(
                    _FakeRegistryResponse(500, b"no"))
                with mock.patch.object(Tdox, "MAIGRET_CACHE", cache):
                    data = await Tdox.fetch_maigret_data(failed, None)
                self.assertIn("fresh", data["sites"])
            finally:
                Tdox.CFG = old_cfg


if __name__ == "__main__":
    unittest.main()
