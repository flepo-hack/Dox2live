"""Steam data without a Web API key: groups, comments, bio links, vanity."""

import json
import os
import unittest
from unittest import mock

import Tdox

STEAM_ID = "76561197960287930"
FRIEND_ID = "76561198000000000"
PROFILE_XML = (
    "<profile><steamID64>" + STEAM_ID + "</steamID64>"
    "<steamID><![CDATA[Rabscuttle]]></steamID>"
    "<customURL><![CDATA[rabbit_hole]]></customURL>"
    "<realname><![CDATA[Matti Meikalainen]]></realname>"
    "<location><![CDATA[Helsinki, Finland]]></location>"
    "<memberSince>December 27, 2004</memberSince>"
    "<privacyState>public</privacyState>"
    "<summary><![CDATA[keep in touch matti@proton.me "
    '<a href="https://steamcommunity.com/linkfilter/?u=https%3A%2F%2F'
    'example.org%2Fme">site</a>]]></summary>'
    "<groups><group><groupID64>103582791430059237</groupID64>"
    "<groupName><![CDATA[Ludum Dare]]></groupName>"
    "<groupURL><![CDATA[ludumdare]]></groupURL>"
    "<memberCount>2974</memberCount></group></groups>"
    "</profile>")
COMMENT_JSON = json.dumps({
    "success": True, "total_count": 2,
    "comments_html": (
        '<div class="commentthread_comment responsive_body_text">'
        '<a class="hoverunderline commentthread_author_link" '
        'href="https://steamcommunity.com/id/friend_one" '
        'data-miniprofile="1"><bdi>Friend One</bdi></a>'
        '<div class="commentthread_comment_timestamp" '
        'data-timestamp="1466193438">old</div>'
        '<div class="commentthread_comment_text">mail '
        'friend@proton.me</div></div>'
        '<div class="commentthread_comment responsive_body_text">'
        '<a class="hoverunderline commentthread_author_link" '
        'href="https://steamcommunity.com/profiles/' + FRIEND_ID + '" '
        'data-miniprofile="2"><bdi>Friend Two</bdi></a>'
        '<div class="commentthread_comment_text">gg</div></div>'),
})
FRIEND_XML = ("<profile><steamID64>" + FRIEND_ID + "</steamID64>"
              "<steamID><![CDATA[Friend Two]]></steamID>"
              "<summary><![CDATA[mail two@proton.me]]></summary></profile>")


class SteamParserTests(unittest.TestCase):

    def test_groups(self):
        rows = Tdox.parse_steam_groups(PROFILE_XML)
        self.assertEqual(rows[0]["name"], "Ludum Dare")
        self.assertEqual(rows[0]["url"],
                         "https://steamcommunity.com/groups/ludumdare")
        self.assertEqual(rows[0]["members"], "2974")

    def test_games(self):
        xml = ("<mostPlayedGames><mostPlayedGame>"
               "<gameName><![CDATA[Portal 2]]></gameName>"
               "<hoursOnRecord>12.5</hoursOnRecord>"
               "</mostPlayedGame></mostPlayedGames>")
        self.assertEqual(Tdox.parse_steam_games(xml),
                         [{"name": "Portal 2", "hours": "12.5"}])

    def test_bio_links_decode_linkfilter(self):
        links = Tdox.steam_bio_links(PROFILE_XML)
        self.assertEqual(links, ["https://example.org/me"])

    def test_aliases_drop_placeholders_and_duplicates(self):
        rows = Tdox.parse_steam_aliases([
            {"newname": "ChrisK %1$s"}, {"newname": "aaaa"},
            {"newname": "FireSlash"}, {"newname": "fireslash"}])
        self.assertEqual([row["name"] for row in rows], ["FireSlash"])

    def test_comments(self):
        rows = Tdox.parse_steam_comments(
            json.loads(COMMENT_JSON)["comments_html"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["vanity"], "friend_one")
        self.assertEqual(rows[0]["date"], "2016-06-17")
        self.assertEqual(rows[1]["steam_id"], FRIEND_ID)
        self.assertIn("friend@proton.me", rows[0]["text"])

    def test_comment_author_without_profile_is_skipped(self):
        body = ('<div class="commentthread_comment responsive_body_text">'
                '<div class="commentthread_comment_text">x</div></div>')
        self.assertEqual(Tdox.parse_steam_comments(body), [])


class TimeoutTests(unittest.TestCase):

    def test_timeout_accepts_seconds_and_client_timeout(self):
        try:
            import aiohttp
        except ImportError:  # pragma: no cover
            self.skipTest("aiohttp is required by Tdox")
        cfg, secs = Tdox._timeout_pair(7)
        self.assertEqual(secs, 7.0)
        self.assertEqual(cfg.total, 7.0)
        ready = aiohttp.ClientTimeout(total=5)
        cfg, secs = Tdox._timeout_pair(ready)
        self.assertIs(cfg, ready)
        self.assertEqual(secs, 5.0)


class TraceProfileIdTests(unittest.IsolatedAsyncioTestCase):

    async def test_resolved_roblox_profile_is_not_a_second_hop(self):
        async def fake_node(session, kind, value, stream, limiter=None,
                            deep=False):
            if kind != "roblox":
                return []
            return [Tdox.Hit("roblox-pivot", "profile:gaming", "Roblox",
                             extra={"roblox_id": "1", "name": "Roblox"})]

        old = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, deep=False, concurrency=1)
        try:
            with mock.patch.object(Tdox, "trace_node", side_effect=fake_node):
                hits, steps = await Tdox.trace_chain(
                    None, "Roblox", "roblox", Tdox.Stream(), depth=2)
        finally:
            Tdox.CFG = old
        self.assertEqual([step["value"] for step in steps], ["Roblox"])
        self.assertEqual(len(hits), 1)


class AutoPivotTests(unittest.IsolatedAsyncioTestCase):

    async def test_resolved_profile_is_not_searched_again(self):
        hit = Tdox.Hit("roblox-pivot", "profile:gaming", "Roblox",
                       extra={"roblox_id": "123", "name": "Roblox"})

        async def fail(*args, **kwargs):
            raise AssertionError("the same profile was searched twice")

        with mock.patch.object(Tdox, "roblox_any", side_effect=fail), \
                mock.patch.object(Tdox, "steam_full", side_effect=fail):
            result = await Tdox.auto_pivot(
                None, [hit], Tdox.Stream(), target="Roblox")
        self.assertEqual(result, [])


class SteamFullNoKeyTests(unittest.IsolatedAsyncioTestCase):

    async def test_groups_comments_and_vanity_without_key(self):
        async def fake_fetch(session, method, url, **kwargs):
            if "ajaxaliases" in url:
                return Tdox.Page(200, "[]", url, "application/json")
            if "comment/Profile/render" in url:
                return Tdox.Page(200, COMMENT_JSON, url, "application/json")
            if FRIEND_ID in url:
                return Tdox.Page(200, FRIEND_XML, url, "text/xml")
            return Tdox.Page(200, PROFILE_XML, url, "text/xml")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.dict(os.environ, {}, clear=True):
            hits = await Tdox.steam_full(None, STEAM_ID, Tdox.Stream())
        sources = [hit.source for hit in hits]
        self.assertIn("steam-pivot", sources)
        self.assertIn("steam-group", sources)
        self.assertIn("steam-comment", sources)
        profile = next(hit for hit in hits if hit.source == "steam-pivot")
        self.assertEqual(profile.extra["steam_vanity"], "rabbit_hole")
        self.assertIn("https://steamcommunity.com/id/rabbit_hole",
                      profile.extra["links"])
        self.assertIn("https://example.org/me", profile.extra["links"])
        self.assertIn("matti@proton.me", profile.extra["emails"])
        comment = next(hit for hit in hits if hit.source == "steam-comment")
        self.assertIn("friend_one", comment.extra["usernames"])
        self.assertIn("friend@proton.me", comment.extra["emails"])

    async def test_no_profile_xml_makes_no_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(429, "", url, "text/html")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.dict(os.environ, {}, clear=True):
            hits = await Tdox.steam_full(None, STEAM_ID, Tdox.Stream())
        self.assertEqual(hits, [])

    async def test_public_friends_with_cookie(self):
        friends_page = ('<div data-steamid="' + FRIEND_ID + '">x</div>')

        async def fake_fetch(session, method, url, **kwargs):
            if "/friends/" in url:
                self.assertFalse(kwargs.get("use_cache", True))
                self.assertIn("Cookie", kwargs.get("headers", {}))
                return Tdox.Page(200, friends_page, url, "text/html")
            return Tdox.Page(200, FRIEND_XML, url, "text/xml")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.dict(os.environ, {"STEAM_COOKIE": "steamLoginSecure=x"},
                                clear=True):
            hits = await Tdox.steam_friends_public(
                None, STEAM_ID, Tdox.Stream())
        sources = [hit.source for hit in hits]
        self.assertIn("steam-friend", sources)
        self.assertIn("steam-friend-contact", sources)
        friend = next(hit for hit in hits if hit.source == "steam-friend")
        self.assertEqual(friend.extra["steam_id"], FRIEND_ID)

    async def test_public_friends_need_cookie(self):
        async def fake_fetch(session, method, url, **kwargs):
            raise AssertionError("no request without a cookie")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch), \
                mock.patch.dict(os.environ, {}, clear=True):
            hits = await Tdox.steam_friends_public(
                None, STEAM_ID, Tdox.Stream())
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
