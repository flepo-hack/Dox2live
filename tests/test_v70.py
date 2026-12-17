"""Focused tests for Steam, headers, mentions, profiles and avatars (v70)."""

import asyncio
import json
import os
import sys
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402

STEAM_ID = "76561197960287930"
FRIEND_ID = "76561198000000000"
PROFILE_URL = "https://steamcommunity.com/profiles/" + STEAM_ID

PROFILE_XML = (
    "<profile>"
    f"<steamID64>{STEAM_ID}</steamID64>"
    "<steamID><![CDATA[Rabscuttle]]></steamID>"
    "<realname><![CDATA[Matti Meikalainen]]></realname>"
    "<customURL><![CDATA[rabbit_hole]]></customURL>"
    "<location><![CDATA[Helsinki, Finland]]></location>"
    "<summary><![CDATA[Hi <a href=\"https://steamcommunity.com/linkfilter/"
    "?u=https%3A%2F%2Fexample.org%2Fme\">site</a>]]></summary>"
    "<onlineState>online</onlineState>"
    "<stateMessage><![CDATA[Busy]]></stateMessage>"
    "<privacyState>public</privacyState>"
    "<memberSince>December 27, 2004</memberSince>"
    "<vacBanned>0</vacBanned>"
    "<tradeBanState>None</tradeBanState>"
    "<isLimitedAccount>0</isLimitedAccount>"
    "<avatarFull><![CDATA[https://avatars.steamstatic.com/a.jpg]]>"
    "</avatarFull>"
    "<groups>"
    "<group><groupID64>103582791430059237</groupID64>"
    "<groupName><![CDATA[Ludum Dare]]></groupName>"
    "<groupURL><![CDATA[ludumdare]]></groupURL>"
    "<memberCount>2974</memberCount></group>"
    "<group><groupID64>2</groupID64><groupName></groupName>"
    "<groupURL>bad</groupURL></group>"
    "</groups>"
    "<mostPlayedGames>"
    "<mostPlayedGame><gameName><![CDATA[Portal 2]]></gameName>"
    "<hoursOnRecord>12.5</hoursOnRecord></mostPlayedGame>"
    "<mostPlayedGame><gameName></gameName>"
    "<hoursOnRecord>1</hoursOnRecord></mostPlayedGame>"
    "</mostPlayedGames>"
    "</profile>"
)


def base_steam_info(**overrides):
    info = {
        "steamID64": STEAM_ID, "steamID": "MainPersona", "realname": "",
        "customURL": "", "location": "", "summary": "",
        "onlineState": "", "stateMessage": "", "privacyState": "",
        "memberSince": "", "vacBanned": "", "tradeBanState": "",
        "isLimitedAccount": "", "avatarFull": "", "groups": [], "games": [],
    }
    info.update(overrides)
    return info


def comment_block(link, name, text="hi", timestamp=None):
    stamp = ""
    if timestamp is not None:
        stamp = ('<div class="commentthread_comment_timestamp" '
                 f'data-timestamp="{timestamp}">x</div>')
    return ('<div class="commentthread_comment responsive_body_text">'
            f'<a class="hoverunderline commentthread_author_link" '
            f'href="{link}"><bdi>{name}</bdi></a>{stamp}'
            f'<div class="commentthread_comment_text">{text}</div></div>')


class FakeStream:
    def __init__(self):
        self.hits = []
        self.notes = []

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, text, color=""):
        self.notes.append(text)


class ConfigMixin:
    def setUp(self):
        super().setUp()
        self._old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, retries=0,
                               timeout=5.0)

    def tearDown(self):
        Tdox.CFG = self._old_cfg
        super().tearDown()


class ProfileParserTests(unittest.TestCase):

    def test_parse_duolingo_handles_malformed_rows_and_empty_username(self):
        self.assertEqual(Tdox.parse_duolingo(None), {})
        self.assertEqual(Tdox.parse_duolingo({"users": []}), {})
        self.assertEqual(Tdox.parse_duolingo({"users": "bad"}), {})
        data = {"users": [
            None, "junk",
            {"username": "bob", "profileCountry": "F", "courses": [
                None, "it", {"learningLanguage": ""},
                {"learningLanguage": "es"}, {"learningLanguage": "fr"},
                {"learningLanguage": "de"}, {"learningLanguage": "ja"},
                {"learningLanguage": "zh"}, {"learningLanguage": "nl"},
            ]},
        ]}
        info = Tdox.parse_duolingo(data, "")
        self.assertEqual(info["username"], "bob")
        self.assertEqual(info["location"], "")
        self.assertEqual(info["courses"],
                         ["es", "fr", "de", "ja", "zh", "nl"])
        self.assertEqual(info["name"], "")
        self.assertEqual(info["bio"], "")
        self.assertEqual(info["avatar"], "")
        self.assertEqual(info["joined"], "")
        self.assertIsNone(info["streak"])
        self.assertIsNone(info["xp"])

    def test_parse_codewars_malformed_structures(self):
        self.assertEqual(Tdox.parse_codewars(None), {})
        self.assertEqual(Tdox.parse_codewars({"username": "bob"}, "alice"),
                         {})
        data = {
            "username": "alice", "clan": "NULL", "leaderboardPosition": 12,
            "ranks": {"overall": "oops"}, "codeChallenges": "oops",
            "skills": ["python", "sql", "go", "rust", "c", "cpp",
                       "java", "js", "php", "ruby"],
        }
        info = Tdox.parse_codewars(data, "ALICE")
        self.assertEqual(info["username"], "alice")
        self.assertEqual(info["name"], "")
        self.assertEqual(info["clan"], "")
        self.assertIsNone(info["honor"])
        self.assertEqual(info["rank"], "")
        self.assertEqual(info["leaderboard"], 12)
        self.assertEqual(info["skills"],
                         ["python", "sql", "go", "rust", "c", "cpp",
                          "java", "js"])
        self.assertIsNone(info["solved"])

    def test_parse_codewars_skills_are_robust(self):
        cases = [
            ([None, "", "  ", "python"], ["python"]),
            (42, []),
            ("python", []),
            ({"python": 1}, []),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                info = Tdox.parse_codewars(
                    {"username": "alice", "skills": raw}, "alice")
                self.assertEqual(info["skills"], expected)

    def test_parse_hf_socials_normalizes_and_filters(self):
        data = {"socialHandles": {
            " Twitter ": " @Alice_Dev ",
            "GitHub": "@@octocat",
            "website": "https://alice.example/portfolio",
            "empty": "",
            "none": None,
            "one": "@a",
            "short": "x",
            "space": "alice dev",
            "longkey_abcdefghijklmnopqrstuvwxyz": "valid_handle",
        }}
        self.assertEqual(Tdox.parse_hf_socials(data), {
            "twitter": "Alice_Dev",
            "github": "octocat",
            "website": "https://alice.example/portfolio",
            "longkey_abcdefghijkl": "valid_handle",
        })

    def test_parse_hf_socials_non_dict_shapes(self):
        for data in (None, [], "text", 1,
                     {"socialHandles": None}, {"socialHandles": []},
                     {"socialHandles": "github"},
                     {"socialHandles": {}}):
            with self.subTest(data=data):
                self.assertEqual(Tdox.parse_hf_socials(data), {})

    def test_hf_social_links_maps_services_and_dedupes(self):
        long_url = "https://long.example/" + "a" * 170
        handles = {
            "twitter": "alice",
            "x": "alice_x",
            "github": "alicegh",
            "linkedin": "alice-li",
            "bluesky": "alice.bsky.social",
            "instagram": "aliceig",
            "youtube": "aliceyt",
            "website": "alice.example",
            "homepage": "https://home.example/x",
            "url": long_url,
            "mastodon": "https://mastodon.social/@alice",
            "github2": "https://github.com/alicegh",
            "unknown": "alice",
            "empty": "",
            "ftp": "ftp://files.example/x",
        }
        expected = [
            "https://x.com/alice",
            "https://x.com/alice_x",
            "https://github.com/alicegh",
            "https://www.linkedin.com/in/alice-li",
            "https://bsky.app/profile/alice.bsky.social",
            "https://www.instagram.com/aliceig",
            "https://www.youtube.com/@aliceyt",
            "https://alice.example",
            "https://home.example/x",
            long_url[:140],
            "https://mastodon.social/@alice",
        ]
        self.assertEqual(Tdox.hf_social_links(handles), expected)
        self.assertEqual(Tdox.hf_social_links(None), [])
        self.assertEqual(Tdox.hf_social_links({}), [])

    def test_hf_social_links_rejects_invalid_http_prefixed_values(self):
        handles = Tdox.parse_hf_socials({"socialHandles": {
            "website": "httpx",
            "github": "https:/broken",
            "other": "httpfoo",
        }})
        self.assertEqual(Tdox.hf_social_links(handles), [])

    def test_parse_huggingface_malformed_data(self):
        self.assertEqual(Tdox.parse_huggingface(None), {})
        self.assertEqual(Tdox.parse_huggingface({"fullname": "X"}), {})
        self.assertEqual(Tdox.parse_huggingface({"user": ""}), {})
        info = Tdox.parse_huggingface({
            "user": "alice", "fullname": None,
            "orgs": [None, "junk", {"name": ""}, {"name": "org1"},
                     {"name": "org2"}],
            "numModels": 0, "numDatasets": 3, "numSpaces": None,
            "numFollowers": None, "createdAt": None, "avatarUrl": None,
        })
        self.assertEqual(info, {
            "username": "alice", "name": "", "orgs": ["org1", "org2"],
            "models": 0, "datasets": 3, "spaces": None, "followers": None,
            "joined": "", "avatar": "",
        })
        self.assertEqual(Tdox.parse_huggingface(
            {"user": "alice", "orgs": "bad"})["orgs"], [])


class SteamProfilePageTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    async def test_profile_page_parses_xml_sections_and_request(self):
        session = object()
        limiter = object()
        calls = []

        async def fake_fetch(sess, method, url, **kwargs):
            calls.append((sess, method, url, kwargs))
            return Tdox.Page(200, PROFILE_XML, url, "text/xml")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            info, meta = await Tdox.steam_profile_page(
                session, f"  {STEAM_ID}  ", limiter)
        self.assertEqual(len(calls), 1)
        sess, method, url, kwargs = calls[0]
        self.assertIs(sess, session)
        self.assertEqual(method, "GET")
        self.assertEqual(
            url, f"https://steamcommunity.com/profiles/{STEAM_ID}/?xml=1")
        self.assertEqual(kwargs["headers"], Tdox.HEADERS)
        self.assertIs(kwargs["limiter"], limiter)
        self.assertEqual(kwargs["timeout"], 20)
        self.assertEqual(info["steamID64"], STEAM_ID)
        self.assertEqual(info["steamID"], "Rabscuttle")
        self.assertEqual(info["realname"], "Matti Meikalainen")
        self.assertEqual(info["customURL"], "rabbit_hole")
        self.assertEqual(info["location"], "Helsinki, Finland")
        self.assertEqual(info["summary"], "Hi site")
        self.assertEqual(info["onlineState"], "online")
        self.assertEqual(info["stateMessage"], "Busy")
        self.assertEqual(info["privacyState"], "public")
        self.assertEqual(info["memberSince"], "December 27, 2004")
        self.assertEqual(info["vacBanned"], "0")
        self.assertEqual(info["tradeBanState"], "None")
        self.assertEqual(info["isLimitedAccount"], "0")
        self.assertEqual(info["avatarFull"],
                         "https://avatars.steamstatic.com/a.jpg")
        self.assertNotIn("]]>", info["summary"])
        self.assertIn("linkfilter", info["summary_html"])
        self.assertEqual(info["groups"], [{
            "id": "103582791430059237", "name": "Ludum Dare",
            "vanity": "ludumdare",
            "url": "https://steamcommunity.com/groups/ludumdare",
            "members": "2974",
        }])
        self.assertEqual(info["games"],
                         [{"name": "Portal 2", "hours": "12.5"}])
        self.assertEqual(meta,
                         {"xml": PROFILE_XML, "status": 200, "error": ""})

    async def test_profile_page_uses_vanity_and_quotes_target(self):
        captured = {}

        async def fake_fetch(session, method, url, **kwargs):
            captured["url"] = url
            return Tdox.Page(200, "<profile></profile>", url, "text/xml")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            info, meta = await Tdox.steam_profile_page(
                None, "  Alice Smith  ")
        self.assertEqual(
            captured["url"],
            "https://steamcommunity.com/id/Alice%20Smith/?xml=1")
        self.assertEqual(info["steamID64"], "")
        self.assertEqual(info["groups"], [])
        self.assertEqual(info["games"], [])
        self.assertNotIn("summary_html", info)
        self.assertEqual(meta["status"], 200)
        self.assertEqual(meta["error"], "")

    async def test_profile_page_failures_return_meta(self):
        cases = [
            (Tdox.Page(error="timeout"), "timeout", 0),
            (Tdox.Page(404, "<profile></profile>", "u", "text/xml"), "", 404),
            (Tdox.Page(200, "<html>nope</html>", "u", "text/html"), "", 200),
        ]
        for page, error, status in cases:
            with self.subTest(error=page.error, status=page.status):
                with mock.patch.object(
                        Tdox, "fetch_page",
                        new=mock.AsyncMock(return_value=page)):
                    info, meta = await Tdox.steam_profile_page(
                        None, STEAM_ID)
                self.assertEqual(info, {})
                self.assertEqual(meta, {
                    "xml": page.body, "status": status, "error": error,
                })


class SteamCommentsTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    async def test_comments_emit_hits_with_emails_date_and_clipping(self):
        body = json.dumps({"success": True, "comments_html": (
            comment_block(
                "https://steamcommunity.com/id/friend_one", "Friend One",
                "mail friend@proton.me two@pm.me three@fastmail.com "
                "four@gmx.net " + "x" * 130, timestamp="1466193438")
            + comment_block(
                "https://steamcommunity.com/profiles/" + FRIEND_ID,
                "Friend Two", "gg")
        )})
        session = object()
        limiter = object()
        calls = []

        async def fake_fetch(sess, method, url, **kwargs):
            calls.append((sess, method, url, kwargs))
            return Tdox.Page(200, body, url, "application/json")

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.steam_comments(
                session, STEAM_ID, stream, limiter)
        self.assertEqual(len(calls), 1)
        sess, method, url, kwargs = calls[0]
        self.assertIs(sess, session)
        self.assertEqual(method, "GET")
        self.assertEqual(
            url,
            f"https://steamcommunity.com/comment/Profile/render/"
            f"{STEAM_ID}/-1/")
        self.assertEqual(kwargs["params"], {"start": 0, "count": 20})
        self.assertEqual(kwargs["headers"], Tdox.HEADERS)
        self.assertIs(kwargs["limiter"], limiter)
        self.assertEqual(kwargs["timeout"], 20)
        self.assertEqual(len(hits), 2)
        self.assertEqual(stream.hits, hits)
        first, second = hits
        self.assertEqual(first.source, "steam-comment")
        self.assertEqual(first.kind, "connection")
        self.assertEqual(first.title, "Friend One")
        self.assertEqual(first.confidence, 72)
        self.assertEqual(
            first.url, "https://steamcommunity.com/id/friend_one")
        self.assertTrue(first.detail.startswith("2016-06-17 · mail "))
        self.assertLessEqual(len(first.detail), 100)
        self.assertTrue(first.detail.endswith("…"))
        self.assertEqual(first.extra["person"], "Friend One")
        self.assertIn("friend@proton.me", first.extra["note"])
        self.assertEqual(first.extra["links"],
                         ["https://steamcommunity.com/id/friend_one"])
        self.assertEqual(first.extra["usernames"], ["friend_one"])
        self.assertEqual(first.extra["emails"],
                         ["friend@proton.me", "two@pm.me",
                          "three@fastmail.com"])
        self.assertNotIn("steam_id", first.extra)
        self.assertEqual(second.title, "Friend Two")
        self.assertEqual(second.url,
                         "https://steamcommunity.com/profiles/" + FRIEND_ID)
        self.assertEqual(second.detail, "gg")
        self.assertEqual(second.extra["steam_id"], FRIEND_ID)
        self.assertEqual(second.extra["usernames"], [])
        self.assertNotIn("emails", second.extra)

    async def test_comments_fallback_title_and_skip_invalid_profile(self):
        body = json.dumps({"comments_html": (
            comment_block(
                "https://steamcommunity.com/profiles/not-a-steam-id",
                "Bad Link", "ignored")
            + comment_block(
                "https://steamcommunity.com/id/bad%20name", "aaaa", "hi",
                timestamp="not-a-number")
        )})

        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, body, url, "application/json")

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.steam_comments(None, STEAM_ID, stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.title,
                         "https://steamcommunity.com/id/bad%20name")
        self.assertEqual(hit.detail, "hi")
        self.assertEqual(hit.extra["person"], "")
        self.assertEqual(hit.extra["usernames"], [])

    async def test_comments_limits_are_8_normal_and_12_deep(self):
        blocks = []
        for index in range(1, 16):
            sid = "7656119%010d" % index
            blocks.append(comment_block(
                "https://steamcommunity.com/profiles/" + sid,
                "User %d" % index, "hi"))
        page = Tdox.Page(200, json.dumps({"comments_html": "".join(blocks)}),
                         "https://steamcommunity.com/", "application/json")
        with mock.patch.object(Tdox, "fetch_page",
                               new=mock.AsyncMock(return_value=page)):
            Tdox.CFG.deep = False
            normal = await Tdox.steam_comments(
                None, STEAM_ID, FakeStream())
            Tdox.CFG.deep = True
            deep = await Tdox.steam_comments(
                None, STEAM_ID, FakeStream())
        self.assertEqual(len(normal), 8)
        self.assertEqual(len(deep), 12)
        self.assertEqual(normal[-1].title, "User 8")
        self.assertEqual(deep[-1].title, "User 12")

    async def test_comments_errors_and_malformed_json_return_empty(self):
        pages = [
            Tdox.Page(error="timeout"),
            Tdox.Page(403, "{}", "u", "application/json"),
            Tdox.Page(200, "not-json", "u", "application/json"),
            Tdox.Page(200, "[]", "u", "application/json"),
            Tdox.Page(200, '{"comments_html": 123}', "u",
                      "application/json"),
            Tdox.Page(200, '{"comments_html": "<div>"}', "u",
                      "application/json"),
            Tdox.Page(200, None, "u", "application/json"),
        ]
        for page in pages:
            with self.subTest(status=page.status, error=page.error,
                              body=page.body):
                stream = FakeStream()
                with mock.patch.object(
                        Tdox, "fetch_page",
                        new=mock.AsyncMock(return_value=page)):
                    hits = await Tdox.steam_comments(
                        None, STEAM_ID, stream)
                self.assertEqual(hits, [])
                self.assertEqual(stream.hits, [])


class SteamFullTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    async def _run(self, info, *, meta=None, alias_page=None,
                   comments=None, friends=None, public=None, env=None,
                   target=STEAM_ID):
        stream = FakeStream()
        fetch_calls = []

        async def fake_fetch(session, method, url, **kwargs):
            fetch_calls.append((method, url, kwargs))
            if alias_page is not None:
                return alias_page
            return Tdox.Page(404, "", url, "text/plain")

        comments_mock = mock.AsyncMock(return_value=list(comments or []))
        friends_mock = mock.AsyncMock(return_value=list(friends or []))
        public_mock = mock.AsyncMock(return_value=list(public or []))
        with mock.patch.object(
                Tdox, "steam_profile_page",
                new=mock.AsyncMock(
                    return_value=(info, meta or {"status": 200}))), \
                mock.patch.object(Tdox, "fetch_page",
                                  side_effect=fake_fetch), \
                mock.patch.object(Tdox, "steam_comments", new=comments_mock), \
                mock.patch.object(Tdox, "steam_friends", new=friends_mock), \
                mock.patch.object(Tdox, "steam_friends_public",
                                  new=public_mock), \
                mock.patch.dict(os.environ, env or {}, clear=True):
            hits = await Tdox.steam_full(None, target, stream)
        return SimpleNamespace(hits=hits, stream=stream,
                               fetch_calls=fetch_calls, comments=comments_mock,
                               friends=friends_mock, public=public_mock)

    async def test_steam_lookup_delegates_to_steam_full(self):
        expected = [Tdox.Hit("steam-pivot", "profile:gaming", "Main")]
        full = mock.AsyncMock(return_value=expected)
        with mock.patch.object(Tdox, "steam_full", new=full):
            got = await Tdox.steam_lookup(None, STEAM_ID, "stream")
        self.assertIs(got, expected)
        full.assert_awaited_once_with(None, STEAM_ID, "stream")

    async def test_steam_full_empty_target_skips_profile_request(self):
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "steam_profile_page", new=page):
            for target in ("", "   ", None):
                with self.subTest(target=target):
                    hits = await Tdox.steam_full(
                        None, target, FakeStream())
                    self.assertEqual(hits, [])
        page.assert_not_awaited()

    async def test_steam_full_profile_details_groups_and_games(self):
        groups = []
        for index in range(1, 9):
            group = {
                "id": "g%d" % index, "name": "Group %d" % index,
                "vanity": "group%d" % index,
                "url": "https://steamcommunity.com/groups/group%d" % index,
            }
            if index == 1:
                group["members"] = "100"
            elif index == 2:
                group["members"] = ""
            groups.append(group)
        games = [{"name": "Game %d" % index, "hours": str(index)}
                 for index in range(1, 6)]
        info = base_steam_info(
            steamID="MainPersona", realname="Real Name",
            customURL="valid_vanity", location="Helsinki, Finland",
            summary="Bio with main@proton.me",
            stateMessage="status state@pm.me",
            privacyState="public", memberSince="December 27, 2004",
            vacBanned="1", tradeBanState="Trade Banned",
            isLimitedAccount="1",
            avatarFull="https://avatars.steamstatic.com/a.jpg",
            summary_html=(
                "Bio <a href=\"https://steamcommunity.com/linkfilter/"
                "?u=https%3A%2F%2Fbio.example%2Fme\">site</a>"),
            groups=groups, games=games)
        alias_page = Tdox.Page(200, "[]", "u", "application/json")
        result = await self._run(info, alias_page=alias_page)
        hits = result.hits
        self.assertEqual(len(hits), 7)
        self.assertEqual(result.stream.hits, hits)
        hit = hits[0]
        self.assertEqual(hit.source, "steam-pivot")
        self.assertEqual(hit.kind, "profile:gaming")
        self.assertEqual(hit.title, "MainPersona")
        self.assertEqual(hit.url, PROFILE_URL)
        self.assertEqual(hit.confidence, 92)
        self.assertEqual(hit.detail, "  ".join([
            "persona=MainPersona", "realname=Real Name",
            "vanity=valid_vanity", "location=Helsinki, Finland",
            "member since December 27, 2004", "VAC ban",
            "trade ban=Trade Banned", "limited account", "groups=8",
            "games: Game 1, Game 2, Game 3, Game 4",
            "summary=Bio with main@proton.me", "privacy=public",
        ]))
        self.assertNotIn("Game 5", hit.detail)
        extra = hit.extra
        self.assertEqual(extra["steam_id"], STEAM_ID)
        self.assertEqual(extra["steam_vanity"], "valid_vanity")
        self.assertEqual(extra["name"], "Real Name")
        self.assertEqual(extra["location"], "Helsinki, Finland")
        self.assertEqual(extra["bio"], "Bio with main@proton.me")
        self.assertEqual(extra["emails"],
                         ["main@proton.me", "state@pm.me"])
        self.assertEqual(extra["avatar"],
                         "https://avatars.steamstatic.com/a.jpg")
        self.assertEqual(extra["vac_banned"], "1")
        self.assertEqual(extra["trade_ban"], "Trade Banned")
        self.assertEqual(extra["groups"], groups)
        self.assertEqual(extra["games"], games)
        self.assertEqual(extra["usernames"],
                         ["MainPersona", "valid_vanity"])
        self.assertEqual(extra["links"], [
            PROFILE_URL,
            "https://steamcommunity.com/id/valid_vanity",
            "https://bio.example/me",
        ])
        self.assertNotIn("aliases", extra)
        group_hits = hits[1:]
        self.assertEqual(len(group_hits), 6)
        self.assertEqual(group_hits[0].source, "steam-group")
        self.assertEqual(group_hits[0].kind, "affiliation")
        self.assertEqual(group_hits[0].title, "Group 1")
        self.assertEqual(group_hits[0].detail, "Group 1  members=100")
        self.assertEqual(group_hits[0].confidence, 68)
        self.assertEqual(group_hits[0].url,
                         "https://steamcommunity.com/groups/group1")
        self.assertEqual(group_hits[0].extra, {
            "group_id": "g1", "group": "Group 1",
            "links": ["https://steamcommunity.com/groups/group1"],
        })
        self.assertEqual(group_hits[1].detail, "Group 2")
        self.assertEqual([g.title for g in group_hits],
                         ["Group %d" % index for index in range(1, 7)])
        self.assertEqual(result.stream.notes, [
            "steam: friend list needs STEAM_API_KEY or STEAM_COOKIE; "
            "the rest of the profile is public",
        ])
        self.assertEqual(len(result.fetch_calls), 1)
        method, url, kwargs = result.fetch_calls[0]
        self.assertEqual(method, "GET")
        self.assertEqual(
            url, PROFILE_URL + "/ajaxaliases/")
        self.assertEqual(kwargs["headers"], Tdox.HEADERS)
        self.assertEqual(kwargs["timeout"], 15)
        self.assertIsNone(kwargs.get("limiter"))
        result.comments.assert_awaited_once()
        result.friends.assert_awaited_once()
        result.public.assert_awaited_once()

    async def test_steam_full_invalid_id_and_status_notes(self):
        result = await self._run(base_steam_info(steamID64="123"),
                                 meta={"status": 200})
        self.assertEqual(result.hits, [])
        self.assertEqual(result.fetch_calls, [])
        self.assertEqual(result.stream.notes, [])
        result.comments.assert_not_awaited()
        cases = [
            ({"status": 429}, "steam: HTTP 429 rate limit; wait a minute, "
                              "then retry"),
            ({"status": 401}, "steam: HTTP 401; Steam blocks this network, "
                              "use --proxy"),
            ({"status": 403}, "steam: HTTP 403; Steam blocks this network, "
                              "use --proxy"),
            ({"status": 404}, "steam: no such Steam profile"),
            ({"status": 0, "error": "TimeoutError"},
             "steam: profile request failed: TimeoutError"),
            ({"status": 500, "error": ""},
             "steam: no public profile XML; bad vanity or private profile"),
        ]
        for meta, note in cases:
            with self.subTest(meta=meta):
                result = await self._run({}, meta=meta)
                self.assertEqual(result.hits, [])
                self.assertEqual(result.stream.notes, [note])

    async def test_steam_full_alias_hit_limits_and_profile_extra(self):
        aliases = [
            {"newname": "Old_One", "timechanged": "Jan 1"},
            {"newname": "Old Name", "timechanged": "Jan 2"},
            {"newname": "Old_Two", "timechanged": "Jan 3"},
            {"newname": "old_one", "timechanged": "dup"},
            {"newname": "aaaa"},
            {"newname": "x" * 50},
            {"newname": "Old_Three"},
            {"newname": "Old_Four"},
        ]
        parsed = Tdox.parse_steam_aliases(aliases)
        alias_page = Tdox.Page(200, json.dumps(aliases), "u",
                               "application/json")
        result = await self._run(base_steam_info(), alias_page=alias_page)
        hits = result.hits
        self.assertEqual([hit.source for hit in hits],
                         ["steam-pivot", "steam-alias"])
        alias_hit = hits[1]
        self.assertEqual(alias_hit.kind, "identity")
        self.assertEqual(alias_hit.title, "MainPersona")
        self.assertEqual(alias_hit.url, PROFILE_URL + "/")
        self.assertEqual(alias_hit.confidence, 85)
        self.assertEqual(alias_hit.detail,
                         "old names=Old_One, Old Name, Old_Two, "
                         "Old_Three, Old_Four")
        self.assertEqual(alias_hit.extra, {
            "steam_id": STEAM_ID,
            "aliases": parsed,
            "usernames": ["Old_One", "Old_Two", "Old_Three", "Old_Four"],
        })
        self.assertEqual(hits[0].extra["aliases"], parsed)

    async def test_steam_full_alias_fetch_failures_are_ignored(self):
        pages = [
            Tdox.Page(500, "[]", "u", "application/json"),
            Tdox.Page(error="timeout"),
            Tdox.Page(200, "{broken", "u", "application/json"),
            Tdox.Page(200, json.dumps({"newname": "Old"}), "u",
                      "application/json"),
        ]
        for page in pages:
            with self.subTest(status=page.status, error=page.error,
                              body=page.body):
                result = await self._run(base_steam_info(), alias_page=page)
                self.assertEqual([hit.source for hit in result.hits],
                                 ["steam-pivot"])
                self.assertNotIn("aliases", result.hits[0].extra)

    async def test_steam_full_friend_fallback_and_note_condition(self):
        friend_hit = Tdox.Hit("steam-friend", "connection", "Friend")
        result = await self._run(
            base_steam_info(), alias_page=Tdox.Page(200, "[]"),
            friends=[friend_hit])
        self.assertIn(friend_hit, result.hits)
        result.friends.assert_awaited_once()
        result.public.assert_not_awaited()
        self.assertEqual(result.stream.notes, [])
        public_hit = Tdox.Hit("steam-friend", "connection", "Public Friend")
        result = await self._run(
            base_steam_info(), alias_page=Tdox.Page(200, "[]"),
            public=[public_hit], env={"STEAM_COOKIE": "steamLogin=x"})
        self.assertIn(public_hit, result.hits)
        result.friends.assert_awaited_once()
        result.public.assert_awaited_once()
        self.assertEqual(result.stream.notes, [])

    async def test_steam_full_invalid_vanity_is_not_linked(self):
        info = base_steam_info(steamID="ValidPersona",
                               customURL="bad name")
        result = await self._run(info, alias_page=Tdox.Page(200, "[]"))
        hit = result.hits[0]
        self.assertIn("vanity=bad name", hit.detail)
        self.assertEqual(hit.extra["steam_vanity"], "bad name")
        self.assertEqual(hit.extra["usernames"], ["ValidPersona"])
        self.assertEqual(hit.extra["links"], [PROFILE_URL])

    async def test_steam_full_deduplicates_equal_persona_and_vanity(self):
        info = base_steam_info(steamID="SameName", customURL="SameName")
        result = await self._run(info, alias_page=Tdox.Page(200, "[]"))
        hit = result.hits[0]
        self.assertEqual(hit.extra["usernames"], ["SameName"])
        self.assertEqual(hit.extra["links"], [
            PROFILE_URL, "https://steamcommunity.com/id/SameName",
        ])
        self.assertNotIn("vanity=SameName", hit.detail)


class AvatarCorrelationTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    def _hit(self, source, url):
        return Tdox.Hit(source, "profile", source,
                        extra={"avatar": url})

    async def test_avatar_correlation_groups_sources_with_same_hash(self):
        session = object()
        limiter = object()
        calls = []

        async def fake_hash(sess, url, lim=None):
            calls.append((sess, url, lim))
            return "hash1", 512

        first = self._hit("github", "https://cdn.test/a.png")
        second = self._hit("gitlab", "https://cdn.test/b.jpg")
        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_image_hash",
                               side_effect=fake_hash):
            out = await Tdox.avatar_correlation(
                session, [first, second], stream, limiter)
        self.assertEqual(calls, [
            (session, "https://cdn.test/a.png", limiter),
            (session, "https://cdn.test/b.jpg", limiter),
        ])
        self.assertEqual(first.extra["avatar_hash"], "hash1")
        self.assertEqual(first.extra["avatar_size"], 512)
        self.assertEqual(second.extra["avatar_hash"], "hash1")
        self.assertEqual(len(out), 1)
        hit = out[0]
        self.assertEqual(hit.source, "correlation")
        self.assertEqual(hit.kind, "avatar")
        self.assertEqual(hit.title, "2 sources share an avatar")
        self.assertEqual(hit.detail, "github, gitlab")
        self.assertEqual(hit.confidence, 92)
        self.assertEqual(hit.extra, {
            "sha256": "hash1", "sources": ["github", "gitlab"],
        })
        self.assertEqual(stream.hits, [hit])

    async def test_avatar_correlation_filters_invalid_urls_and_caps_six(self):
        calls = []

        async def fake_hash(sess, url, lim=None):
            calls.append(url)
            return "hash-" + url.rsplit("/", 1)[-1], 300

        hits = [
            Tdox.Hit("none", "profile", "none", extra={}),
            self._hit("http", "http://cdn.test/a.png"),
            Tdox.Hit("number", "profile", "number",
                     extra={"avatar": 123}),
            self._hit("empty", ""),
        ]
        eligible = [self._hit("site%d" % index,
                              "https://cdn.test/%d.png" % index)
                    for index in range(1, 8)]
        hits.extend(eligible)
        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_image_hash",
                               side_effect=fake_hash):
            out = await Tdox.avatar_correlation(None, hits, stream)
        self.assertEqual(out, [])
        self.assertEqual(stream.hits, [])
        self.assertEqual(calls, [
            "https://cdn.test/%d.png" % index for index in range(1, 7)])
        for index in range(1, 7):
            self.assertEqual(eligible[index - 1].extra["avatar_hash"],
                             "hash-%d.png" % index)
        self.assertNotIn("avatar_hash", eligible[6].extra)
        self.assertEqual(hits[1].extra, {"avatar": "http://cdn.test/a.png"})
        self.assertEqual(hits[2].extra, {"avatar": 123})

    async def test_avatar_correlation_skips_single_source_and_missing_hash(
            self):
        async def fake_hash(sess, url, lim=None):
            if url.endswith("missing.png"):
                return "", 0
            return "same", 300

        first = self._hit("github", "https://cdn.test/a.png")
        second = self._hit("github", "https://cdn.test/b.png")
        missing = self._hit("gitlab", "https://cdn.test/missing.png")
        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_image_hash",
                               side_effect=fake_hash):
            out = await Tdox.avatar_correlation(
                None, [first, second, missing], stream)
        self.assertEqual(out, [])
        self.assertEqual(stream.hits, [])
        self.assertEqual(first.extra["avatar_hash"], "same")
        self.assertEqual(second.extra["avatar_hash"], "same")
        self.assertNotIn("avatar_hash", missing.extra)
        self.assertNotIn("avatar_size", missing.extra)

    async def test_avatar_correlation_counts_same_url_from_two_sources(self):
        calls = []

        async def fake_hash(sess, url, lim=None):
            calls.append(url)
            return "shared", 777

        first = self._hit("github", "https://cdn.test/shared.png")
        second = self._hit("gitlab", "https://cdn.test/shared.png")
        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_image_hash",
                               side_effect=fake_hash):
            out = await Tdox.avatar_correlation(
                None, [first, second], stream)
        self.assertTrue(calls)
        self.assertEqual(set(calls), {"https://cdn.test/shared.png"})
        self.assertEqual(first.extra.get("avatar_hash"), "shared")
        self.assertEqual(second.extra.get("avatar_hash"), "shared")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].extra["sources"], ["github", "gitlab"])
        self.assertEqual(out[0].detail, "github, gitlab")
        self.assertEqual(stream.hits, out)


class FakeContent:
    def __init__(self, body=b"", error=None):
        self.body = body if isinstance(body, bytes) else body.encode("utf-8")
        self.error = error

    async def iter_chunked(self, size):
        if self.error is not None:
            raise self.error
        for index in range(0, len(self.body), size):
            yield self.body[index:index + size]


class FakeHttpResponse:
    def __init__(self, status=200, body="", headers=None,
                 url="https://example.test/page", history=None,
                 cookies=None, content_error=None):
        self.status = status
        self.headers = (headers if headers is not None
                        else {"Content-Type": "text/html; charset=utf-8"})
        self.url = url
        self.history = list(history or [])
        self.cookies = cookies if cookies is not None else SimpleCookie()
        self.content = FakeContent(body, content_error)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class HeaderSession:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, dict(kwargs)))
        if self.error is not None:
            raise self.error
        return self.response


class AsyncSlot:
    async def __aenter__(self):
        return None

    async def __aexit__(self, *exc):
        return False


class RecordingLimiter:
    def __init__(self):
        self.slots = []
        self.waits = []

    def slot(self, url):
        self.slots.append(url)
        return AsyncSlot()

    async def wait(self, url):
        self.waits.append(url)


def cookie_jar(*specs):
    jar = SimpleCookie()
    for spec in specs:
        jar.load(spec)
    return jar


class HttpHeadersTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    async def test_http_headers_rejects_non_http_urls(self):
        session = HeaderSession(error=AssertionError("must not request"))
        for url in (None, "", "ftp://x.test/a", "javascript:alert(1)",
                    "//example.test/x", "https://", "mailto:a@b.com"):
            with self.subTest(url=url):
                stream = FakeStream()
                self.assertEqual(
                    await Tdox.http_headers(session, url, stream), [])
                self.assertEqual(stream.hits, [])
        self.assertEqual(session.calls, [])

    async def test_http_headers_parses_headers_cookies_and_title(self):
        headers = {
            "Server": "nginx/1.25",
            "X-Powered-By": "PHP/8.3",
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Content-Type": "text/html; charset=utf-8",
        }
        cookies = cookie_jar(
            "sid=abc; Secure; HttpOnly; SameSite=Lax",
            "theme=dark",
        )
        body = ("<html><head><title> Test &amp; Page </title></head>"
                "<body><p>hello</p></body></html>")
        response = FakeHttpResponse(
            status=200, body=body, headers=headers,
            url="https://final.test/page", cookies=cookies)
        session = HeaderSession(response)
        stream = FakeStream()
        hits = await Tdox.http_headers(
            session, "https://start.test/page", stream)
        self.assertEqual(len(session.calls), 1)
        url, kwargs = session.calls[0]
        self.assertEqual(url, "https://start.test/page")
        self.assertEqual(kwargs["headers"], Tdox.HEADERS)
        self.assertIs(kwargs["timeout"], Tdox.NORMAL)
        self.assertIs(kwargs["allow_redirects"], True)
        self.assertEqual(kwargs["max_redirects"], 5)
        self.assertEqual(kwargs["proxy"], Tdox.CFG.proxy)
        self.assertEqual(len(hits), 1)
        self.assertEqual(stream.hits, hits)
        hit = hits[0]
        self.assertEqual(hit.source, "headers")
        self.assertEqual(hit.kind, "url")
        self.assertEqual(hit.title, "final.test")
        self.assertEqual(hit.url, "https://final.test/page")
        self.assertEqual(hit.confidence, 92)
        self.assertEqual(
            hit.detail,
            "status=200  server=nginx/1.25  powered=PHP/8.3  "
            "security=4/6  cookies=2")
        security = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "",
            "permissions-policy": "",
        }
        self.assertEqual(hit.extra["status"], 200)
        self.assertEqual(hit.extra["final_url"], "https://final.test/page")
        self.assertEqual(hit.extra["server"], "nginx/1.25")
        self.assertEqual(hit.extra["powered_by"], "PHP/8.3")
        self.assertEqual(hit.extra["redirects"], [])
        self.assertEqual(hit.extra["security"], security)
        self.assertEqual(hit.extra["security_present"], [
            "strict-transport-security", "content-security-policy",
            "x-frame-options", "x-content-type-options",
        ])
        self.assertEqual(hit.extra["security_missing"], [
            "referrer-policy", "permissions-policy",
        ])
        flags = {row["name"]: row["flags"]
                 for row in hit.extra["cookies"]}
        self.assertEqual(flags, {
            "sid": ["secure", "httponly", "samesite=Lax"],
            "theme": [],
        })
        self.assertEqual(hit.extra["title"], "Test & Page")

    async def test_http_headers_redirects_emit_chain_and_clip_history(self):
        history = [SimpleNamespace(url="https://hop.test/r%d" % index)
                   for index in range(1, 8)]
        response = FakeHttpResponse(
            status=200, body="<title>End</title>",
            url="https://final.test/end", history=history)
        stream = FakeStream()
        hits = await Tdox.http_headers(
            HeaderSession(response), "https://start.test/a", stream)
        self.assertEqual(len(hits), 2)
        self.assertEqual(stream.hits, hits)
        main, chain = hits
        redirects = ["https://hop.test/r%d" % index
                     for index in range(3, 8)]
        self.assertEqual(main.extra["redirects"], redirects)
        self.assertIn("redirects=5", main.detail)
        self.assertEqual(chain.source, "headers")
        self.assertEqual(chain.kind, "redirect")
        self.assertEqual(chain.detail, "5 hop(s)")
        self.assertEqual(chain.confidence, 70)
        self.assertEqual(chain.extra, {"redirects": redirects})
        self.assertTrue(chain.title.startswith("https://start.test/a → "))
        self.assertIn("https://hop.test/r3", chain.title)
        self.assertTrue(chain.title.endswith("…"))
        self.assertLessEqual(len(chain.title), 120)

    async def test_http_headers_non_200_and_empty_final_url(self):
        cookies = cookie_jar("plain=1")
        response = FakeHttpResponse(
            status=404, body="<html></html>", headers={},
            url="", cookies=cookies)
        stream = FakeStream()
        hits = await Tdox.http_headers(
            HeaderSession(response), "https://missing.test/" + "a" * 80,
            stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(
            hit.title, ("https://missing.test/" + "a" * 80)[:60])
        self.assertEqual(hit.url, "")
        self.assertEqual(hit.detail, "status=404  security=0/6  cookies=1")
        self.assertEqual(hit.extra["cookies"],
                         [{"name": "plain", "flags": []}])
        self.assertEqual(hit.extra["security_present"], [])
        self.assertEqual(len(hit.extra["security_missing"]), 6)
        self.assertEqual(hit.extra["title"], "")

    async def test_http_headers_network_and_read_errors_return_empty(self):
        for error in (OSError("boom"), asyncio.TimeoutError(),
                      Tdox.aiohttp.ClientError("client")):
            with self.subTest(error=type(error).__name__):
                stream = FakeStream()
                session = HeaderSession(error=error)
                self.assertEqual(
                    await Tdox.http_headers(
                        session, "https://x.test/a", stream), [])
                self.assertEqual(stream.hits, [])
        response = FakeHttpResponse(content_error=asyncio.TimeoutError())
        stream = FakeStream()
        self.assertEqual(
            await Tdox.http_headers(
                HeaderSession(response), "https://x.test/a", stream), [])
        self.assertEqual(stream.hits, [])

    async def test_http_headers_uses_limiter_and_proxy(self):
        Tdox.CFG.proxy = "http://proxy.test:8080"
        response = FakeHttpResponse(
            body="<title>Limit</title>", url="https://lim.test/page")
        session = HeaderSession(response)
        limiter = RecordingLimiter()
        stream = FakeStream()
        hits = await Tdox.http_headers(
            session, "https://lim.test/page", stream, limiter)
        self.assertEqual(len(hits), 1)
        self.assertEqual(limiter.slots, ["https://lim.test/page"])
        self.assertEqual(limiter.waits, ["https://lim.test/page"])
        self.assertEqual(session.calls[0][1]["proxy"],
                         "http://proxy.test:8080")


class HnMentionsTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    async def test_hn_mentions_empty_query_skips_request(self):
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            for query in ("", "   ", None):
                with self.subTest(query=query):
                    stream = FakeStream()
                    self.assertEqual(
                        await Tdox.hn_mentions(None, query, stream), [])
                    self.assertEqual(stream.hits, [])
        page.assert_not_awaited()

    async def test_hn_mentions_collects_authors_stories_and_params(self):
        query = "alice@example.org handle"
        hits = [
            {"author": " user%d " % index, "story_id": str(200 + index)}
            for index in range(1, 8)
        ]
        hits.extend([
            None, "junk",
            {"author": "", "story_id": 999},
            {"author": "user1", "story_id": "bad"},
            {"author": "user1", "story_id": 201},
        ])
        data = {"nbHits": 25, "hits": hits}
        session = object()
        limiter = object()
        stream = FakeStream()
        page = mock.AsyncMock(return_value=data)
        with mock.patch.object(Tdox, "_json_page", new=page):
            out = await Tdox.hn_mentions(
                session, "  " + query + "  ", stream, limiter)
        page.assert_awaited_once_with(
            session, "https://hn.algolia.com/api/v1/search",
            params={"query": query, "tags": "comment", "hitsPerPage": 10},
            limiter=limiter, timeout=20)
        self.assertEqual(len(out), 1)
        self.assertEqual(stream.hits, out)
        hit = out[0]
        self.assertEqual(hit.source, "hn-mention")
        self.assertEqual(hit.kind, "mention")
        self.assertEqual(hit.title, query)
        self.assertEqual(hit.confidence, 55)
        self.assertEqual(
            hit.url,
            "https://hn.algolia.com/?q=alice%40example.org%20handle")
        self.assertEqual(
            hit.detail,
            "mention, not proof  mentions=25  "
            "by=user1, user2, user3, user4")
        self.assertEqual(hit.extra, {
            "mentions": 25,
            "usernames": ["user1", "user2", "user3",
                          "user4", "user5", "user6"],
            "stories": [201, 202, 203, 204, 205],
            "query": query,
        })

    async def test_hn_mentions_falls_back_to_author_count(self):
        hits = [
            {"author": "alice", "story_id": 1},
            {"author": "bob", "story_id": 2},
        ]
        stream = FakeStream()
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            for value in (None, 0, "bad", "1.5"):
                with self.subTest(nbHits=value):
                    page.return_value = {"nbHits": value, "hits": hits}
                    out = await Tdox.hn_mentions(
                        None, "alice", stream)
                    self.assertEqual(out[0].extra["mentions"], 2)
                    self.assertIn("mentions=2", out[0].detail)
            page.return_value = {"hits": hits}
            out = await Tdox.hn_mentions(None, "alice", stream)
            self.assertEqual(out[0].extra["mentions"], 2)

    async def test_hn_mentions_non_dict_or_no_authors_returns_empty(self):
        cases = [
            None, [], "text", {},
            {"hits": None},
            {"hits": "x"},
            {"hits": {"author": "alice"}},
            {"hits": [None, "x", {"story_id": 5}]},
            {"hits": [{"author": "   "}]},
        ]
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            for data in cases:
                with self.subTest(data=data):
                    page.return_value = data
                    stream = FakeStream()
                    self.assertEqual(
                        await Tdox.hn_mentions(None, "alice", stream), [])
                    self.assertEqual(stream.hits, [])

    async def test_hn_mentions_non_list_hits_do_not_crash(self):
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            for value in (42, 3.5, True):
                with self.subTest(hits=value):
                    page.return_value = {"hits": value}
                    stream = FakeStream()
                    self.assertEqual(
                        await Tdox.hn_mentions(None, "alice", stream), [])
                    self.assertEqual(stream.hits, [])

    async def test_hn_mentions_ignores_negative_counts_and_story_ids(self):
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            page.return_value = {
                "nbHits": -3,
                "hits": [{"author": "alice", "story_id": 5}],
            }
            out = await Tdox.hn_mentions(
                None, "alice", FakeStream())
            self.assertEqual(out[0].extra["mentions"], 1)
            self.assertIn("mentions=1", out[0].detail)
            page.return_value = {
                "nbHits": 1,
                "hits": [
                    {"author": "alice", "story_id": -9},
                    {"author": "bob", "story_id": 42},
                ],
            }
            out = await Tdox.hn_mentions(
                None, "alice", FakeStream())
            self.assertEqual(out[0].extra["stories"], [42])


class DuolingoFullTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    def _data(self):
        return {"users": [
            {"username": "someone_else", "name": "Other"},
            {"username": "alice", "name": "Alice Doe",
             "bio": "Learning for free", "profileCountry": "Finland",
             "streak": 12, "totalXp": 1648, "creationDate": 1741000755,
             "picture": "https://duolingo.test/a.png",
             "courses": [{"learningLanguage": language} for language in
                         ("it", "es", "fr", "de", "ja", "zh", "nl")]},
        ]}

    async def test_duolingo_full_profile_hit_and_request(self):
        session = object()
        limiter = object()
        stream = FakeStream()
        page = mock.AsyncMock(return_value=self._data())
        with mock.patch.object(Tdox, "_json_page", new=page):
            out = await Tdox.duolingo_full(
                session, "alice", stream, limiter)
        page.assert_awaited_once_with(
            session, "https://www.duolingo.com/2017-06-30/users",
            params={"username": "alice"}, limiter=limiter, timeout=15)
        self.assertEqual(len(out), 1)
        self.assertEqual(stream.hits, out)
        hit = out[0]
        self.assertEqual(hit.source, "duolingo")
        self.assertEqual(hit.kind, "profile:social")
        self.assertEqual(hit.title, "alice")
        self.assertEqual(hit.url,
                         "https://www.duolingo.com/profile/alice")
        self.assertEqual(hit.confidence, 88)
        self.assertEqual(
            hit.detail,
            "name=Alice Doe  country=Finland  courses=it,es,fr,de  "
            "streak=12  xp=1648  joined=2025-03-03")
        self.assertEqual(hit.extra, {
            "name": "Alice Doe", "bio": "Learning for free",
            "location": "Finland", "streak": 12, "xp": 1648,
            "joined": "2025-03-03",
            "avatar": "https://duolingo.test/a.png",
        })

    async def test_duolingo_full_rejects_wrong_user_and_missing_data(self):
        cases = [
            {"users": [{"username": "bob", "name": "Bob"}]},
            None, {}, [], {"users": []},
        ]
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            for data in cases:
                with self.subTest(data=data):
                    page.return_value = data
                    stream = FakeStream()
                    self.assertEqual(
                        await Tdox.duolingo_full(
                            None, "alice", stream), [])
                    self.assertEqual(stream.hits, [])

    async def test_duolingo_full_minimal_profile_uses_default_detail(self):
        page = mock.AsyncMock(
            return_value={"users": [{"username": "alice"}]})
        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=page):
            out = await Tdox.duolingo_full(None, "alice", stream)
        self.assertEqual(len(out), 1)
        hit = out[0]
        self.assertEqual(hit.detail, "profile")
        self.assertEqual(hit.extra, {
            "name": None, "bio": "", "location": None,
            "streak": None, "xp": None, "joined": "",
        })


class CodewarsFullTests(ConfigMixin, unittest.IsolatedAsyncioTestCase):

    async def test_codewars_full_profile_hit_and_request(self):
        data = {
            "username": "alice", "name": "Alice C", "honor": 420,
            "clan": "Coders", "leaderboardPosition": 7,
            "skills": ["python", "sql"],
            "ranks": {"overall": {"name": "4 kyu"}},
            "codeChallenges": {"totalCompleted": 25},
        }
        session = object()
        limiter = object()
        stream = FakeStream()
        page = mock.AsyncMock(return_value=data)
        with mock.patch.object(Tdox, "_json_page", new=page):
            out = await Tdox.codewars_full(
                session, "alice", stream, limiter)
        page.assert_awaited_once_with(
            session, "https://www.codewars.com/api/v1/users/alice",
            limiter=limiter, timeout=15)
        self.assertEqual(len(out), 1)
        self.assertEqual(stream.hits, out)
        hit = out[0]
        self.assertEqual(hit.source, "codewars")
        self.assertEqual(hit.kind, "profile:code")
        self.assertEqual(hit.title, "alice")
        self.assertEqual(hit.url, "https://www.codewars.com/users/alice")
        self.assertEqual(hit.confidence, 90)
        self.assertEqual(
            hit.detail,
            "name=Alice C  rank=4 kyu  honor=420  clan=Coders  solved=25")
        self.assertEqual(hit.extra, {
            "name": "Alice C", "clan": "Coders", "honor": 420,
            "rank": "4 kyu", "leaderboard": 7,
            "skills": ["python", "sql"], "solved": 25,
        })
        self.assertNotIn("avatar", hit.extra)

    async def test_codewars_full_preserves_zero_values_and_omits_avatar(self):
        data = {
            "username": "alice", "name": "", "honor": 0,
            "clan": "None", "skills": [],
            "codeChallenges": {"totalCompleted": 0},
        }
        page = mock.AsyncMock(return_value=data)
        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=page):
            out = await Tdox.codewars_full(None, "alice", stream)
        self.assertEqual(len(out), 1)
        hit = out[0]
        self.assertEqual(hit.detail, "honor=0  solved=0")
        self.assertEqual(hit.extra, {
            "name": None, "clan": None, "honor": 0, "rank": None,
            "leaderboard": None, "skills": [], "solved": 0,
        })
        self.assertNotIn("avatar", hit.extra)

    async def test_codewars_full_rejects_wrong_user_and_missing_data(self):
        cases = [
            {"username": "bob"}, None, [], {},
        ]
        page = mock.AsyncMock()
        with mock.patch.object(Tdox, "_json_page", new=page):
            for data in cases:
                with self.subTest(data=data):
                    page.return_value = data
                    stream = FakeStream()
                    self.assertEqual(
                        await Tdox.codewars_full(
                            None, "alice", stream), [])
                    self.assertEqual(stream.hits, [])


if __name__ == "__main__":
    unittest.main()
