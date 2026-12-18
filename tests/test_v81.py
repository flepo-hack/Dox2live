"""Checks for v81: current-handle site search, old usernames and site fixes."""

import unittest
import urllib.error
from unittest import mock

import Tdox

UID = "1492227287096234117"
ROBLOX_ID = "11349995623"
STEAM_ID = "76561197960287930"


class FakeStream:
    def __init__(self):
        self.hits = []
        self.silent = False
        self.phase = ""

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, *args, **kwargs):
        pass


def _base_config(**kwargs):
    cfg = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                      retries=0, timeout=2.0)
    for key, value in kwargs.items():
        setattr(cfg, key, value)
    return cfg


class FakeRequestSession:
    """A session whose request raises one network error on enter."""

    def __init__(self, exc):
        self.exc = exc
        self.calls = []

    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        exc = self.exc

        class Context:
            async def __aenter__(self):
                raise exc

            async def __aexit__(self, *exc_info):
                return False

        return Context()


class HandleHelperTests(unittest.TestCase):

    def test_discord_handles_puts_current_then_old_then_connections(self):
        hits = [
            Tdox.Hit("discord-history", "identity", "old.two",
                     extra={"username": "old.two",
                            "history_type": "username"}),
            Tdox.Hit("discord-connection", "connection", "github: dev",
                     extra={"type": "github", "name": "dev"}),
            Tdox.Hit("discord-history", "identity", "Old Display",
                     extra={"display_name": "Old Display",
                            "history_type": "display_name"}),
            Tdox.Hit("discord-history", "identity", "old.one",
                     extra={"username": "old.one",
                            "history_type": "username"}),
            Tdox.Hit("discord-lookup", "discord", "newname",
                     extra={"username": "newname"}),
            Tdox.Hit("discord-history", "identity", "NEWNAME",
                     extra={"username": "NEWNAME",
                            "history_type": "username"}),
        ]
        self.assertEqual(Tdox.discord_handles(hits),
                         ["newname", "old.two", "old.one", "dev"])

    def test_history_handles_reads_only_real_old_usernames(self):
        hits = [
            Tdox.Hit("discord-history", "identity", "old.discord",
                     extra={"username": "old.discord",
                            "history_type": "username",
                            "usernames": ["old.discord"]}),
            Tdox.Hit("discord-history", "identity", "Old Display",
                     extra={"display_name": "Old Display",
                            "history_type": "display_name"}),
            Tdox.Hit("roblox-history", "identity", "2 old username(s)",
                     extra={"usernames": ["OldOne", "OldTwo",
                                          "old.one"]}),
            Tdox.Hit("roblox-pivot", "profile:gaming", "NowName",
                     extra={"usernames": ["NowName"]}),
            Tdox.Hit("steam-alias", "identity", "NowName",
                     extra={"usernames": ["old alias"]}),
        ]
        self.assertEqual(Tdox.history_handles(hits),
                         ["old.discord", "OldOne", "OldTwo", "old.one"])

    def test_account_handles_keeps_order_and_skips_bad_names(self):
        hits = [
            Tdox.Hit("steam-pivot", "profile:gaming", "Persona",
                     extra={"usernames": ["persona", "a b", "vanity"]}),
            Tdox.Hit("steam-alias", "identity", "Persona",
                     extra={"usernames": ["old alias"]}),
        ]
        self.assertEqual(Tdox.account_handles(hits, ("steam-pivot",)),
                         ["persona", "vanity"])

    def test_searched_handles_are_not_pivoted_again(self):
        history = Tdox.Hit(
            "discord-history", "identity", "old.one",
            extra={"username": "old.one", "history_type": "username",
                   "usernames": ["old.one", "old.two"]})
        profile = Tdox.Hit(
            "discord-lookup", "discord", "newname",
            extra={"username": "newname", "usernames": ["newname"]})
        Tdox._mark_searched_handles([history, profile],
                                    ["old.one", "newname"])
        self.assertEqual(history.extra["searched_usernames"], ["old.one"])
        self.assertEqual(profile.extra["searched_usernames"], ["newname"])
        self.assertEqual(Tdox._pivot_buckets([profile])["name"], [])
        # old.two was not searched yet, so it stays a pivot candidate.
        self.assertEqual(Tdox._pivot_buckets([history])["name"], ["old.two"])


class HandleSitePassTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_searches_current_first_then_old_names(self):
        calls = []

        async def fake_grid(session, name, sem, stream, limiter=None,
                            full=False, no_bundle=False, top=0, stats=None,
                            only=None):
            calls.append(("grid", name, full, no_bundle, top, stats, only))
            return [Tdox.Hit("github", "profile:code", name,
                             url=f"https://github.com/{name}", confidence=92)]

        async def fake_identity(session, name, stream, limiter=None):
            calls.append(("identity", name))
            if name == "newname":
                return [
                    Tdox.Hit("discord-user", "discord", "newname",
                             scope="handle", confidence=88,
                             extra={"discord_id": UID,
                                    "username": "newname",
                                    "usernames": ["newname"]}),
                    Tdox.Hit("discord-user", "discord", "other",
                             scope="handle", confidence=80,
                             extra={"discord_id": "999999999999999999",
                                    "username": "other"}),
                ]
            return []

        stream = FakeStream()
        with mock.patch.object(Tdox, "username_grid", new=fake_grid), \
                mock.patch.object(Tdox, "identity_pass", new=fake_identity):
            hits = await Tdox.handle_site_pass(
                None, ["newname", "Old.One", "old.one", "Old.Two"],
                None, stream, full=True, no_bundle=False, top=0,
                stats={"github": {"checked": 1}}, target=UID,
                target_type="discord_id", source="discord",
                label="Discord name",
                old_names=["Old.One", "Old.Two"])

        names = [call[1] for call in calls]
        self.assertEqual(names, ["newname", "newname", "Old.One", "Old.One",
                                 "Old.Two", "Old.Two"])
        self.assertTrue(all(call[0] == "grid" for call in calls[::2]))
        self.assertTrue(all(call[0] == "identity" for call in calls[1::2]))
        grid_call = calls[0]
        self.assertTrue(grid_call[2])
        self.assertFalse(grid_call[3])
        self.assertEqual(grid_call[4], 0)
        self.assertEqual(grid_call[5], {"github": {"checked": 1}})
        self.assertIsNone(grid_call[6])

        sources = [hit.source for hit in hits]
        self.assertEqual(sources.count("discord-pivot"), 3)
        # The username lookup hit that points back at the target is dropped.
        self.assertNotIn("discord-user",
                         [hit.source for hit in hits
                          if hit.extra.get("discord_id") == UID
                          and hit.source == "discord-user"])
        github = next(hit for hit in hits
                      if hit.source == "github" and hit.title == "newname")
        self.assertEqual(github.scope, "handle")
        self.assertEqual(github.extra["via"], "discord:newname")
        self.assertEqual(github.via, f"discord_id {UID} → username newname")
        old_github = next(hit for hit in hits
                          if hit.source == "github" and hit.title == "Old.One")
        self.assertEqual(old_github.via,
                         f"discord_id {UID} → old username Old.One")

        summaries = [hit for hit in hits if hit.source == "discord-pivot"]
        self.assertEqual([hit.title for hit in summaries],
                         ["searched 'newname' on other sites",
                          "searched 'Old.One' on other sites",
                          "searched 'Old.Two' on other sites"])
        self.assertNotIn("old_username", summaries[0].extra)
        self.assertEqual(summaries[0].detail,
                         "2 hit(s) from the Discord name")
        self.assertTrue(summaries[1].extra["old_username"])
        self.assertEqual(summaries[1].detail,
                         "1 hit(s) from the old username")
        self.assertEqual(stream.hits, summaries)

    async def test_skip_drops_the_already_searched_target(self):
        calls = []

        async def fake_grid(session, name, *args, **kwargs):
            calls.append(name)
            return []

        async def fake_identity(session, name, *args, **kwargs):
            calls.append(name)
            return []

        with mock.patch.object(Tdox, "username_grid", new=fake_grid), \
                mock.patch.object(Tdox, "identity_pass", new=fake_identity):
            hits = await Tdox.handle_site_pass(
                None, ["alice", "alice"], None, FakeStream(),
                source="old-name", target="alice", target_type="username",
                skip=("alice",))
        self.assertEqual(calls, [])
        self.assertEqual(hits, [])


class RunCaseHandleTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_discord_id_searches_current_then_old_names_on_all_sites(self):
        current = Tdox.Hit(
            "discord-lookup", "discord", "newname", confidence=90,
            extra={"username": "newname", "usernames": ["newname"],
                   "id": UID})
        old_one = Tdox.Hit(
            "discord-history", "identity", "old.one", confidence=88,
            extra={"username": "old.one", "history_type": "username",
                   "usernames": ["old.one"], "discord_id": UID})
        old_two = Tdox.Hit(
            "discord-history", "identity", "old.two", confidence=88,
            extra={"username": "old.two", "history_type": "username",
                   "usernames": ["old.two"], "discord_id": UID})
        grid_calls = []
        identity_calls = []

        async def fake_discord_full(session, user_id, stream):
            # History comes first in the hit list on purpose. The current
            # name must still be searched first.
            for hit in (old_one, current, old_two):
                await stream.emit(hit)
            return [old_one, current, old_two]

        async def fake_grid(session, name, sem, stream, limiter=None,
                            full=False, no_bundle=False, top=0, stats=None,
                            only=None):
            grid_calls.append((name, full, top))
            hit = Tdox.Hit("github", "profile:code", name, confidence=90,
                           url=f"https://github.com/{name}")
            await stream.emit(hit)
            return [hit]

        async def fake_identity(session, name, stream, limiter=None):
            identity_calls.append(name)
            return []

        async def fake_chain(session, hits, stream, limiter=None, **kwargs):
            return list(hits)

        with mock.patch.object(Tdox, "discord_id_full",
                               new=fake_discord_full), \
                mock.patch.object(Tdox, "username_grid", new=fake_grid), \
                mock.patch.object(Tdox, "identity_pass", new=fake_identity), \
                mock.patch.object(Tdox, "chain_enrich", new=fake_chain):
            case, _stream = await Tdox.run_case(
                UID, "discord_id", top=0, full=True)

        self.assertEqual(grid_calls, [("newname", True, 0),
                                      ("old.one", True, 0),
                                      ("old.two", True, 0)])
        self.assertEqual(identity_calls, ["newname", "old.one", "old.two"])
        summaries = [hit for hit in case.hits
                     if hit.source == "discord-pivot"]
        self.assertEqual(len(summaries), 3)
        self.assertEqual([bool(hit.extra.get("old_username"))
                          for hit in summaries],
                         [False, True, True])
        self.assertIn("old username", summaries[1].detail)
        github = next(hit for hit in case.hits if hit.source == "github")
        self.assertEqual(github.scope, "handle")
        current.extra = current.extra or {}
        self.assertIn("newname", current.extra.get("searched_usernames", []))

    async def test_roblox_searches_current_and_old_usernames(self):
        current = Tdox.Hit(
            "roblox-pivot", "profile:gaming", "NewName", confidence=90,
            extra={"roblox_id": ROBLOX_ID, "username": "NewName",
                   "usernames": ["NewName"]})
        history = Tdox.Hit(
            "roblox-history", "identity", "2 old username(s)",
            confidence=75,
            extra={"roblox_id": ROBLOX_ID,
                   "usernames": ["OldOne", "OldTwo"]})
        grid_calls = []

        async def fake_roblox(session, target, stream, limiter=None):
            await stream.emit(current)
            await stream.emit(history)
            return [current, history]

        async def fake_grid(session, name, sem, stream, limiter=None,
                            full=False, no_bundle=False, top=0, stats=None,
                            only=None):
            grid_calls.append(name)
            return []

        async def empty(*args, **kwargs):
            return []

        async def fake_chain(session, hits, stream, limiter=None, **kwargs):
            return list(hits)

        with mock.patch.object(Tdox, "roblox_any", new=fake_roblox), \
                mock.patch.object(Tdox, "username_grid", new=fake_grid), \
                mock.patch.object(Tdox, "identity_pass", new=empty), \
                mock.patch.object(Tdox, "chain_enrich", new=fake_chain):
            case, _stream = await Tdox.run_case(
                ROBLOX_ID, "roblox", top=0, full=False)

        self.assertEqual(grid_calls, ["NewName", "OldOne", "OldTwo"])
        summaries = [hit for hit in case.hits
                     if hit.source == "roblox-name-pivot"]
        self.assertEqual(len(summaries), 3)
        self.assertEqual([bool(hit.extra.get("old_username"))
                          for hit in summaries],
                         [False, True, True])
        self.assertIn("OldOne", history.extra["searched_usernames"])

    async def test_steam_searches_profile_handles(self):
        profile = Tdox.Hit(
            "steam-pivot", "profile:gaming", "Persona", confidence=92,
            extra={"steam_id": STEAM_ID,
                   "usernames": ["Persona", "vanity"]})
        grid_calls = []

        async def fake_steam(session, target, stream, limiter=None):
            await stream.emit(profile)
            return [profile]

        async def fake_grid(session, name, sem, stream, limiter=None,
                            full=False, no_bundle=False, top=0, stats=None,
                            only=None):
            grid_calls.append(name)
            return []

        async def empty(*args, **kwargs):
            return []

        async def fake_chain(session, hits, stream, limiter=None, **kwargs):
            return list(hits)

        with mock.patch.object(Tdox, "steam_full", new=fake_steam), \
                mock.patch.object(Tdox, "username_grid", new=fake_grid), \
                mock.patch.object(Tdox, "identity_pass", new=empty), \
                mock.patch.object(Tdox, "chain_enrich", new=fake_chain):
            case, _stream = await Tdox.run_case(
                STEAM_ID, "steam", top=0, full=False)

        self.assertEqual(grid_calls, ["Persona", "vanity"])
        summaries = [hit for hit in case.hits
                     if hit.source == "steam-name-pivot"]
        self.assertEqual(len(summaries), 2)
        self.assertTrue(all(not hit.extra.get("old_username")
                            for hit in summaries))


class DiscordPublicFallbackTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_japi_rate_limit_falls_back_to_vaultcord_name(self):
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append(url)
            if "japi.rest" in url:
                return {"data": {
                    "message": "You are being rate limited.",
                    "tag": "undefined#undefined",
                    "createdAt": "2026-04-10T18:18:29.486Z",
                }}
            return {
                "success": True,
                "history": [{"username": "xvx1pvxv", "current": True,
                             "last_seen": "2026-12-18T12:30:02Z"}],
                "display_name_history": [{"username": "V1P",
                                           "current": True}],
            }

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            user, hits = await Tdox.discord_public_lookup(None, UID, stream)
        self.assertEqual(calls, [
            f"https://japi.rest/discord/v1/user/{UID}",
            "https://api.vaultcord.com/webhooks/username-history/" + UID,
        ])
        self.assertEqual(user["username"], "xvx1pvxv")
        self.assertEqual(user["global_name"], "V1P")
        self.assertTrue(user["vaultcord"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "discord-lookup")
        self.assertEqual(hit.title, "xvx1pvxv")
        self.assertEqual(hit.scope, "target")
        self.assertEqual(hit.confidence, 88)
        self.assertEqual(hit.url, f"https://discord.com/users/{UID}")
        self.assertEqual(hit.extra["usernames"], ["xvx1pvxv"])
        self.assertEqual(hit.extra["public_source"], "vaultcord")
        self.assertIn("VaultCord public index", hit.detail)
        self.assertIn("global_name=V1P", hit.detail)
        self.assertEqual(stream.hits, hits)

    def test_vaultcord_fallback_does_not_invent_a_default_avatar(self):
        from datetime import datetime, timedelta, timezone
        created = datetime.now(timezone.utc) - timedelta(days=400)
        flags = Tdox.discord_risk_flags(
            {"username": "xvx1pvxv", "global_name": "V1P",
             "vaultcord": True}, [], created)
        names = [flag[0] for flag in flags]
        self.assertNotIn("default-avatar", names)
        self.assertIn("no-links", names)

    async def test_normal_japi_answer_skips_vaultcord(self):
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append(url)
            return {"data": {
                "id": UID, "username": "xvx1pvxv", "global_name": "V1P",
                "createdAt": "2026-04-10T18:18:29.486Z",
                "public_flags_array": [], "bio": None,
            }}

        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            user, hits = await Tdox.discord_public_lookup(
                None, UID, FakeStream())
        self.assertEqual(calls, [f"https://japi.rest/discord/v1/user/{UID}"])
        self.assertEqual(user["username"], "xvx1pvxv")
        self.assertEqual(len(hits), 1)
        self.assertNotIn("public_source", hits[0].extra)

    async def test_vaultcord_needs_a_current_username_row(self):
        payloads = (
            {"success": False},
            {"success": True, "history": [
                {"username": "oldname", "current": False}]},
            {"success": True, "history": [
                {"username": "bad name!", "current": True}]},
            {"success": True, "history": []},
        )
        for payload in payloads:
            async def fake_json(session, url, **kwargs):
                if "japi.rest" in url:
                    return {"data": {"message": "rate limited"}}
                return payload

            with mock.patch.object(Tdox, "_json_page", new=fake_json):
                user, hits = await Tdox.discord_public_lookup(
                    None, UID, FakeStream())
            self.assertEqual(user, {}, payload)
            self.assertEqual(hits, [], payload)


class SiteFixTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_load_sites_skips_non_http_maigret_protocols(self):
        maigret = {
            "engines": {},
            "sites": {
                "HTTP Site": {"url": "https://http.test/{username}",
                              "checkType": "status_code"},
                "DNS Site": {"protocol": "dns",
                             "url": "{username}.example",
                             "urlMain": "{username}.example",
                             "checkType": "status_code"},
                "Tor Site": {"protocol": "tor",
                             "url": "http://abc.onion/{username}"},
                "I2P Site": {"protocol": "i2p",
                             "url": "http://abc.i2p/{username}"},
            },
        }
        wmn = {"sites": []}
        with mock.patch.object(Tdox, "fetch_maigret_data",
                               new=mock.AsyncMock(return_value=maigret)), \
                mock.patch.object(Tdox, "fetch_wmn_data",
                                  new=mock.AsyncMock(return_value=wmn)):
            sites = await Tdox.load_sites(None, Tdox.Stream(), full=True)
        names = [site["name"] for site in sites]
        self.assertIn("HTTP Site", names)
        for skipped in ("DNS Site", "Tor Site", "I2P Site"):
            self.assertNotIn(skipped, names)

    async def test_fetch_page_fallback_timeout_returns_error_page(self):
        session = FakeRequestSession(OSError("network down"))
        with mock.patch.object(
                Tdox, "_urlopen_page",
                side_effect=TimeoutError("read operation timed out")):
            page = await Tdox.fetch_page(
                session, "GET", "https://x.test/a", use_cache=False)
        self.assertEqual(page.status, 0)
        self.assertEqual(page.body, "")
        self.assertEqual(page.error, "TimeoutError")
        self.assertEqual(len(session.calls), 1)

    def test_urlopen_http_error_body_timeout_returns_error_page(self):
        class BadBody:
            def read(self, *args):
                raise TimeoutError("The read operation timed out")

            def close(self):
                pass

        error = urllib.error.HTTPError(
            "https://x.test/a", 503, "busy", {}, BadBody())
        with mock.patch.object(Tdox.urllib.request, "urlopen",
                               side_effect=error):
            page = Tdox._urlopen_page("GET", "https://x.test/a")
        self.assertEqual(page.status, 0)
        self.assertEqual(page.error, "TimeoutError")


if __name__ == "__main__":
    unittest.main()
