"""Checks for v80: Discord guild badge, Discord username lookup and
Telegram post emails in the identity card."""

import unittest
from unittest import mock

import Tdox

UID = "1492227287096234117"
GUILD_ID = "672546390915940405"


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
    cfg = Tdox.Config(quiet=True, cache_ttl=0)
    for key, value in kwargs.items():
        setattr(cfg, key, value)
    return cfg


class DiscordGuildTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_primary_guild_reads_clan_and_primary_guild(self):
        clan = {"identity_guild_id": GUILD_ID, "tag": "TAG",
                "identity_enabled": True}
        self.assertEqual(Tdox.discord_primary_guild({"clan": clan}),
                         {"id": GUILD_ID, "tag": "TAG"})
        self.assertEqual(
            Tdox.discord_primary_guild({"primary_guild": clan}),
            {"id": GUILD_ID, "tag": "TAG"})
        self.assertEqual(Tdox.discord_primary_guild(
            {"clan": {**clan, "identity_enabled": False}}), {})
        self.assertEqual(Tdox.discord_primary_guild(
            {"clan": {"identity_guild_id": "not-a-snowflake"}}), {})
        self.assertEqual(Tdox.discord_primary_guild(None), {})
        self.assertEqual(Tdox.discord_primary_guild({}), {})

    async def test_guild_badge_resolves_widget_and_invite(self):
        calls = []
        user = {"clan": {"identity_guild_id": GUILD_ID, "tag": "TAG",
                         "identity_enabled": True}}

        async def fake_json(session, url, **kwargs):
            calls.append(url)
            if "widget.json" in url:
                return {
                    "id": GUILD_ID,
                    "name": "angel social roblox gaming",
                    "instant_invite": "https://discord.com/invite/tmQWsgxE",
                    "presence_count": 33813,
                    "members": [{"id": "0", "username": "someone"}],
                }
            if "/invites/tmQWsgxE" in url:
                return {
                    "guild": {
                        "id": GUILD_ID,
                        "name": "angel social roblox gaming",
                        "description": "Gaming, anime and art community",
                        "vanity_url_code": "angel",
                    },
                    "approximate_member_count": 306714,
                    "approximate_presence_count": 33897,
                }
            return None

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_public_guild(
                None, user, UID, stream)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "discord-guild")
        self.assertEqual(hit.kind, "community")
        self.assertEqual(hit.scope, "target")
        self.assertEqual(hit.title, "angel social roblox gaming")
        self.assertEqual(hit.url, "https://discord.com/invite/tmQWsgxE")
        self.assertEqual(hit.extra["guild_id"], GUILD_ID)
        self.assertEqual(hit.extra["clan_tag"], "TAG")
        self.assertEqual(hit.extra["member_count"], 306714)
        self.assertEqual(hit.extra["presence_count"], 33897)
        self.assertEqual(hit.extra["vanity_url"], "angel")
        self.assertIn("members~306714", hit.detail)
        self.assertIn("online~33897", hit.detail)
        self.assertIn("invite=discord.com/invite/tmQWsgxE", hit.detail)
        self.assertIn("vanity=discord.gg/angel", hit.detail)
        self.assertIn("public guild tag", hit.extra["note"])
        self.assertEqual(stream.hits, hits)
        self.assertTrue(any("widget.json" in url for url in calls))
        self.assertTrue(any("/invites/tmQWsgxE" in url for url in calls))

    async def test_widget_with_another_guild_is_not_trusted(self):
        user = {"clan": {"identity_guild_id": GUILD_ID, "tag": "TAG"}}
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append(url)
            if "widget.json" in url:
                return {"id": "999999999999999999", "name": "Wrong server",
                        "instant_invite": "https://discord.com/invite/wrong",
                        "presence_count": 1}
            return None

        hits = await self._run_guild(fake_json, user)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].title, f"guild {GUILD_ID}")
        self.assertNotIn("Wrong server", hits[0].detail)
        self.assertFalse(hits[0].extra["guild_widget"])
        self.assertFalse(any("/invites/" in url for url in calls))

    async def _run_guild(self, fake_json, user):
        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            return await Tdox.discord_public_guild(None, user, UID, stream)

    async def test_no_request_without_clan_or_offline(self):
        async def boom(session, url, **kwargs):
            raise AssertionError("network call without a guild badge")

        with mock.patch.object(Tdox, "_json_page", new=boom):
            self.assertEqual(await Tdox.discord_public_guild(
                None, {"username": "alice"}, UID, FakeStream()), [])
            Tdox.CFG = _base_config(offline=True)
            self.assertEqual(await Tdox.discord_public_guild(
                None, {"clan": {"identity_guild_id": GUILD_ID,
                                "tag": "TAG"}}, UID, FakeStream()), [])

    async def test_discord_id_full_adds_the_guild_hit(self):
        public_hit = Tdox.Hit("discord-lookup", "discord", "xvx1pvxv",
                              confidence=90,
                              extra={"username": "xvx1pvxv", "id": UID})
        user = {"id": UID, "username": "xvx1pvxv",
                "clan": {"identity_guild_id": GUILD_ID, "tag": "TAG",
                         "identity_enabled": True}}

        async def fake_profile(session, user_id, stream, state=None, **kw):
            return []

        async def fake_public(session, user_id, stream, scope="target"):
            return user, [public_hit]

        async def fake_connections(session, user_id, stream):
            return [], []

        async def fake_history(session, user_id, stream, current=""):
            return []

        async def fake_risk(*args, **kwargs):
            return []

        async def fake_json(session, url, **kwargs):
            if "widget.json" in url:
                return {"id": GUILD_ID, "name": "angel",
                        "instant_invite": "https://discord.com/invite/tmQWsgxE",
                        "presence_count": 33897}
            if "/invites/tmQWsgxE" in url:
                return {"guild": {"id": GUILD_ID, "name": "angel",
                                  "vanity_url_code": "angel"},
                        "approximate_member_count": 306714,
                        "approximate_presence_count": 33897}
            return None

        with mock.patch.object(Tdox, "discord_profile_full",
                               new=fake_profile), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_connections), \
                mock.patch.object(Tdox, "discord_username_history",
                                  new=fake_history), \
                mock.patch.object(Tdox, "discord_risk_pass",
                                  new=fake_risk), \
                mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_id_full(None, UID, FakeStream())
        self.assertEqual([hit.source for hit in hits],
                         ["discord-lookup", "discord-guild"])

    async def test_discord_lookup_adds_the_guild_hit(self):
        public_hit = Tdox.Hit("discord-lookup", "discord", "xvx1pvxv",
                              scope="", extra={"username": "xvx1pvxv"})
        user = {"id": UID, "username": "xvx1pvxv",
                "clan": {"identity_guild_id": GUILD_ID, "tag": "TAG"}}

        async def fake_public(session, user_id, stream, scope="target"):
            return user, [public_hit]

        async def fake_connections(session, user_id, stream):
            return [], []

        async def fake_history(session, user_id, stream, current=""):
            return []

        async def fake_json(session, url, **kwargs):
            if "widget.json" in url:
                return {"id": GUILD_ID, "name": "angel",
                        "instant_invite": "https://discord.com/invite/tmQWsgxE",
                        "presence_count": 33897}
            return None

        with mock.patch.object(Tdox, "discord_token", return_value=None), \
                mock.patch.object(Tdox, "discord_public_lookup",
                                  new=fake_public), \
                mock.patch.object(Tdox, "discord_public_connections",
                                  new=fake_connections), \
                mock.patch.object(Tdox, "discord_username_history",
                                  new=fake_history), \
                mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_lookup(None, UID, FakeStream())
        self.assertEqual([hit.source for hit in hits],
                         ["discord-lookup", "discord-guild"])


class DiscordUsernameLookupTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_current_name_returns_discord_id_hit(self):
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append(url)
            return {
                "success": True,
                "id": "155149108183695360",
                "matches": [{
                    "id": "155149108183695360", "matched": "Dyno",
                    "current_username": "Dyno", "is_current": True,
                    "last_seen": "2026-12-18T12:16:16Z",
                }],
            }

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_username_lookup(None, "@Dyno", stream)
        self.assertEqual(calls, [
            "https://api.vaultcord.com/webhooks/username-lookup/Dyno"])
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.source, "discord-user")
        self.assertEqual(hit.scope, "handle")
        self.assertEqual(hit.title, "Dyno")
        self.assertEqual(hit.confidence, 88)
        self.assertEqual(hit.url,
                         "https://discord.com/users/155149108183695360")
        self.assertEqual(hit.extra["discord_id"], "155149108183695360")
        self.assertEqual(hit.extra["discord_user_id"], "155149108183695360")
        self.assertEqual(hit.extra["matched_username"], "Dyno")
        self.assertEqual(hit.extra["usernames"], ["Dyno"])
        self.assertIn("discord_id=155149108183695360", hit.detail)
        self.assertIn("username match, not proof", hit.detail)
        self.assertEqual(stream.hits, hits)

    async def test_old_name_gives_the_current_username_as_a_lead(self):
        async def fake_json(session, url, **kwargs):
            return {
                "success": True,
                "matches": [{
                    "id": UID, "matched": "old_name",
                    "current_username": "new_name", "is_current": False,
                    "last_seen": "2026-05-01T10:00:00Z",
                }],
            }

        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_username_lookup(
                None, "old_name", FakeStream())
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.title, "new_name")
        self.assertEqual(hit.confidence, 80)
        self.assertEqual(hit.extra["matched_username"], "old_name")
        self.assertEqual(hit.extra["current_username"], "new_name")
        self.assertEqual(hit.extra["username"], "new_name")
        self.assertEqual(hit.extra["usernames"], ["new_name"])
        self.assertIn("old username match", hit.detail)
        self.assertIn("current=new_name", hit.detail)

    async def test_wrong_matches_and_bad_ids_are_dropped(self):
        async def fake_json(session, url, **kwargs):
            return {
                "success": True,
                "matches": [
                    {"id": UID, "matched": "someone_else",
                     "current_username": "someone_else", "is_current": True},
                    {"id": "123", "matched": "alice",
                     "current_username": "alice", "is_current": True},
                    {"id": UID, "matched": "ALICE",
                     "current_username": "alice", "is_current": True},
                    {"id": UID, "matched": "alice",
                     "current_username": "alice", "is_current": True},
                ],
            }

        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_username_lookup(
                None, "alice", FakeStream())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].extra["discord_id"], UID)

    async def test_false_success_offline_and_bad_names_skip_fetch(self):
        async def false_payload(session, url, **kwargs):
            return {"success": False, "message": "No one with that name"}

        with mock.patch.object(Tdox, "_json_page", new=false_payload):
            self.assertEqual(await Tdox.discord_username_lookup(
                None, "nobody_here", FakeStream()), [])

        async def boom(session, url, **kwargs):
            raise AssertionError("network call for an invalid name")

        with mock.patch.object(Tdox, "_json_page", new=boom):
            self.assertEqual(await Tdox.discord_username_lookup(
                None, "bad name!", FakeStream()), [])
            Tdox.CFG = _base_config(offline=True)
            self.assertEqual(await Tdox.discord_username_lookup(
                None, "alice", FakeStream()), [])


CHANNEL_PAGE = """
<div class="tgme_page_title">Demo Channel</div>
<div class="tgme_page_extra">1 000 subscribers</div>
<div class="tgme_page_description">Daily news https://demo.example</div>
<a class="tgme_page_context_link" href="/s/demochannel">Preview channel</a>
"""


class TelegramPostEmailTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_identity_emails_reads_post_emails(self):
        hit = Tdox.Hit(
            "telegram-posts", "feed", "@demo", detail="links=2",
            extra={"post_emails": ["one@gmail.com", "two@gmail.com",
                                   "three@gmail.com"]})
        found = Tdox._identity_emails(hit)
        self.assertEqual(found, ["one@gmail.com", "two@gmail.com",
                                 "three@gmail.com"])

    def test_identity_card_and_graph_keep_three_post_emails(self):
        hit = Tdox.Hit(
            "telegram-posts", "feed", "@demo", detail="links=1",
            url="https://t.me/s/demo", confidence=80,
            extra={"post_emails": ["one@gmail.com", "two@gmail.com",
                                   "three@gmail.com"]})
        case = Tdox.Case("v80", "demo", "username", "")
        case.hits = [hit]
        dossier = Tdox.build_identity(case)
        values = sorted(row["value"] for row in dossier["emails"])
        self.assertEqual(values, ["one@gmail.com", "three@gmail.com",
                                  "two@gmail.com"])
        Tdox.build_graph(case)
        for email in ("one@gmail.com", "two@gmail.com", "three@gmail.com"):
            self.assertIn("email:" + email, case.entities)

    def test_cluster_emails_include_post_emails(self):
        hit = Tdox.Hit(
            "telegram-posts", "feed", "@demo", detail="links=1",
            extra={"post_emails": ["one@gmail.com", "two@gmail.com"]})
        self.assertEqual(Tdox._hit_emails(hit),
                         {"one@gmail.com", "two@gmail.com"})

    async def test_telegram_full_skips_link_site_when_a_post_has_email(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, CHANNEL_PAGE, url, "text/html")

        async def fake_posts(session, handle, stream, limiter=None):
            hit = Tdox.Hit(
                "telegram-posts", "feed", "@demo", detail="email=post@gmail.com",
                url="https://t.me/s/demo", confidence=80,
                extra={"post_emails": ["post@gmail.com"]})
            await stream.emit(hit)
            return [hit]

        async def no_contact(*args, **kwargs):
            raise AssertionError("link site checked after a post email")

        stream = FakeStream()
        with mock.patch.object(Tdox, "fetch_page", new=fake_fetch), \
                mock.patch.object(Tdox, "telegram_posts", new=fake_posts), \
                mock.patch.object(Tdox, "telegram_contact_site",
                                  new=no_contact):
            hits = await Tdox.telegram_full(None, "demo", stream)
        self.assertIn("telegram-posts", [hit.source for hit in hits])
        self.assertNotIn("telegram-site", [hit.source for hit in hits])

    async def test_telegram_full_still_checks_link_site_without_email(self):
        async def fake_fetch(session, method, url, **kwargs):
            return Tdox.Page(200, CHANNEL_PAGE, url, "text/html")

        async def fake_posts(session, handle, stream, limiter=None):
            hit = Tdox.Hit("telegram-posts", "feed", "@demo",
                           detail="links=1", url="https://t.me/s/demo",
                           confidence=80, extra={"post_emails": []})
            await stream.emit(hit)
            return [hit]

        calls = []

        async def fake_contact(session, handle, links, stream, limiter=None):
            calls.append((handle, list(links)))
            hit = Tdox.Hit("telegram-site", "contact", f"@{handle}",
                           detail="email=site@gmail.com",
                           extra={"emails": ["site@gmail.com"]})
            await stream.emit(hit)
            return [hit]

        with mock.patch.object(Tdox, "fetch_page", new=fake_fetch), \
                mock.patch.object(Tdox, "telegram_posts", new=fake_posts), \
                mock.patch.object(Tdox, "telegram_contact_site",
                                  new=fake_contact):
            hits = await Tdox.telegram_full(None, "demo", FakeStream())
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "demo")
        self.assertIn("https://demo.example", calls[0][1])
        self.assertIn("telegram-site", [hit.source for hit in hits])


class TemplatePlaceholderTests(unittest.TestCase):

    def test_undefined_template_title_is_not_a_profile(self):
        body = (
            "<title>Plastic Surgeons of America: Dr. undefined</title>"
            '<meta name="description" content="Meet Dr. this surgeon on '
            'Plastic Surgeons of America.">'
            '<link rel="canonical" '
            'href="https://site.test/profile/undefined">'
            "<p>" + "navigation text " * 80 + "</p>")
        ok, reason, confidence, _ = Tdox.verify_profile_signals(
            body, "xvx1pvxv",
            "https://site.test/profile/xvx1pvxv",
            "https://site.test/profile/xvx1pvxv", "site.test", "text/html")
        self.assertFalse(ok)
        self.assertEqual(reason, "soft-404")
        self.assertEqual(confidence, 0)

    def test_null_canonical_is_not_a_profile(self):
        body = ("<title>Welcome</title>"
                '<link rel="canonical" href="https://site.test/profile/null">'
                "<p>" + "navigation text " * 80 + "</p>")
        ok, reason, _, _ = Tdox.verify_profile_signals(
            body, "xvx1pvxv",
            "https://site.test/profile/xvx1pvxv",
            "https://site.test/profile/xvx1pvxv", "site.test", "text/html")
        self.assertFalse(ok)
        self.assertEqual(reason, "soft-404")


class DiscordSelfHitTests(unittest.TestCase):

    def test_same_id_discord_username_hit_is_dropped_from_name_pivot(self):
        self_hit = Tdox.Hit(
            "discord-user", "discord", "xvx1pvxv",
            extra={"discord_id": UID})
        other_user = Tdox.Hit(
            "discord-user", "discord", "other",
            extra={"discord_id": "999999999999999999"})
        site_hit = Tdox.Hit("github", "profile", "xvx1pvxv")
        kept = Tdox._without_self_discord_name(
            [self_hit, other_user, site_hit], UID)
        self.assertEqual(kept, [other_user, site_hit])


class DiscordUsernamePivotTests(unittest.IsolatedAsyncioTestCase):

    async def test_username_hit_is_a_lead_and_does_not_expand_the_id(self):
        hit = Tdox.Hit(
            "discord-user", "discord", "xvx1pvxv",
            url=f"https://discord.com/users/{UID}",
            scope="handle",
            extra={"discord_id": UID, "discord_user_id": UID,
                   "username": "xvx1pvxv", "usernames": ["xvx1pvxv"]})
        profile = Tdox.Hit("discord-guild", "community", "angel",
                           extra={"guild_id": GUILD_ID})
        calls = []

        async def fake_id_full(session, user_id, stream):
            calls.append(user_id)
            return [profile]

        async def empty(*args, **kwargs):
            return []

        old_cfg = Tdox.CFG
        Tdox.CFG = _base_config()
        try:
            with mock.patch.object(Tdox, "discord_id_full",
                                   new=fake_id_full), \
                    mock.patch.object(Tdox, "identity_pass", new=empty), \
                    mock.patch.object(Tdox, "identity_pass_email",
                                      new=empty):
                out = await Tdox.auto_pivot(
                    None, [hit], FakeStream(), target="xvx1pvxv",
                    target_type="username")
        finally:
            Tdox.CFG = old_cfg
        self.assertEqual(calls, [])
        self.assertNotIn("discord-guild", [item.source for item in out])
