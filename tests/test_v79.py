"""Checks for v79: Discord history, old-name pivots and the clean start menu."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402

UID = "1492227287096234117"


class FakeStream:
    def __init__(self):
        self.hits = []
        self.silent = False
        self.phase = ""

    async def emit(self, hit):
        self.hits.append(hit)

    def note(self, *args, **kwargs):
        pass


class DiscordHistoryTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_parses_previous_usernames_and_display_names(self):
        payload = {
            "success": True,
            "history": [
                {"username": "old.hdl", "changed_at": "2026-05-01T10:00:00Z",
                 "last_seen": "2026-06-01T10:00:00Z", "current": False},
                {"username": "xvx1pvxv", "changed_at": "2026-07-01T10:00:00Z",
                 "last_seen": "2026-12-18T00:00:00Z", "current": True},
                {"username": "gone", "current": False},
            ],
            "display_name_history": [
                {"username": "Old Display",
                 "changed_at": "2026-05-02T00:00:00Z", "current": False},
                {"username": "V1P", "current": True},
            ],
        }
        calls = []

        async def fake_json(session, url, **kwargs):
            calls.append((url, kwargs))
            return payload

        stream = FakeStream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.discord_username_history(
                None, UID, stream, current="xvx1pvxv")
        self.assertEqual(calls[0][0],
                         "https://api.vaultcord.com/webhooks/username-history/"
                         + UID)
        self.assertEqual([hit.title for hit in hits],
                         ["old.hdl", "gone", "Old Display"])
        self.assertEqual(stream.hits, hits)
        self.assertTrue(all(hit.source == "discord-history" for hit in hits))
        self.assertTrue(all(hit.scope == "target" for hit in hits))
        old = hits[0]
        self.assertEqual(old.extra["username"], "old.hdl")
        self.assertEqual(old.extra["history_type"], "username")
        self.assertEqual(old.extra["discord_id"], UID)
        self.assertIn("previous discord username", old.detail)
        self.assertIn("changed=2026-05-01", old.detail)
        display = hits[2]
        self.assertEqual(display.extra["history_type"], "display_name")
        self.assertEqual(display.extra["display_name"], "Old Display")
        self.assertEqual(display.confidence, 82)

    async def test_empty_or_failed_history_emits_nothing(self):
        payloads = ({}, None, {"success": False},
                    {"success": True, "history": [],
                     "display_name_history": []})
        for payload in payloads:
            async def fake_json(session, url, **kwargs):
                return payload

            with mock.patch.object(Tdox, "_json_page", new=fake_json):
                hits = await Tdox.discord_username_history(
                    None, UID, FakeStream())
            self.assertEqual(hits, [], payload)

    async def test_offline_and_bad_ids_skip_the_request(self):
        Tdox.CFG = Tdox.Config(quiet=True, offline=True)
        with mock.patch.object(Tdox, "_json_page",
                               side_effect=AssertionError("no network")):
            self.assertEqual(await Tdox.discord_username_history(
                None, UID, FakeStream()), [])
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        with mock.patch.object(Tdox, "_json_page",
                               side_effect=AssertionError("no network")):
            self.assertEqual(await Tdox.discord_username_history(
                None, "not-an-id", FakeStream()), [])


class DiscordHistoryHandleTests(unittest.TestCase):

    def test_history_usernames_are_added_for_pivots(self):
        hits = [
            Tdox.Hit("discord-lookup", "discord", "xvx1pvxv",
                     extra={"username": "xvx1pvxv"}),
            Tdox.Hit("discord-history", "identity", "elif_tuff13",
                     extra={"username": "elif_tuff13",
                            "history_type": "username"}),
            Tdox.Hit("discord-history", "identity", "Old Display",
                     extra={"display_name": "Old Display",
                            "history_type": "display_name"}),
        ]
        self.assertEqual(Tdox.discord_handles(hits),
                         ["xvx1pvxv", "elif_tuff13"])


class DiscordIdFullHistoryTests(unittest.IsolatedAsyncioTestCase):

    async def test_id_full_follows_public_history_names(self):
        old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        public_hit = Tdox.Hit("discord-lookup", "discord", "newname",
                              confidence=90,
                              extra={"username": "newname", "id": UID})
        history_hit = Tdox.Hit(
            "discord-history", "identity", "oldname", confidence=88,
            scope="target",
            extra={"username": "oldname", "history_type": "username",
                   "discord_id": UID})
        calls = []

        async def fake_profile(session, user_id, stream, state=None, **kw):
            return []

        async def fake_public(session, user_id, stream, scope="target"):
            return {"id": user_id, "username": "newname"}, [public_hit]

        async def fake_connections(session, user_id, stream):
            return [], []

        async def fake_history(session, user_id, stream, current=""):
            calls.append((user_id, current))
            return [history_hit]

        async def fake_risk(*args, **kwargs):
            return []

        try:
            with mock.patch.object(Tdox, "discord_profile_full",
                                   new=fake_profile), \
                    mock.patch.object(Tdox, "discord_public_lookup",
                                      new=fake_public), \
                    mock.patch.object(Tdox, "discord_public_connections",
                                      new=fake_connections), \
                    mock.patch.object(Tdox, "discord_username_history",
                                      new=fake_history), \
                    mock.patch.object(Tdox, "discord_risk_pass",
                                      new=fake_risk):
                hits = await Tdox.discord_id_full(None, UID, FakeStream())
        finally:
            Tdox.CFG = old_cfg
        self.assertEqual(calls, [(UID, "newname")])
        self.assertEqual([hit.title for hit in hits], ["newname", "oldname"])
        self.assertEqual(Tdox.discord_handles(hits),
                         ["newname", "oldname"])

    async def test_history_survives_missing_public_profile(self):
        old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        history_hit = Tdox.Hit(
            "discord-history", "identity", "oldname", confidence=88,
            scope="target",
            extra={"username": "oldname", "history_type": "username",
                   "discord_id": UID})

        async def empty_profile(session, user_id, stream, state=None, **kw):
            return []

        async def empty_public(session, user_id, stream, scope="target"):
            return {}, []

        async def empty_connections(session, user_id, stream):
            return [], []

        async def fake_history(session, user_id, stream, current=""):
            return [history_hit]

        async def fake_risk(*args, **kwargs):
            return []

        try:
            with mock.patch.object(Tdox, "discord_profile_full",
                                   new=empty_profile), \
                    mock.patch.object(Tdox, "discord_public_lookup",
                                      new=empty_public), \
                    mock.patch.object(Tdox, "discord_public_connections",
                                      new=empty_connections), \
                    mock.patch.object(Tdox, "discord_username_history",
                                      new=fake_history), \
                    mock.patch.object(Tdox, "discord_risk_pass",
                                      new=fake_risk):
                hits = await Tdox.discord_id_full(None, UID, FakeStream())
        finally:
            Tdox.CFG = old_cfg
        self.assertEqual(hits, [history_hit])


class MenuLayoutTests(unittest.TestCase):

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

    def test_start_menu_is_clean_and_new_is_first(self):
        with mock.patch.object(Tdox, "discord_token_source",
                               return_value=""), \
                mock.patch.object(Tdox, "_ask", return_value="q"):
            _, out, _ = self._capture(Tdox.menu, self.conn)
        self.assertIn("1  new investigation", out)
        self.assertLess(out.index("1  new investigation"),
                        out.index("2  batch from file"))
        for text in ("f  facebook", "i  instagram", "s  snapchat",
                     "x  x / twitter", "tg telegram", "e  email / gmail",
                     "p  phone", "l  ip / location"):
            self.assertNotIn(text, out)
        self.assertIn("6  site health", out)
        self.assertIn("9  settings", out)

    def test_new_investigation_offers_direct_socials(self):
        table = {"11": "facebook", "12": "instagram", "13": "snapchat",
                 "14": "twitter", "15": "telegram"}
        for choice, platform in table.items():
            with self.subTest(choice=choice), \
                    mock.patch.object(Tdox, "_screen"), \
                    mock.patch.object(Tdox, "_direct_social") as direct, \
                    mock.patch.object(Tdox, "_ask", return_value=choice):
                self._capture(Tdox._new_investigation, self.conn)
            direct.assert_called_once_with(self.conn, platform)

    def test_hidden_direct_shortcut_still_dispatches(self):
        with mock.patch.object(Tdox, "_direct_social") as direct, \
                mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["x", "q"]):
            self._capture(Tdox.menu, self.conn)
        direct.assert_called_once_with(self.conn, "twitter")


if __name__ == "__main__":
    unittest.main()
