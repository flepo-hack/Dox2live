"""Source paths, target tiers and stricter identity values."""

import inspect
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import Tdox

STEAM_ID = "76561197972495328"


def card(target, target_type, *hits):
    case = Tdox.Case(case_id="t", target=target, target_type=target_type,
                     created="")
    case.hits = list(hits)
    return case, Tdox.build_identity(case)


class SourcePathTests(unittest.TestCase):

    def test_each_value_has_its_chain_and_source(self):
        case, dossier = card(
            STEAM_ID, "steam",
            Tdox.Hit("steam-pivot", "profile:gaming", "FireSlash",
                     confidence=92,
                     url=f"https://steamcommunity.com/profiles/{STEAM_ID}",
                     extra={"name": "Samuel Pitko", "location": "Estonia",
                            "emails": ["samuel@proton.me"]},
                     via=f"discord_id 123 → steam {STEAM_ID}",
                     scope="linked"))
        for key in ("names", "locations", "emails"):
            row = dossier[key][0]
            self.assertEqual(row["tier"], "linked")
            self.assertEqual(
                row["evidence"][0]["path"],
                f"discord_id 123 → steam {STEAM_ID} → steam-pivot")
            self.assertIn("steamcommunity.com", row["evidence"][0]["url"])
        buf = io.StringIO()
        case.dossier = dossier
        with redirect_stdout(buf):
            Tdox.render_dossier(case)
        text = buf.getvalue()
        self.assertIn("↳", text)
        self.assertIn("→ steam-pivot", text)
        self.assertIn("[linked · steam-pivot]", text)
        self.assertIn("summary", text)

    def test_chain_is_prefixed_with_the_target(self):
        _, dossier = card(
            "bob", "username",
            Tdox.Hit("github", "enriched", "bob", confidence=95,
                     extra={"name": "Bob Builder"},
                     via="email bob@site.dev"))
        row = dossier["names"][0]
        self.assertEqual(row["evidence"][0]["path"],
                         "username bob → email bob@site.dev → github")
        self.assertEqual(row["tier"], "linked")

    def test_target_ranks_above_a_same_handle_profile(self):
        case, dossier = card(
            STEAM_ID, "steam",
            Tdox.Hit("steam-pivot", "profile:gaming", "FireSlash",
                     confidence=92,
                     extra={"name": "Samuel Pitko", "location": "Estonia",
                            "emails": ["samuel@proton.me"]},
                     via=f"steam {STEAM_ID}", scope="target"),
            Tdox.Hit("github", "profile:code", "fireslash", confidence=88,
                     extra={"name": "Wrong Person"},
                     via="username fireslash", scope="handle"))
        self.assertEqual(dossier["names"][0]["value"], "Samuel Pitko")
        self.assertEqual(dossier["names"][0]["tier"], "target")
        other = next(row for row in dossier["names"]
                     if row["value"] == "Wrong Person")
        self.assertEqual(other["tier"], "handle")
        self.assertFalse(other["own"])
        self.assertTrue(dossier["summary"].startswith("Samuel Pitko"))
        self.assertNotIn("Wrong Person", dossier["summary"])
        self.assertIn("same-handle value", dossier["verdict"])

    def test_username_target_marks_own_value_as_target(self):
        case, dossier = card(
            "matti", "username",
            Tdox.Hit("github", "enriched", "matti", confidence=95,
                     extra={"name": "Matti Meikalainen", "location": "Helsinki"},
                     url="https://github.com/matti"))
        row = dossier["names"][0]
        self.assertEqual(row["tier"], "handle")
        case.dossier = dossier
        buf = io.StringIO()
        with redirect_stdout(buf):
            Tdox.render_dossier(case)
        self.assertIn("Helsinki", buf.getvalue())


class ValidationTests(unittest.TestCase):

    def test_handle_like_names_are_kept_for_scoring(self):
        self.assertEqual(Tdox._identity_name("spitko"), "spitko")
        self.assertEqual(Tdox._identity_name("user_123"), "user_123")
        self.assertEqual(Tdox._identity_name("John 2"), "John 2")
        self.assertEqual(Tdox._identity_name("larppaanchessia1234"),
                         "larppaanchessia1234")
        self.assertEqual(Tdox._identity_name("github"), "")
        self.assertEqual(Tdox._identity_name("a"), "")
        self.assertEqual(Tdox._identity_name("bad|name"), "")
        self.assertEqual(Tdox._identity_name("Samuel Pitko"), "Samuel Pitko")
        self.assertEqual(Tdox._identity_name("Roblox"), "Roblox")

    def test_similar_handle_with_other_digit_tail(self):
        score = Tdox._handle_similarity("larppaanchessia124",
                                        "larppaanchessia1234")
        self.assertGreaterEqual(score, 0.80)
        self.assertLess(score, 1.0)
        self.assertEqual(Tdox._handle_similarity("larppaanchessia124",
                                                 "larppaanchessia124"), 1.0)

    def test_similar_handle_is_an_80_percent_match(self):
        case = Tdox.Case(case_id="t", target="larppaanchessia124",
                         target_type="username", created="")
        case.hits = [Tdox.Hit(
            "telegram", "profile", "Telegram", confidence=88,
            extra={"name": "larppaanchessia1234",
                   "username": "larppaanchessia1234"})]
        card = Tdox.build_identity(case)
        row = card["names"][0]
        self.assertEqual(row["value"], "larppaanchessia1234")
        self.assertTrue(row["similar_handle"])
        self.assertGreaterEqual(row["confidence"], 80)
        self.assertGreaterEqual(row["handle_similarity"], 0.80)
        self.assertIn("similar-handle", card["verdict"])
        self.assertTrue(card["summary"].startswith("larppaanchessia1234"))
        case.dossier = card
        buf = io.StringIO()
        with redirect_stdout(buf):
            Tdox.render_dossier(case)
        text = buf.getvalue()
        self.assertIn("[similar handle · telegram]", text)
        self.assertIn("handle match=", text)

    def test_unrelated_handle_like_name_stays_a_weak_lead(self):
        case = Tdox.Case(case_id="t", target="larppaanchessia124",
                         target_type="username", created="")
        case.hits = [Tdox.Hit(
            "tinysite", "profile", "randomguy999", confidence=80,
            extra={"name": "randomguy999"})]
        card = Tdox.build_identity(case)
        row = card["names"][0]
        self.assertEqual(row["value"], "randomguy999")
        self.assertFalse(row.get("similar_handle"))
        self.assertLess(row["confidence"], 70)
        self.assertIn("same handle only, not proof", card["verdict"])

    def test_junk_locations_are_rejected(self):
        self.assertEqual(Tdox._identity_location("worldwide"), "")
        self.assertEqual(Tdox._identity_location("https://x.test/a"), "")
        self.assertEqual(
            Tdox._identity_location("one two three four five six"), "")
        self.assertEqual(Tdox._identity_location("Tampere, Finland"),
                         "Tampere, Finland")

    def test_bad_and_role_emails_are_dropped(self):
        hit = Tdox.Hit("x", "y", "t", extra={"emails": [
            "bad@@x.dev", "logo@2x.png", "Abuse+spam@site.dev",
            "abuse@cloudflare.com", "jane@example.dev", "a@b.co"]})
        self.assertEqual(Tdox._identity_emails(hit),
                         ["jane@example.dev", "a@b.co"])

    def test_avatar_and_tracking_links_are_dropped(self):
        hit = Tdox.Hit("x", "y", "t", extra={"links": [
            "https://cdn.example.com/a/avatar.png",
            "https://community.fastly.steamstatic.com/economy/emoticon/x3",
            "https://steamcommunity.com/tradeoffer/new/?partner=1&token=x",
            "https://site.dev/me?utm_source=x",
            "https://site.dev/about"]})
        self.assertEqual(Tdox._identity_links(hit),
                         ["https://site.dev/about"])

    def test_url_only_and_cookie_bios_are_dropped(self):
        self.assertEqual(Tdox._identity_bio(Tdox.Hit(
            "x", "y", "t", extra={"bio": "https://only.example"})), "")
        self.assertEqual(Tdox._identity_bio(Tdox.Hit(
            "x", "y", "t",
            extra={"bio": "We use cookies to improve your experience."})), "")
        self.assertEqual(Tdox._identity_bio(Tdox.Hit(
            "x", "y", "t",
            extra={"bio": "Listen to FireSlash | SoundCloud is an audio "
                           "platform that lets you listen to what you love."})),
            "")
        self.assertEqual(len(Tdox._identity_links(Tdox.Hit(
            "x", "y", "t",
            extra={"links": [
                "https://steamcommunity.com/tradeoffer/new/?partner=1"]}))),
            0)


class SummaryTests(unittest.TestCase):

    def test_weak_names_are_labelled_as_same_handle_leads(self):
        _, dossier = card(
            "ghost", "username",
            Tdox.Hit("tinysite", "profile", "ghost", confidence=80,
                     extra={"name": "Ghostly Person",
                            "location": "Somewhere", "email": "g@x.dev"}))
        self.assertEqual(dossier["names"][0]["tier"], "handle")
        self.assertLess(dossier["names"][0]["confidence"], 70)
        self.assertTrue(dossier["summary"].startswith("same handle, not proof:"))
        self.assertIn("same handle only, not proof", dossier["verdict"])
        self.assertGreaterEqual(dossier["lead_count"], 1)

    def test_conflicting_strong_names_are_reported(self):
        _, dossier = card(
            "alice", "username",
            Tdox.Hit("github", "profile", "alice", confidence=95,
                     extra={"name": "Alice One"}),
            Tdox.Hit("keybase", "proof", "alice", confidence=95,
                     extra={"full_name": "Alice Two"}),
            Tdox.Hit("gitlab", "profile", "alice", confidence=95,
                     extra={"name": "Alice Three"}))
        self.assertLessEqual(dossier["confidence"], 80)
        self.assertTrue(dossier["conflicts"])
        self.assertIn("different strong names", dossier["verdict"])


class TracePathTests(unittest.IsolatedAsyncioTestCase):

    async def test_trace_marks_linked_values_with_full_chain(self):
        async def fake_node(session, kind, value, stream, limiter=None,
                            deep=False):
            if kind == "username":
                return [Tdox.Hit("github", "enriched", "alice",
                                 confidence=95,
                                 extra={"name": "Alice Handle",
                                        "email": "alice@x.dev",
                                        "username": "alice"})]
            if kind == "email":
                return [Tdox.Hit("gravatar", "enriched", "Alice Liddell",
                                 confidence=90,
                                 extra={"name": "Alice Liddell",
                                        "location": "Oslo"})]
            return []

        old = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, deep=False, concurrency=1)
        try:
            with mock.patch.object(Tdox, "trace_node", side_effect=fake_node):
                hits, steps = await Tdox.trace_chain(
                    None, "alice", "username", Tdox.Stream(), depth=2)
        finally:
            Tdox.CFG = old
        self.assertEqual([step["kind"] for step in steps][:2],
                         ["username", "email"])
        email_hit = next(hit for hit in hits if hit.source == "gravatar")
        self.assertEqual(email_hit.via, "username alice → email alice@x.dev")
        self.assertEqual(email_hit.scope, "linked")
        case = Tdox.Case(case_id="t", target="alice", target_type="username",
                         created="", hits=hits)
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["names"][0]["value"], "Alice Liddell")
        self.assertEqual(dossier["names"][0]["tier"], "linked")
        self.assertEqual(dossier["names"][0]["evidence"][0]["path"],
                         "username alice → email alice@x.dev → gravatar")
        handle_row = next(row for row in dossier["names"]
                          if row["value"] == "Alice Handle")
        self.assertEqual(handle_row["tier"], "handle")
        self.assertEqual(handle_row["evidence"][0]["path"],
                         "username alice → github")


class NewSourceTests(unittest.IsolatedAsyncioTestCase):

    async def test_gravatar_v3_fields_and_verified_accounts_merge(self):
        legacy = json.dumps({"entry": [{
            "displayName": "Matti M", "currentLocation": "Helsinki",
            "urls": [{"value": "https://matti.example"}]}]})
        v3 = json.dumps({
            "display_name": "Matti Meikalainen",
            "location": "Helsinki, Finland", "description": "dev",
            "job_title": "Engineer", "company": "Acme",
            "verified_accounts": [{"service_label": "GitHub",
                                   "url": "https://github.com/matti",
                                   "username": "matti"}],
            "links": [{"url": "https://matti.example/blog"}]})

        async def fake_fetch(session, method, url, **kwargs):
            body = v3 if "api.gravatar.com" in url else legacy
            return Tdox.Page(200, body, url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.gravatar_check(None, "matti@example.dev",
                                             Tdox.Stream())
        extra = hits[0].extra
        self.assertEqual(extra["name"], "Matti M")
        self.assertIn("https://github.com/matti", extra["urls"])
        self.assertIn("https://matti.example/blog", extra["urls"])
        self.assertEqual(extra["job_title"], "Engineer")
        self.assertTrue(any(row["site"] == "GitHub"
                            for row in extra["accounts"]))

    async def test_huggingface_socials_become_links(self):
        async def fake_json(session, url, **kwargs):
            if url.endswith("/socials"):
                return {"socialHandles": {"github": "matti",
                                          "twitter": "matti_dev",
                                          "linkedin": "matti-x"}}
            return {"user": "matti", "fullname": "Matti Meikalainen",
                    "numModels": 2, "numDatasets": 0, "numSpaces": 1,
                    "numFollowers": 5, "createdAt": "2024-01-01",
                    "avatarUrl": "", "orgs": []}

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.huggingface_full(None, "matti", Tdox.Stream())
        links = hits[0].extra["links"]
        self.assertIn("https://github.com/matti", links)
        self.assertIn("https://x.com/matti_dev", links)
        self.assertIn("https://www.linkedin.com/in/matti-x", links)
        self.assertIn("socials=", hits[0].detail)

    async def test_npm_maintainer_email_is_collected(self):
        async def fake_json(session, url, **kwargs):
            return {"objects": [{"package": {
                "name": "left-pad",
                "maintainers": [
                    {"username": "matti", "email": "matti@example.dev"},
                    {"username": "other", "email": "other@example.dev"}]}}]}

        with mock.patch.object(Tdox, "_json_page", side_effect=fake_json):
            hits = await Tdox.npm_full(None, "matti", Tdox.Stream())
        self.assertEqual(hits[0].extra["emails"], ["matti@example.dev"])
        self.assertIn("email=matti@example.dev", hits[0].detail)

    def test_roblox_history_parser(self):
        rows = Tdox.parse_roblox_history({"data": [
            {"name": "OldMatti"}, {"name": "bad name"}, {"name": "OldMatti"}]})
        self.assertEqual(rows, ["OldMatti"])

    async def test_roblox_lookup_emits_history_hit(self):
        async def fake_fetch(session, method, url, **kwargs):
            if "username-history" in url:
                return Tdox.Page(
                    200, json.dumps({"data": [{"name": "OldMatti"}]}),
                    url, "application/json")
            if "groups.roblox.com" in url:
                return Tdox.Page(200, '{"data": []}', url,
                                 "application/json")
            return Tdox.Page(
                200, json.dumps({"name": "Matti", "displayName": "Matti",
                                 "description": "", "created": ""}),
                url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.roblox_lookup(None, "1", Tdox.Stream())
        history = next(hit for hit in hits if hit.source == "roblox-history")
        self.assertEqual(history.extra["usernames"], ["OldMatti"])

    def test_identity_pass_asks_the_new_sources(self):
        source = inspect.getsource(Tdox.identity_pass)
        for name in ("lichess_full", "npm_full", "pypi_full",
                     "roblox_username"):
            self.assertIn(name, source)


class PersistenceTests(unittest.TestCase):

    def test_via_and_scope_survive_the_case_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db, old_out = Tdox.CASE_DB, Tdox.OUTDIR
            Tdox.CASE_DB = Path(tmp) / "cases.db"
            Tdox.OUTDIR = Path(tmp)
            try:
                conn = Tdox.db_init()
                case = Tdox.Case("abc123", "alice", "username",
                                 "2026-01-01 00:00:00")
                case.hits = [Tdox.Hit("github", "profile", "alice",
                                      confidence=90,
                                      via="username alice", scope="handle")]
                Tdox.save_case(conn, case)
                loaded = Tdox.load_cases(conn)
                self.assertEqual(loaded[0].hits[0].via, "username alice")
                self.assertEqual(loaded[0].hits[0].scope, "handle")
                conn.close()
            finally:
                Tdox.CASE_DB, Tdox.OUTDIR = old_db, old_out


if __name__ == "__main__":
    unittest.main()
