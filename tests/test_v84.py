"""Checks for v84: API key config, keyed HIBP exposure and urlscan key."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import Tdox


class FakeStream:
    def __init__(self):
        self.hits = []

    async def emit(self, hit):
        self.hits.append(hit)


class KeyConfigTests(unittest.TestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_config_json_loads_all_api_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({
                "github_token": "gh-tok", "hibp_api_key": "hibp-tok",
                "urlscan_api_key": "url-tok",
                "emailrep_api_key": "er-tok",
                "steam_api_key": "steam-tok", "riot_api_key": "riot-tok",
            }), encoding="utf-8")
            with mock.patch.dict(os.environ,
                                 {"TDOX_CONFIG": str(path)}, clear=True):
                cfg = Tdox.parse_args([])
        self.assertEqual(cfg.github_token, "gh-tok")
        self.assertEqual(cfg.hibp_api_key, "hibp-tok")
        self.assertEqual(cfg.urlscan_api_key, "url-tok")
        self.assertEqual(cfg.emailrep_api_key, "er-tok")
        self.assertEqual(cfg.steam_api_key, "steam-tok")
        self.assertEqual(cfg.riot_api_key, "riot-tok")
        self.assertIsNone(Tdox._defaults()["hibp_api_key"])

    def test_env_key_beats_config_key(self):
        Tdox.CFG = Tdox.Config(quiet=True, hibp_api_key="cfg-key")
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "env-key"}):
            self.assertEqual(Tdox.api_key("hibp"), "env-key")
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "  "}):
            self.assertEqual(Tdox.api_key("hibp"), "cfg-key")

    def test_config_keys_are_used_when_env_is_missing(self):
        Tdox.CFG = Tdox.Config(quiet=True, github_token="cfg-gh",
                               urlscan_api_key="cfg-url",
                               emailrep_api_key="cfg-er",
                               steam_api_key="cfg-steam",
                               riot_api_key="cfg-riot")
        clean = {key: value for key, value in os.environ.items()
                 if key not in ("GITHUB_TOKEN", "URLSCAN_API_KEY",
                                "EMAILREP_API_KEY", "STEAM_API_KEY",
                                "RIOT_API_KEY")}
        with mock.patch.dict(os.environ, clean, clear=True):
            self.assertEqual(Tdox.api_key("github"), "cfg-gh")
            self.assertEqual(Tdox.api_key("urlscan"), "cfg-url")
            self.assertEqual(Tdox.api_key("emailrep"), "cfg-er")
            self.assertEqual(Tdox.api_key("steam"), "cfg-steam")
            self.assertEqual(Tdox.api_key("riot"), "cfg-riot")
            self.assertEqual(Tdox.api_key("nope"), "")

    def test_null_values_are_not_used_as_keys(self):
        Tdox.CFG = Tdox.Config(quiet=True, hibp_api_key="None")
        self.assertEqual(Tdox.api_key("hibp"), "")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({"top": 3,
                                        "hibp_api_key": None}),
                            encoding="utf-8")
            with mock.patch.dict(os.environ,
                                 {"TDOX_CONFIG": str(path)}, clear=True):
                cfg = Tdox.parse_args([])
        self.assertEqual(cfg.top, 3)
        self.assertIsNone(cfg.hibp_api_key)

    def test_config_dataclass_matches_defaults(self):
        fields = set(Tdox.Config.__dataclass_fields__) - {"target"}
        self.assertEqual(set(Tdox._defaults()), fields)
        for name in ("github_token", "hibp_api_key", "urlscan_api_key",
                     "emailrep_api_key", "steam_api_key", "riot_api_key"):
            self.assertIn(name, Tdox._CONFIG_FIELDS)
            self.assertIsNone(getattr(Tdox.Config(), name))


class KeyedLookupTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0,
                               hibp_api_key="cfg-hibp",
                               github_token="cfg-gh",
                               urlscan_api_key="cfg-url",
                               emailrep_api_key="cfg-er")
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for name in ("HIBP_API_KEY", "GITHUB_TOKEN", "URLSCAN_API_KEY",
                     "EMAILREP_API_KEY"):
            os.environ.pop(name, None)

    def tearDown(self):
        self.env.stop()
        Tdox.CFG = self.old_cfg

    async def test_hibp_check_uses_config_key(self):
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["headers"] = kwargs.get("headers")
            return Tdox.Page(200, json.dumps([{
                "Name": "Adobe", "BreachDate": "2013-10-04",
                "DataClasses": ["Email addresses"], "Domain": "adobe.com",
                "PwnCount": 100}]), url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.hibp_check(None, "a@b.co", FakeStream())
        self.assertEqual(seen["headers"]["hibp-api-key"], "cfg-hibp")
        self.assertEqual([hit.kind for hit in hits], ["exposure", "breach"])

    async def test_github_full_uses_config_token(self):
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["headers"] = kwargs.get("headers")
            return Tdox.Page(200, json.dumps({
                "login": "alice", "name": "Alice"}), url,
                "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.github_full(None, "alice", FakeStream())
        self.assertEqual(seen["headers"]["Authorization"], "Bearer cfg-gh")
        self.assertTrue(hits)

    async def test_emailrep_uses_config_key(self):
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["headers"] = kwargs.get("headers")
            return Tdox.Page(200, json.dumps({
                "reputation": "high", "suspicious": False,
                "details": {"profiles": ["github"],
                            "data_breach": True}}), url,
                "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.emailrep_check(None, "a@b.co", FakeStream())
        self.assertEqual(seen["headers"]["Key"], "cfg-er")
        self.assertTrue(hits)

    async def test_urlscan_sends_key_only_when_set(self):
        seen = []

        async def fake_fetch(session, method, url, **kwargs):
            seen.append(kwargs.get("headers") or {})
            return Tdox.Page(200, json.dumps({"results": []}), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            await Tdox.urlscan_domain(None, "example.com", FakeStream())
            Tdox.CFG = Tdox.Config(quiet=True, urlscan_api_key=None)
            await Tdox.urlscan_domain(None, "example.com", FakeStream())
        self.assertEqual(seen[0].get("API-Key"), "cfg-url")
        self.assertNotIn("API-Key", seen[1])

    async def test_hibp_stealer_domains_returns_domains_only(self):
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["url"] = url
            seen["headers"] = kwargs.get("headers")
            return Tdox.Page(200, json.dumps(
                ["github.com", "netflix.com", 42, "github.com", ""]),
                url, "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.hibp_stealer_domains(
                None, "a@b.co", FakeStream())
        self.assertEqual(
            seen["url"],
            "https://haveibeenpwned.com/api/v3/stealerlogsbyemail/"
            "a%40b.co")
        self.assertEqual(seen["headers"]["hibp-api-key"], "cfg-hibp")
        self.assertEqual([hit.kind for hit in hits],
                         ["exposure", "infostealer", "infostealer"])
        self.assertEqual([hit.title for hit in hits[1:]],
                         ["github.com", "netflix.com"])
        self.assertEqual(hits[0].extra["stealer_sites"], 2)
        for hit in hits:
            self.assertNotIn("password", json.dumps(hit.extra).lower())

    async def test_hibp_stealer_domains_without_key_or_on_404(self):
        async def boom(*args, **kwargs):
            raise AssertionError("no request expected")

        Tdox.CFG = Tdox.Config(quiet=True)
        with mock.patch.object(Tdox, "fetch_page", side_effect=boom):
            self.assertEqual(await Tdox.hibp_stealer_domains(
                None, "a@b.co", FakeStream()), [])
        Tdox.CFG = Tdox.Config(quiet=True, hibp_api_key="k")

        async def fake_404(session, method, url, **kwargs):
            return Tdox.Page(404, "", url, "text/plain")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_404):
            self.assertEqual(await Tdox.hibp_stealer_domains(
                None, "a@b.co", FakeStream()), [])

    async def test_hibp_pastes_lists_sources_and_dates(self):
        payload = [
            {"Source": "Pastebin", "Id": "abc", "Title": "dump",
             "Date": "2023-05-01T10:00:00Z", "EmailCount": 5},
            {"Source": "Pastebin", "Id": "def", "Date": None,
             "EmailCount": 1},
            {"Source": "", "Id": "bad"},
        ]
        seen = {}

        async def fake_fetch(session, method, url, **kwargs):
            seen["url"] = url
            seen["headers"] = kwargs.get("headers")
            return Tdox.Page(200, json.dumps(payload), url,
                             "application/json")

        with mock.patch.object(Tdox, "fetch_page", side_effect=fake_fetch):
            hits = await Tdox.hibp_pastes(None, "a@b.co", FakeStream())
        self.assertEqual(seen["url"],
                         "https://haveibeenpwned.com/api/v3/pasteaccount/"
                         "a%40b.co")
        self.assertEqual(seen["headers"]["hibp-api-key"], "cfg-hibp")
        self.assertEqual([hit.kind for hit in hits],
                         ["exposure", "paste", "paste"])
        self.assertEqual(hits[0].extra["pastes"], 2)
        self.assertEqual(hits[1].title, "Pastebin")
        self.assertIn("paste date 2023-05-01", hits[1].detail)

    async def test_hibp_pastes_without_key_is_quiet(self):
        async def boom(*args, **kwargs):
            raise AssertionError("no request expected")

        Tdox.CFG = Tdox.Config(quiet=True)
        with mock.patch.object(Tdox, "fetch_page", side_effect=boom):
            self.assertEqual(await Tdox.hibp_pastes(
                None, "a@b.co", FakeStream()), [])

    async def test_hibp_full_runs_all_three_checks(self):
        names = ("hibp_check", "hibp_pastes", "hibp_stealer_domains")
        patches = [mock.patch.object(
            Tdox, name, new=mock.AsyncMock(
                return_value=[Tdox.Hit("hibp", "exposure", name)]))
            for name in names]
        for patch in patches:
            patch.start()
        try:
            hits = await Tdox.hibp_full(None, "a@b.co", FakeStream())
        finally:
            for patch in patches:
                patch.stop()
        self.assertEqual([hit.title for hit in hits], list(names))
        self.assertTrue(callable(Tdox.TOOLKIT["hibp"]["func"]))

    async def test_leaks_pass_email_runs_keyed_hibp_checks(self):
        names = ("xposedornot", "leakcheck", "hudson_rock", "hibp_check",
                 "hibp_pastes", "hibp_stealer_domains")
        mocks = {name: mock.AsyncMock(return_value=[]) for name in names}
        patches = [mock.patch.object(Tdox, name, new=fn)
                   for name, fn in mocks.items()]
        for patch in patches:
            patch.start()
        try:
            await Tdox.leaks_pass(None, "a@b.co", FakeStream())
        finally:
            for patch in patches:
                patch.stop()
        for name, fn in mocks.items():
            fn.assert_awaited_once()

    def test_exposure_summary_counts_pastes(self):
        case = Tdox.Case(case_id="c1", target="a@b.co",
                         target_type="email", created="2026-01-01")
        case.hits = [
            Tdox.Hit("hibp-paste", "exposure", "2 paste(s)",
                     extra={"pastes": 2, "fields": ["paste"]}),
            Tdox.Hit("hibp-paste", "paste", "Pastebin"),
            Tdox.Hit("hibp-paste", "paste", "Ghostbin"),
        ]
        exposure = Tdox.exposure_summary(case)
        self.assertTrue(exposure["found"])
        self.assertEqual(exposure["pastes"], 2)
        self.assertEqual(exposure["breaches"], 0)


if __name__ == "__main__":
    unittest.main()
