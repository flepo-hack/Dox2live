"""Checks for v38: new target types, toolbox and the installer."""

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


class ConfigCase(unittest.TestCase):
    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)

    def tearDown(self):
        Tdox.CFG = self.old_cfg


class TargetTypeTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(Tdox.VERSION, "44.0")

    def test_url_detected(self):
        self.assertEqual(Tdox.detect_target_type("https://example.com/a"),
                         "url")
        self.assertEqual(Tdox.detect_target_type("http://example.com"),
                         "url")

    def test_wallet_detected(self):
        eth = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
        btc = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        self.assertEqual(Tdox.detect_target_type(eth), "wallet")
        self.assertEqual(Tdox.detect_target_type(btc), "wallet")

    def test_phone_needs_plus(self):
        self.assertEqual(Tdox.detect_target_type("+14155550100"), "phone")
        self.assertEqual(Tdox.detect_target_type("14155550100"), "username")

    def test_existing_types_still_work(self):
        self.assertEqual(Tdox.detect_target_type("123456789012345678"),
                         "discord_id")
        self.assertEqual(Tdox.detect_target_type("me@example.com"), "email")
        self.assertEqual(Tdox.detect_target_type("8.8.8.8"), "ip")
        self.assertEqual(Tdox.detect_target_type("example.com"), "domain")
        self.assertEqual(Tdox.detect_target_type("octocat"), "username")

    def test_validate_new_types(self):
        self.assertEqual(
            Tdox.validate_target("+1 (415) 555-0100", "phone"),
            "+14155550100")
        self.assertEqual(
            Tdox.validate_target(
                "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "wallet"),
            "0x742d35Cc6634C0532925a3b844Bc454e4438f44e")
        self.assertEqual(
            Tdox.validate_target("https://example.com/x", "url"),
            "https://example.com/x")

    def test_validate_rejects_bad_values(self):
        for value, kind in (("abc", "wallet"), ("ftp://x", "url"),
                            ("nope", "url")):
            with self.assertRaises(ValueError):
                Tdox.validate_target(value, kind)


class PhoneTests(unittest.TestCase):
    @unittest.skipUnless(Tdox.phonenumbers is not None,
                         "phonenumbers is not installed")
    def test_parse_with_country_code(self):
        info = Tdox.normalize_phone("+14155550100")
        self.assertTrue(info["e164"].startswith("+1"))
        self.assertTrue(info["valid"])
        self.assertEqual(info["country"], "US")

    def test_local_number_uses_region(self):
        info = Tdox.normalize_phone("4155550100", region="US")
        self.assertIn("415", info["e164"])
        self.assertTrue(info["valid"])

    def test_garbage_is_invalid(self):
        info = Tdox.normalize_phone("+1")
        self.assertFalse(info["valid"])

    def test_short_number_is_invalid(self):
        self.assertFalse(Tdox.normalize_phone("+123").get("valid"))


class ToolkitTests(unittest.TestCase):
    def test_registry_is_sane(self):
        self.assertGreaterEqual(len(Tdox.TOOLKIT), 30)
        allowed = {"username", "email", "discord_id", "phone", "ip",
                   "domain", "wallet", "url", "steam", "roblox", "name"}
        for name, spec in Tdox.TOOLKIT.items():
            self.assertEqual(name, name.lower())
            self.assertTrue(callable(spec["func"]), name)
            self.assertTrue(spec["kinds"], name)
            self.assertTrue(set(spec["kinds"]) <= allowed, name)
            self.assertTrue(spec["help"], name)

    def test_core_tools_present(self):
        for name in ("github", "npm", "dns", "rdap", "phone", "wallet",
                     "url", "ptr", "emailrep", "telegram", "dockerhub"):
            self.assertIn(name, Tdox.TOOLKIT)

    def test_list_tools_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tools.json"
            Tdox.CFG = Tdox.Config(list_tools=True, json_out=str(path),
                                   quiet=True, cache_ttl=0)
            self.assertEqual(Tdox.list_tools_command(), 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(data), 30)
            names = {row["name"] for row in data}
            self.assertIn("wallet", names)

    def test_unknown_tool(self):
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        self.assertEqual(Tdox.run_tool("nope", "alice", "username"), 2)

    def test_wrong_kind_is_refused(self):
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        self.assertEqual(Tdox.run_tool("github", "8.8.8.8", "ip"), 2)

    def test_tool_flag(self):
        cfg = Tdox.parse_args(["alice", "--tool", "github",
                               "--config", "/nonexistent.json"])
        self.assertEqual(cfg.tool, "github")
        cfg = Tdox.parse_args(["--list-tools",
                               "--config", "/nonexistent.json"])
        self.assertTrue(cfg.list_tools)

    def test_phone_region_flag(self):
        cfg = Tdox.parse_args(["alice", "--phone-region", "gb",
                               "--config", "/nonexistent.json"])
        self.assertEqual(cfg.phone_region, "GB")
        with self.assertRaises(SystemExit):
            Tdox.parse_args(["alice", "--phone-region", "GBR",
                             "--config", "/nonexistent.json"])

    def test_new_type_choice(self):
        cfg = Tdox.parse_args(["https://example.com", "--type", "url",
                               "--config", "/nonexistent.json"])
        self.assertEqual(cfg.target_type, "url")


class MenuToolboxTests(ConfigCase):
    def test_toolbox_runs_selected_tool(self):
        calls = []
        answers = iter(["github", "octocat", ""])

        def fake_ask(prompt=""):
            return next(answers, "")

        def fake_run(name, target, kind):
            calls.append((name, target, kind))
            return 0

        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_pause"), \
                mock.patch("builtins.print"), \
                mock.patch.object(Tdox, "_ask", side_effect=fake_ask), \
                mock.patch.object(Tdox, "run_tool", side_effect=fake_run):
            Tdox._toolbox()
        self.assertEqual(calls, [("github", "octocat", "username")])

    def test_toolbox_back_with_empty_name(self):
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch("builtins.print"), \
                mock.patch.object(Tdox, "_ask", return_value=""):
            Tdox._toolbox()


class InstallerTests(unittest.TestCase):
    def test_installer_exists(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("pkg install", text)
        self.assertIn("git clone", text)
        self.assertIn("--uninstall", text)
        self.assertIn("requirements.txt", text)


if __name__ == "__main__":
    unittest.main()
