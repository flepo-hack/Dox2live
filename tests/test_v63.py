"""Hard tests for the core helpers, CLI, config and token storage (v63)."""

import asyncio
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


class FakeKeyring:
    def __init__(self, data=None, fail=False):
        self.data = dict(data or {})
        self.fail = fail
        self.ops = []

    def get_password(self, service, username):
        self.ops.append(("get", service, username))
        if self.fail:
            raise RuntimeError("keyring locked")
        return self.data.get((service, username))

    def set_password(self, service, username, value):
        self.ops.append(("set", service, username))
        if self.fail:
            raise RuntimeError("keyring locked")
        self.data[(service, username)] = value

    def delete_password(self, service, username):
        self.ops.append(("delete", service, username))
        if self.fail:
            raise RuntimeError("keyring locked")
        if (service, username) not in self.data:
            raise KeyError("no password")
        del self.data[(service, username)]


class FailBackend:
    pass


class NullBackend:
    pass


class WorkingBackend:
    pass


class DummySession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class ParseArgsCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.missing = Path(self.tmp.name) / "missing.json"

    def parse_ok(self, argv, env=None):
        env = dict(env or {})
        env.setdefault("TDOX_CONFIG", str(self.missing))
        with mock.patch.dict(os.environ, env, clear=True):
            return Tdox.parse_args(argv)

    def parse_fail(self, argv, env=None):
        env = dict(env or {})
        env.setdefault("TDOX_CONFIG", str(self.missing))
        err = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
                contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                Tdox.parse_args(argv)
        self.assertEqual(ctx.exception.code, 2)
        return err.getvalue()


class ConfigDefaultsTests(ParseArgsCase):

    def test_defaults_match_config_dataclass_fields(self):
        fields = set(Tdox.Config.__dataclass_fields__) - {"target"}
        self.assertEqual(set(Tdox._defaults()), fields)
        defaults = Tdox.Config()
        for key, value in Tdox._defaults().items():
            self.assertEqual(getattr(defaults, key), value, key)
        for key, kind in Tdox._CONFIG_FIELDS.items():
            self.assertIn(key, fields, key)
            self.assertIn(kind, (int, float, bool, str, list), key)
        for key, kind in Tdox._ENV_FIELDS.values():
            self.assertIn(key, fields, key)
            self.assertIn(kind, (int, float, bool, str, list), key)

    def test_parse_args_defaults_with_missing_config(self):
        cfg = self.parse_ok([])
        self.assertIsNone(cfg.target)
        self.assertIsNone(cfg.target_type)
        self.assertEqual(cfg.top, 0)
        self.assertEqual(cfg.concurrency, 16)
        self.assertEqual(cfg.per_host, 4)
        self.assertEqual(cfg.rate, 4.0)
        self.assertEqual(cfg.timeout, 12.0)
        self.assertEqual(cfg.retries, 2)
        self.assertEqual(cfg.cache_ttl, 900.0)
        self.assertTrue(cfg.strict)
        self.assertEqual(cfg.depth, 2)
        self.assertEqual(cfg.keep_cases, 20)
        self.assertEqual(cfg.categories, [])
        self.assertEqual(cfg.include, [])
        self.assertEqual(cfg.exclude, [])
        self.assertFalse(cfg.offline)
        self.assertFalse(cfg.update)
        self.assertFalse(cfg.check_update)
        self.assertIsNone(cfg.auto_update)
        self.assertIsNone(cfg.save_token)
        self.assertEqual(cfg.config_path, str(self.missing))


class ConfigPrecedenceTests(ParseArgsCase):

    def test_cli_beats_env_beats_config_file(self):
        path = Path(self.tmp.name) / "config.json"
        path.write_text(json.dumps({
            "concurrency": 3, "rate": 2.0, "quiet": True, "strict": False,
            "categories": ["code"], "exclude": "github, gitlab",
            "phone_region": "gb", "top": 4, "depth": 2,
        }), encoding="utf-8")
        env = {
            "TDOX_CONFIG": str(path),
            "TDOX_CONCURRENCY": "7",
            "TDOX_RATE": "3.5",
            "TDOX_QUIET": "false",
            "TDOX_STRICT": "yes",
            "TDOX_CATEGORIES": "social, news, social",
            "TDOX_EXCLUDE": "vk, ok",
            "TDOX_PHONE_REGION": "fi",
        }
        cfg = self.parse_ok([], env=env)
        self.assertIsNone(cfg.target)
        self.assertEqual(cfg.config_path, str(path))
        self.assertEqual(cfg.concurrency, 7)
        self.assertEqual(cfg.rate, 3.5)
        self.assertFalse(cfg.quiet)
        self.assertTrue(cfg.strict)
        self.assertEqual(cfg.categories, ["social", "news"])
        self.assertEqual(cfg.exclude, ["vk", "ok"])
        self.assertEqual(cfg.phone_region, "FI")
        self.assertEqual(cfg.top, 4)

        cfg = self.parse_ok([
            "alice", "--concurrency", "9", "--rate", "4.5", "--quiet",
            "--loose", "--category", "finance, code", "--exclude", "x",
            "--phone-region", "se", "--top", "8",
        ], env=env)
        self.assertEqual(cfg.target, "alice")
        self.assertEqual(cfg.concurrency, 9)
        self.assertEqual(cfg.rate, 4.5)
        self.assertTrue(cfg.quiet)
        self.assertFalse(cfg.strict)
        self.assertEqual(cfg.categories, ["finance", "code"])
        self.assertEqual(cfg.exclude, ["x"])
        self.assertEqual(cfg.phone_region, "SE")
        self.assertEqual(cfg.top, 8)

    def test_env_config_path_and_cli_config_override(self):
        first = Path(self.tmp.name) / "first.json"
        second = Path(self.tmp.name) / "second.json"
        first.write_text('{"top": 4}', encoding="utf-8")
        second.write_text('{"top": 8}', encoding="utf-8")
        cfg = self.parse_ok([], env={"TDOX_CONFIG": str(first)})
        self.assertEqual(cfg.top, 4)
        self.assertEqual(cfg.config_path, str(first))
        cfg = self.parse_ok(["--config", str(second)],
                            env={"TDOX_CONFIG": str(first)})
        self.assertEqual(cfg.top, 8)
        self.assertEqual(cfg.config_path, str(second))

    def test_invalid_config_and_env_values_fall_back_safely(self):
        path = Path(self.tmp.name) / "config.json"
        path.write_text(json.dumps({
            "concurrency": "abc", "timeout": "nope", "top": 3,
            "categories": 5, "unknown_key": True, "quiet": "yes",
        }), encoding="utf-8")
        cfg = self.parse_ok(["alice"], env={
            "TDOX_CONFIG": str(path),
            "TDOX_CONCURRENCY": "7",
            "TDOX_RATE": "",
            "TDOX_PER_HOST": "bad",
        })
        self.assertEqual(cfg.top, 3)
        self.assertEqual(cfg.concurrency, 7)
        self.assertEqual(cfg.timeout, 12.0)
        self.assertEqual(cfg.per_host, 4)
        self.assertEqual(cfg.categories, [])
        self.assertTrue(cfg.quiet)
        env = {
            "TDOX_CONFIG": str(path),
            "TDOX_CONCURRENCY": "bad",
            "TDOX_RATE": "",
        }
        cfg = self.parse_ok(["alice"], env=env)
        self.assertEqual(cfg.concurrency, 16)
        self.assertEqual(cfg.rate, 4.0)
        self.assertEqual(cfg.per_host, 4)

    def test_read_config_reports_bad_files_and_ignores_them(self):
        folder = Path(self.tmp.name)
        good = folder / "good.json"
        good.write_text('{"top": 2}', encoding="utf-8")
        missing = io.StringIO()
        with contextlib.redirect_stderr(missing):
            self.assertEqual(Tdox._read_config(good), {"top": 2})
            self.assertEqual(Tdox._read_config(folder / "nope.json"), {})
        self.assertEqual(missing.getvalue(), "")
        for name, content, word in (
                ("bad.json", "{not json", "config ignored"),
                ("list.json", "[]", "root must be an object"),
                ("bytes.json", b"\xff\xfe\x00", "config ignored")):
            path = folder / name
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")
            err = io.StringIO()
            with self.subTest(name=name), contextlib.redirect_stderr(err):
                self.assertEqual(Tdox._read_config(str(path)), {})
            self.assertIn(word, err.getvalue())

    def test_deep_sets_depth_three_unless_cli_depth_given(self):
        cfg = self.parse_ok(["alice", "--deep"])
        self.assertTrue(cfg.deep)
        self.assertEqual(cfg.depth, 3)
        cfg = self.parse_ok(["alice", "--deep", "--depth", "2"])
        self.assertEqual(cfg.depth, 2)
        cfg = self.parse_ok(["alice", "--depth", "4"])
        self.assertEqual(cfg.depth, 4)
        self.assertFalse(cfg.deep)

    def test_optional_argument_values(self):
        self.assertEqual(self.parse_ok(["--save-token"]).save_token, "")
        self.assertEqual(self.parse_ok(["--save-token", "tok.value"]).save_token,
                         "tok.value")
        self.assertEqual(self.parse_ok(["--auto-update"]).auto_update, "on")
        self.assertEqual(self.parse_ok(["--auto-update", "off"]).auto_update,
                         "off")
        cfg = self.parse_ok(["alice", "--json"])
        self.assertEqual(cfg.json_out, "-")
        self.assertIsNone(cfg.csv_out)
        cfg = self.parse_ok(["alice", "--json", "out.json", "--csv", "o.csv"])
        self.assertEqual(cfg.json_out, "out.json")
        self.assertEqual(cfg.csv_out, "o.csv")
        self.assertEqual(self.parse_ok(["alice", "--loose"]).strict, False)
        self.assertEqual(
            self.parse_ok(["alice", "--phone-region", "gb"]).phone_region,
            "GB")

    def test_config_audit_bounds(self):
        path = Path(self.tmp.name) / "config.json"
        path.write_text('{"audit": 0}', encoding="utf-8")
        self.assertEqual(
            self.parse_ok(["alice"], env={"TDOX_CONFIG": str(path)}).audit, 0)
        path.write_text('{"audit": 250}', encoding="utf-8")
        err = self.parse_fail(["alice"], env={"TDOX_CONFIG": str(path)})
        self.assertIn("audit in the config must be between 0 and 200", err)


class ArgumentValidationTests(ParseArgsCase):

    def test_conflicting_flags_and_bad_bounds_are_rejected(self):
        cases = [
            (["alice", "--offline", "--refresh"],
             "--offline cannot be combined with --refresh"),
            (["alice", "--trace", "--tool", "github"],
             "--trace and --tool cannot be combined"),
            (["alice", "--trace", "--input", "targets.txt"],
             "--trace needs a single target"),
            (["alice", "--trace", "--dossier"],
             "--trace and --dossier cannot be combined"),
            (["alice", "--trace", "--fast"],
             "--trace needs the enrichment pass; drop --fast"),
            (["alice", "--deep", "--fast"],
             "--deep and --fast cannot be combined"),
            (["--update", "--check-update"],
             "use only one of --update, --check-update, --auto-update"),
            (["--auto-update", "on", "--check-update"],
             "use only one of --update, --check-update, --auto-update"),
            (["alice", "--update"],
             "do not take a target"),
            (["--update", "--input", "x.txt"], "do not take a target"),
            (["--find-token", "--forget-token"],
             "use only one of --find-token, --save-token, --forget-token"),
            (["--save-token", "tok", "--forget-token"],
             "use only one of --find-token, --save-token, --forget-token"),
            (["alice", "--concurrency", "0"],
             "--concurrency must be at least 1"),
            (["alice", "--per-host", "0"],
             "--per-host must be at least 1"),
            (["alice", "--rate", "0"], "--rate must be greater than 0"),
            (["alice", "--top", "-1"], "--top must be 0 or more"),
            (["alice", "--timeout", "0.5"],
             "--timeout must be between 1 and 120 seconds"),
            (["alice", "--timeout", "121"],
             "--timeout must be between 1 and 120 seconds"),
            (["alice", "--retries", "6"],
             "--retries must be between 0 and 5"),
            (["alice", "--cache-ttl", "-1"],
             "--cache-ttl must be 0 or more"),
            (["alice", "--watch", "5"],
             "--watch must be 10 seconds or more"),
            (["alice", "--keep-cases", "-1"],
             "--keep-cases must be 0 or more"),
            (["alice", "--variants", "7"],
             "--variants must be between 0 and 6"),
            (["alice", "--depth", "5"],
             "--depth must be between 1 and 4"),
            (["alice", "--audit", "0"], "--audit must be between 1 and 200"),
            (["alice", "--audit", "201"],
             "--audit must be between 1 and 200"),
            (["alice", "--proxy", "ftp://x.test"],
             "--proxy must be an http or https URL"),
            (["alice", "--proxy", "not-a-url"],
             "--proxy must be an http or https URL"),
            (["alice", "--webhook", "ftp://x.test"],
             "--webhook must be an http or https URL"),
            (["alice", "--phone-region", "GBR"],
             "--phone-region must be a two-letter region code"),
            (["alice", "--type", "nope"], "invalid choice"),
            (["alice", "--config", str(self.missing), "--top", "abc"],
             "invalid int value"),
        ]
        for argv, message in cases:
            with self.subTest(argv=argv):
                err = self.parse_fail(argv)
                self.assertIn(message, err)

    def test_boundary_values_are_accepted(self):
        cfg = self.parse_ok([
            "alice", "--concurrency", "1", "--per-host", "1", "--rate", "0.01",
            "--top", "0", "--timeout", "1", "--retries", "0",
            "--cache-ttl", "0", "--watch", "10", "--keep-cases", "0",
            "--variants", "0", "--depth", "1", "--audit", "1",
            "--phone-region", "gb", "--proxy", "http://127.0.0.1:8080",
            "--webhook", "https://hooks.test/x",
        ])
        self.assertEqual(cfg.timeout, 1.0)
        self.assertEqual(cfg.watch, 10.0)
        self.assertEqual(cfg.phone_region, "GB")
        self.assertEqual(cfg.audit, 1)
        cfg = self.parse_ok([
            "alice", "--timeout", "120", "--retries", "5", "--variants", "6",
            "--depth", "4", "--audit", "200",
        ])
        self.assertEqual(cfg.timeout, 120.0)
        self.assertEqual(cfg.retries, 5)
        self.assertEqual(cfg.variants, 6)
        self.assertEqual(cfg.depth, 4)
        self.assertEqual(cfg.audit, 200)

    def test_stdout_exports_and_env_validation(self):
        err = self.parse_fail(["alice", "--json", "-", "--csv", "-"])
        self.assertIn("only one of --json, --csv, --html, --md", err)
        cfg = self.parse_ok(["alice", "--json", "-", "--csv", "out.csv"])
        self.assertEqual(cfg.json_out, "-")
        self.assertEqual(cfg.csv_out, "out.csv")
        err = self.parse_fail([], env={"TDOX_TIMEOUT": "0"})
        self.assertIn("--timeout must be between 1 and 120 seconds", err)
        err = self.parse_fail([], env={"TDOX_WEBHOOK": "ftp://x.test"})
        self.assertIn("--webhook must be an http or https URL", err)
        cfg = self.parse_ok(["alice"], env={"TDOX_OFFLINE": "yes"})
        self.assertTrue(cfg.offline)
        path = Path(self.tmp.name) / "bad.json"
        path.write_text('{"proxy": "file:///tmp/x"}', encoding="utf-8")
        err = self.parse_fail(["alice"], env={"TDOX_CONFIG": str(path)})
        self.assertIn("--proxy must be an http or https URL", err)


class TokenStoreTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_cfg = Tdox.CFG
        self.old_out = Tdox.OUTDIR
        self.old_token = Tdox.TOKEN_FILE
        Tdox.OUTDIR = Path(self.tmp.name)
        Tdox.TOKEN_FILE = Path(self.tmp.name) / "discord_token"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, verbose=False)
        self.env = mock.patch.dict(os.environ, {"DISCORD_USER_TOKEN": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def tearDown(self):
        Tdox.CFG = self.old_cfg
        Tdox.OUTDIR = self.old_out
        Tdox.TOKEN_FILE = self.old_token

    def test_clean_token_edges(self):
        self.assertIsNone(Tdox._clean_token(None))
        self.assertIsNone(Tdox._clean_token("   "))
        self.assertIsNone(Tdox._clean_token("two words"))
        self.assertIsNone(Tdox._clean_token("Bearer two words"))
        self.assertEqual(Tdox._clean_token("  \"Bot token.one\"  "),
                         "token.one")
        self.assertEqual(Tdox._clean_token("BEARER token.two"),
                         "token.two")
        self.assertEqual(Tdox._clean_token(" bot    token.three "),
                         "token.three")

    def test_mask_token_boundaries(self):
        self.assertEqual(Tdox.mask_token("abcdefghijklmnop"), "abcd…")
        self.assertEqual(Tdox.mask_token("abcdefghijklmnopq"),
                         "abcdefghij…nopq")
        self.assertEqual(Tdox.mask_token(""), "…")
        token = "A" * 24 + "." + "B" * 6 + "." + "C" * 30
        masked = Tdox.mask_token(token)
        self.assertTrue(masked.startswith("A" * 10))
        self.assertTrue(masked.endswith("C" * 4))
        self.assertNotIn("B" * 6, masked)

    def test_read_token_file_cleans_and_handles_bad_bytes(self):
        self.assertIsNone(Tdox._read_token_file())
        Tdox.TOKEN_FILE.write_text("  'Bot token.one'  \n",
                                   encoding="utf-8")
        self.assertEqual(Tdox._read_token_file(), "token.one")
        Tdox.TOKEN_FILE.write_bytes(b"\xff\xfe\x00")
        self.assertIsNone(Tdox._read_token_file())

    def test_keyring_helpers_handle_missing_module_and_errors(self):
        with mock.patch.object(Tdox, "_keyring_module", return_value=None):
            self.assertIsNone(Tdox._keyring_get_token())
            self.assertFalse(Tdox._keyring_set_token("tok"))
            self.assertFalse(Tdox._keyring_delete_token())
            self.assertEqual(Tdox.discord_token_storage(), "file")
        fake = FakeKeyring({("tdox", "discord-token"): " Bot clean.token "})
        with mock.patch.object(Tdox, "_keyring_module", return_value=fake):
            self.assertEqual(Tdox._keyring_get_token(), "clean.token")
            self.assertTrue(Tdox._keyring_delete_token())
            self.assertFalse(Tdox._keyring_delete_token())
        broken = FakeKeyring(fail=True)
        with mock.patch.object(Tdox, "_keyring_module", return_value=broken):
            self.assertIsNone(Tdox._keyring_get_token())
            self.assertFalse(Tdox._keyring_set_token("tok"))
            self.assertFalse(Tdox._keyring_delete_token())

    def test_keyring_usable_detects_fail_and_null_backends(self):
        cases = [
            (None, False),
            (SimpleNamespace(), True),
            (SimpleNamespace(get_keyring=lambda: FailBackend()), False),
            (SimpleNamespace(get_keyring=lambda: NullBackend()), False),
            (SimpleNamespace(get_keyring=lambda: WorkingBackend()), True),
        ]
        for module, expected in cases:
            with self.subTest(module=module):
                with mock.patch.object(Tdox, "_keyring_module",
                                       return_value=module):
                    self.assertEqual(Tdox._keyring_usable(), expected)

        def boom():
            raise RuntimeError("no backend")

        module = SimpleNamespace(get_keyring=boom)
        with mock.patch.object(Tdox, "_keyring_module", return_value=module):
            self.assertFalse(Tdox._keyring_usable())
            self.assertEqual(Tdox.discord_token_storage(), "file")
        module = SimpleNamespace(get_keyring=lambda: WorkingBackend())
        with mock.patch.object(Tdox, "_keyring_module", return_value=module):
            self.assertEqual(Tdox.discord_token_storage(), "keyring")

    def test_save_token_file_is_private_and_atomic(self):
        with mock.patch.object(Tdox, "_keyring_module", return_value=None):
            path = Tdox.save_discord_token("  token.value.here  ")
            self.assertEqual(path, Tdox.TOKEN_FILE)
            self.assertEqual(Tdox.TOKEN_FILE.read_text(encoding="utf-8"),
                             "token.value.here\n")
            if os.name == "posix":
                mode = stat.S_IMODE(Tdox.TOKEN_FILE.stat().st_mode)
                self.assertEqual(mode, 0o600)
            tmp = Tdox.TOKEN_FILE.with_name("discord_token.tmp")
            self.assertFalse(tmp.exists())
            self.assertEqual(Tdox.discord_token(), "token.value.here")
            with mock.patch.object(Tdox.os, "replace",
                                   side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    Tdox.save_discord_token("new.token.value")
            self.assertEqual(Tdox.TOKEN_FILE.read_text(encoding="utf-8"),
                             "token.value.here\n")
            self.assertFalse(tmp.exists())

    def test_save_token_keyring_removes_plaintext_file(self):
        Tdox.TOKEN_FILE.write_text("old.file.token\n", encoding="utf-8")
        fake = FakeKeyring()
        with mock.patch.object(Tdox, "_keyring_module", return_value=fake):
            Tdox.save_discord_token("keyring.token.value")
            self.assertFalse(Tdox.TOKEN_FILE.exists())
            self.assertEqual(
                fake.data[("tdox", "discord-token")],
                "keyring.token.value")
            self.assertEqual(Tdox.discord_token(), "keyring.token.value")
            self.assertEqual(Tdox.discord_token_source(), "keyring")

    def test_discord_token_chain_and_source(self):
        Tdox.TOKEN_FILE.write_text("file.token.one\n", encoding="utf-8")
        fake = FakeKeyring({("tdox", "discord-token"): "keyring.token.two"})
        with mock.patch.object(Tdox, "_keyring_module", return_value=fake):
            self.assertEqual(Tdox.discord_token(), "keyring.token.two")
            self.assertEqual(Tdox.discord_token_source(), "keyring")
        broken = FakeKeyring(fail=True)
        with mock.patch.object(Tdox, "_keyring_module", return_value=broken):
            self.assertEqual(Tdox.discord_token(), "file.token.one")
            self.assertEqual(Tdox.discord_token_source(), "file")
        with mock.patch.dict(os.environ,
                             {"DISCORD_USER_TOKEN": " Bot env.token.three "}):
            with mock.patch.object(Tdox, "_keyring_module",
                                   return_value=None):
                self.assertEqual(Tdox.discord_token(), "env.token.three")
                self.assertEqual(Tdox.discord_token_source(), "env")
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0,
                               token=" flag.token.four ")
        with mock.patch.object(Tdox, "_keyring_module", return_value=None), \
                mock.patch.dict(os.environ, {"DISCORD_USER_TOKEN": ""}):
            self.assertEqual(Tdox.discord_token(), "flag.token.four")
            self.assertEqual(Tdox.discord_token_source(), "flag")
        Tdox.TOKEN_FILE.unlink()
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
        with mock.patch.object(Tdox, "_keyring_module", return_value=None), \
                mock.patch.dict(os.environ, {"DISCORD_USER_TOKEN": ""}):
            self.assertIsNone(Tdox.discord_token())
            self.assertEqual(Tdox.discord_token_source(), "")

    def test_read_saved_token_prefers_keyring_over_file(self):
        Tdox.TOKEN_FILE.write_text("file.token\n", encoding="utf-8")
        fake = FakeKeyring({("tdox", "discord-token"):
                            " Bot keyring.token "})
        with mock.patch.object(Tdox, "_keyring_module", return_value=fake):
            self.assertEqual(Tdox._read_saved_token(), "keyring.token")
        with mock.patch.object(Tdox, "_keyring_module", return_value=None):
            self.assertEqual(Tdox._read_saved_token(), "file.token")

    def test_discord_leveldb_dirs_filters_existing_paths(self):
        home = Path(self.tmp.name) / "home"
        home.mkdir()
        appdata = Path(self.tmp.name) / "appdata"
        wanted = [
            appdata / "discord" / "Local Storage" / "leveldb",
            home / ".config" / "discordptb" / "Local Storage" / "leveldb",
            home / ".var" / "app" / "com.discordapp.Discord" / "config" /
            "discord" / "Local Storage" / "leveldb",
        ]
        for path in wanted:
            path.mkdir(parents=True)
        with mock.patch.dict(os.environ, {"HOME": str(home),
                                         "APPDATA": str(appdata)}):
            got = Tdox.discord_leveldb_dirs()
        self.assertEqual({str(p) for p in got}, {str(p) for p in wanted})
        self.assertEqual(len(got), len(wanted))
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(empty)}):
            os.environ.pop("APPDATA", None)
            self.assertEqual(Tdox.discord_leveldb_dirs(), [])

    def test_find_tokens_in_text_filters_lengths(self):
        token = "A" * 24 + "." + "B" * 6 + "." + "C" * 30
        mfa = "mfa." + "x" * 70
        huge = "mfa." + "x" * 150
        text = "x %s %s %s %s abc.def.ghi" % (token, token, mfa, huge)
        self.assertEqual(Tdox._find_tokens_in_text(text),
                         [token, token, mfa])

    def test_find_local_discord_tokens_dedupes_and_caps(self):
        folder = Path(self.tmp.name) / "leveldb"
        folder.mkdir()

        def token(index):
            return "%02d" % index + "A" * 22 + "." + "B" * 6 + "." + \
                "C" * 30

        tokens = [token(i) for i in range(13)]
        (folder / "000001.log").write_bytes(
            ("\n".join(tokens + tokens[:2])).encode("utf-8"))
        with mock.patch.object(Tdox, "discord_leveldb_dirs",
                               return_value=[folder]), \
                mock.patch.object(Tdox, "sys",
                                  SimpleNamespace(platform="linux")):
            found, notes = Tdox.find_local_discord_tokens()
        self.assertEqual(found, tokens[:12])
        self.assertEqual(notes, [str(folder)])
        with mock.patch.object(Tdox, "discord_leveldb_dirs",
                               return_value=[]):
            found, notes = Tdox.find_local_discord_tokens()
        self.assertEqual(found, [])
        self.assertIn("no local Discord install found", notes[0])

    def test_discord_whoami_handles_statuses_and_errors(self):
        class Resp:
            def __init__(self, status, data=None, exc=None):
                self.status = status
                self.data = data
                self.exc = exc

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def json(self):
                if self.exc:
                    raise self.exc
                return self.data

        class Session:
            def __init__(self, response):
                self.response = response
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return self.response

        session = Session(Resp(200, {"id": "123", "username": "alice"}))
        user = asyncio.run(Tdox._discord_whoami(session, "tok.value"))
        self.assertEqual(user["id"], "123")
        url, kwargs = session.calls[0]
        self.assertTrue(url.endswith("/users/@me"))
        self.assertEqual(kwargs["headers"]["Authorization"], "tok.value")
        self.assertEqual(kwargs["headers"]["User-Agent"], Tdox.UA)
        bad = [Resp(401, {"message": "401: Unauthorized"}),
               Resp(200, {"username": "no-id"}),
               Resp(200, ["not", "a", "dict"]),
               Resp(200, exc=ValueError("bad json"))]
        for response in bad:
            with self.subTest(status=response.status):
                self.assertIsNone(asyncio.run(
                    Tdox._discord_whoami(Session(response), "tok")))

    def test_save_token_command_prompt_and_validation(self):
        with mock.patch("getpass.getpass", side_effect=EOFError):
            self.assertEqual(Tdox.save_token_command(None), 130)
        err = io.StringIO()
        with mock.patch("getpass.getpass", return_value=""), \
                contextlib.redirect_stderr(err):
            self.assertEqual(Tdox.save_token_command(None), 2)
        self.assertIn("empty token", err.getvalue())

        async def rejected(session, token):
            return None

        err = io.StringIO()
        with mock.patch.object(Tdox.aiohttp, "ClientSession",
                               lambda *a, **k: DummySession()), \
                mock.patch.object(Tdox, "_discord_whoami",
                                  side_effect=rejected), \
                mock.patch.object(Tdox, "_keyring_module", return_value=None), \
                contextlib.redirect_stderr(err):
            code = Tdox.save_token_command("MTIz.abc.def")
        self.assertEqual(code, 2)
        self.assertIn("Discord rejected this token", err.getvalue())
        self.assertFalse(Tdox.TOKEN_FILE.exists())

        async def accepted(session, token):
            return {"id": "123", "username": "alice"}

        out = io.StringIO()
        with mock.patch.object(Tdox.aiohttp, "ClientSession",
                               lambda *a, **k: DummySession()), \
                mock.patch.object(Tdox, "_discord_whoami",
                                  side_effect=accepted), \
                mock.patch.object(Tdox, "_keyring_module", return_value=None), \
                contextlib.redirect_stdout(out):
            code = Tdox.save_token_command("MTIz.abc.def")
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("token saved for alice (id 123)", text)
        self.assertIn("file:", text)
        self.assertNotIn("MTIz.abc.def", text)
        self.assertEqual(Tdox.TOKEN_FILE.read_text(encoding="utf-8").strip(),
                         "MTIz.abc.def")

    def test_forget_token_command_reports_and_removes(self):
        with mock.patch.object(Tdox, "_keyring_module", return_value=None):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = Tdox.forget_token_command()
            self.assertEqual(code, 0)
            self.assertIn("no saved token", out.getvalue())
            Tdox.TOKEN_FILE.write_text("MTIz.abc.def\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = Tdox.forget_token_command()
            self.assertEqual(code, 0)
            self.assertIn("removed the saved Discord token", out.getvalue())
            self.assertFalse(Tdox.TOKEN_FILE.exists())

    def test_find_token_command_reports_missing_and_masks_invalid(self):
        token = "A" * 24 + "." + "B" * 6 + "." + "C" * 30
        out = io.StringIO()
        with mock.patch.object(Tdox, "find_local_discord_tokens",
                               return_value=([], ["/tmp/dir"])), \
                contextlib.redirect_stdout(out):
            code = Tdox.find_token_command()
        self.assertEqual(code, 1)
        self.assertIn("no local discord token found", out.getvalue())
        self.assertIn("scanned: /tmp/dir", out.getvalue())

        async def nobody(session, item):
            return None

        out = io.StringIO()
        with mock.patch.object(Tdox, "find_local_discord_tokens",
                               return_value=([token], [])), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  lambda *a, **k: DummySession()), \
                mock.patch.object(Tdox, "_discord_whoami",
                                  side_effect=nobody), \
                contextlib.redirect_stdout(out):
            code = Tdox.find_token_command()
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("none are valid now", text)
        self.assertNotIn(token, text)
        self.assertIn(Tdox.mask_token(token), text)

    def test_find_token_command_saves_first_valid_token(self):
        token = "A" * 24 + "." + "B" * 6 + "." + "C" * 30

        async def whoami(session, value):
            return {"id": "123", "username": "alice"}

        out = io.StringIO()
        with mock.patch.object(Tdox, "find_local_discord_tokens",
                               return_value=([token], [])), \
                mock.patch.object(Tdox.aiohttp, "ClientSession",
                                  lambda *a, **k: DummySession()), \
                mock.patch.object(Tdox, "_discord_whoami",
                                  side_effect=whoami), \
                mock.patch.object(Tdox, "_keyring_module", return_value=None), \
                contextlib.redirect_stdout(out):
            code = Tdox.find_token_command()
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("token ok: alice (id 123)", text)
        self.assertIn("saved to", text)
        self.assertNotIn(token, text)
        self.assertEqual(Tdox.TOKEN_FILE.read_text(encoding="utf-8").strip(),
                         token)


class RuntimeAndPathTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_apply_runtime_headers_updates_user_agent_and_headers(self):
        old_cfg = Tdox.CFG
        old_ua = Tdox.UA
        old_header = Tdox.HEADERS["User-Agent"]
        try:
            Tdox.CFG = Tdox.Config(user_agent="TestAgent/1.0", quiet=True,
                                   cache_ttl=0)
            Tdox.apply_runtime_headers()
            self.assertEqual(Tdox.UA, "TestAgent/1.0")
            self.assertEqual(Tdox.HEADERS["User-Agent"], "TestAgent/1.0")
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
            Tdox.apply_runtime_headers()
            self.assertEqual(Tdox.UA, "TestAgent/1.0")
            self.assertEqual(Tdox.HEADERS["User-Agent"], "TestAgent/1.0")
        finally:
            Tdox.CFG = old_cfg
            Tdox.UA = old_ua
            Tdox.HEADERS["User-Agent"] = old_header

    def test_apply_data_dir_sets_paths_and_closes_open_cache(self):
        names = ("OUTDIR", "CASE_DB", "TOKEN_FILE", "SPOTIFY_KEY_FILE",
                 "SPOTIFY_TOKEN_FILE", "MAIGRET_CACHE", "WMN_CACHE",
                 "_CACHE_CONN", "_CACHE_PATH")
        saved = {name: getattr(Tdox, name) for name in names}
        old_cfg = Tdox.CFG
        try:
            class Conn:
                closed = False

                def close(self):
                    self.closed = True

            conn = Conn()
            Tdox._CACHE_CONN = conn
            Tdox._CACHE_PATH = "old"
            Tdox.CFG = Tdox.Config(data_dir="~/custom-data", quiet=True,
                                   cache_ttl=0)
            with mock.patch.dict(os.environ, {"HOME": self.tmp.name}):
                Tdox.apply_data_dir()
            base = Path(self.tmp.name) / "custom-data"
            self.assertTrue(conn.closed)
            self.assertIsNone(Tdox._CACHE_CONN)
            self.assertIsNone(Tdox._CACHE_PATH)
            self.assertEqual(Tdox.OUTDIR, base)
            self.assertEqual(Tdox.CASE_DB, base / "cases.db")
            self.assertEqual(Tdox.TOKEN_FILE, base / "discord_token")
            self.assertEqual(Tdox.SPOTIFY_KEY_FILE,
                             base / "spotify_key.json")
            self.assertEqual(Tdox.SPOTIFY_TOKEN_FILE,
                             base / "spotify_token.json")
            self.assertEqual(Tdox.MAIGRET_CACHE,
                             base / "maigret_data.json")
            self.assertEqual(Tdox.WMN_CACHE, base / "wmn_data.json")
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0)
            with mock.patch.dict(os.environ, {"HOME": self.tmp.name}):
                Tdox.apply_data_dir()
            self.assertEqual(Tdox.OUTDIR, Path(self.tmp.name) / ".tdox")
            self.assertEqual(Tdox.TOKEN_FILE,
                             Path(self.tmp.name) / ".tdox" / "discord_token")
        finally:
            Tdox.CFG = old_cfg
            for name, value in saved.items():
                setattr(Tdox, name, value)

    def test_ensure_data_dir_creates_private_directory(self):
        old_out = Tdox.OUTDIR
        try:
            target = Path(self.tmp.name) / "deep" / "nested"
            Tdox.OUTDIR = target
            Tdox.ensure_data_dir()
            self.assertTrue(target.is_dir())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode),
                                 0o700)
                os.chmod(str(target), 0o755)
                Tdox.ensure_data_dir()
                self.assertEqual(stat.S_IMODE(target.stat().st_mode),
                                 0o700)
        finally:
            Tdox.OUTDIR = old_out

    def test_atomic_write_text_creates_dirs_and_replaces_cleanly(self):
        target = Path(self.tmp.name) / "nested" / "file.txt"
        Tdox._atomic_write_text(target, "first")
        self.assertEqual(target.read_text(encoding="utf-8"), "first")
        Tdox._atomic_write_text(target, "toinen ✓")
        self.assertEqual(target.read_text(encoding="utf-8"), "toinen ✓")
        leftovers = list(target.parent.glob(".file.txt.*.tmp"))
        self.assertEqual(leftovers, [])

    def test_atomic_write_text_cleans_temp_on_replace_failure(self):
        target = Path(self.tmp.name) / "file.txt"
        target.write_text("old", encoding="utf-8")
        with mock.patch.object(Tdox.os, "replace",
                               side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                Tdox._atomic_write_text(target, "new")
        self.assertEqual(target.read_text(encoding="utf-8"), "old")
        leftovers = list(target.parent.glob(".file.txt.*.tmp"))
        self.assertEqual(leftovers, [])

    def test_debug_log_is_quiet_unless_verbose_and_never_raises(self):
        old_cfg = Tdox.CFG
        try:
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, verbose=False)
            buf = io.StringIO()
            with mock.patch.object(Tdox, "sys",
                                   SimpleNamespace(stderr=buf)):
                Tdox.debug_log("ctx", ValueError("boom"))
                self.assertEqual(buf.getvalue(), "")
                Tdox.CFG.verbose = True
                Tdox.debug_log("ctx", ValueError("boom"))
                self.assertEqual(buf.getvalue(),
                                 "  debug: ctx: ValueError: boom\n")
                Tdox.debug_log("none", None)
                self.assertIn("debug: none: NoneType: None",
                              buf.getvalue())

                class Broken:
                    def write(self, text):
                        raise OSError("closed")

                with mock.patch.object(Tdox, "sys",
                                       SimpleNamespace(stderr=Broken())):
                    Tdox.debug_log("ctx", ValueError("boom"))
        finally:
            Tdox.CFG = old_cfg

    def test_color_init_color_clip_and_plural(self):
        old_cfg = Tdox.CFG
        old_color = Tdox.COLOR
        try:
            Tdox.COLOR = False
            self.assertEqual(Tdox.c("31", "text"), "text")
            Tdox.COLOR = True
            self.assertEqual(Tdox.c("31", "text"),
                             "\033[31mtext\033[0m")

            def init(stdout_tty, stderr_tty, no_color=False, env=None):
                Tdox.CFG = Tdox.Config(no_color=no_color, quiet=True,
                                       cache_ttl=0)
                out = SimpleNamespace(isatty=lambda: stdout_tty)
                err = SimpleNamespace(isatty=lambda: stderr_tty)
                with mock.patch.object(Tdox, "sys",
                                       SimpleNamespace(stdout=out,
                                                       stderr=err)), \
                        mock.patch.dict(os.environ, env or {}, clear=True):
                    Tdox.init_color()
                return Tdox.COLOR

            self.assertTrue(init(True, True))
            self.assertFalse(init(False, True))
            self.assertFalse(init(True, False))
            self.assertFalse(init(True, True, no_color=True))
            self.assertFalse(init(True, True, env={"NO_COLOR": "1"}))

            self.assertEqual(Tdox._clip("hello world", 4), "hel…")
            self.assertEqual(Tdox._clip("hello wonderful world", 20),
                             "hello wonderful…")
            self.assertEqual(Tdox._clip("  a   b  ", 10), "a b")
            self.assertEqual(Tdox._clip("hello", 0), "")
            self.assertEqual(Tdox._clip("hello", 10), "hello")
            self.assertEqual(Tdox._clip(None, 10), "")
            self.assertEqual(Tdox._plural(1, "file"), "file")
            self.assertEqual(Tdox._plural(0, "file"), "files")
            self.assertEqual(Tdox._plural(2, "person", "people"), "people")
            self.assertEqual(Tdox._plural(-1, "item"), "items")
        finally:
            Tdox.CFG = old_cfg
            Tdox.COLOR = old_color

    def test_stdio_setup_reconfigures_streams_and_ignores_errors(self):
        class Stream:
            def __init__(self, fail=False):
                self.calls = []
                self.fail = fail

            def reconfigure(self, **kwargs):
                self.calls.append(kwargs)
                if self.fail:
                    raise ValueError("closed")

        expected = [{"encoding": "utf-8", "errors": "replace"}]
        out, err = Stream(fail=True), Stream()
        with mock.patch.object(Tdox, "sys",
                               SimpleNamespace(stdout=out, stderr=err)), \
                mock.patch.object(Tdox, "signal", SimpleNamespace()):
            Tdox._stdio_setup()
        self.assertEqual(out.calls, expected)
        self.assertEqual(err.calls, expected)
        plain = object()
        with mock.patch.object(Tdox, "sys",
                               SimpleNamespace(stdout=plain, stderr=plain)), \
                mock.patch.object(Tdox, "signal", SimpleNamespace()):
            Tdox._stdio_setup()


class UrlHelperTests(unittest.TestCase):

    def test_expand_url_variants(self):
        self.assertEqual(Tdox._expand_url("", "https://x.test", "alice"),
                         "")
        self.assertEqual(
            Tdox._expand_url("https://x.test/u/{username}", "", "a/b c"),
            "https://x.test/u/a%2Fb%20c")
        self.assertEqual(
            Tdox._expand_url("/u/{u}", "https://x.test/", "alice"),
            "https://x.test/u/alice")
        self.assertEqual(
            Tdox._expand_url("{urlMain}/u/{username}",
                             "https://x.test/", "alice"),
            "https://x.test/u/alice")
        self.assertEqual(Tdox._expand_url("u/{username}", "", "alice"),
                         "u/alice")
        self.assertEqual(
            Tdox._expand_url("https://x.test/{username}/{u}", "", "älice"),
            "https://x.test/%C3%A4lice/%C3%A4lice")

    def test_is_http_url_host_key_and_url_key(self):
        for url in ("https://example.com", "http://a.bc",
                    "HTTP://EXAMPLE.COM", "https://x.test:8443/a?b=1"):
            with self.subTest(url=url):
                self.assertTrue(Tdox._is_http_url(url))
        for url in ("", "ftp://x.test", "javascript:alert(1)",
                    "file:///tmp/x", "http://", "https:///path",
                    "//x.test", "mailto:a@b.cd"):
            with self.subTest(url=url):
                self.assertFalse(Tdox._is_http_url(url))
        self.assertEqual(Tdox._host_key("WWW.Example.COM:8080"),
                         "example.com")
        self.assertEqual(
            Tdox._host_key("user:pass@WWW.Example.COM:8080"),
            "example.com")
        self.assertEqual(Tdox._host_key("www.example.com."), "example.com")
        self.assertEqual(Tdox._host_key("sub.www.example.com"),
                         "sub.www.example.com")
        self.assertEqual(Tdox._host_key(""), "")
        self.assertEqual(Tdox._url_key("https://WWW.Example.com/a/b/?q=1"),
                         "example.com/a/b")
        self.assertEqual(Tdox._url_key("https://example.com"),
                         "example.com/")
        self.assertEqual(Tdox._url_key("https://example.com/"),
                         "example.com/")

    def test_name_in_and_contains_any(self):
        self.assertTrue(Tdox._name_in("alice", "Alice Smith"))
        self.assertTrue(Tdox._name_in("alice", "x alice y"))
        self.assertTrue(Tdox._name_in("Alice", "hello alice"))
        self.assertFalse(Tdox._name_in("alice", "malice"))
        self.assertFalse(Tdox._name_in("alice", "alice2"))
        self.assertFalse(Tdox._name_in("alice", "2alice"))
        self.assertFalse(Tdox._name_in("", "alice"))
        self.assertFalse(Tdox._name_in("alice", ""))
        self.assertTrue(Tdox._name_in("a.b", "x a.b y"))
        self.assertFalse(Tdox._name_in("a.b", "x axb y"))
        self.assertTrue(Tdox._contains_any("Hello World", ["world"]))
        self.assertTrue(Tdox._contains_any("Hello World", ["WORLD"]))
        self.assertTrue(Tdox._contains_any("Hello", ["X", "LO"]))
        self.assertTrue(Tdox._contains_any("Hello", ["x", "lo"]))
        self.assertFalse(Tdox._contains_any("Hello", ["", None, "z"]))
        self.assertFalse(Tdox._contains_any(None, ["a"]))
        self.assertFalse(Tdox._contains_any("HELLO", []))

    def test_json_error_edge_cases(self):
        true_cases = ['{"error": true}', '{"error": 404}',
                      '{"error": 410}', '{"message": "User not found"}',
                      '{"detail": "No such user"}', '{"status": 404}',
                      '[]', '{"data": []}', '{"data": {}}',
                      '{"results": []}', '{"items": []}']
        for body in true_cases:
            with self.subTest(body=body):
                self.assertTrue(Tdox._json_error(body))
        false_cases = ['', '   ', 'not json', '[] trailing', '{}', '[1]',
                       '{"error": false}', '{"error": 0}',
                       '{"error": "false"}', '{"error": "none"}',
                       '{"error": []}', '{"status": "ok"}',
                       '{"data": [1]}', '{"data": {"a": 1}}']
        for body in false_cases:
            with self.subTest(body=body):
                self.assertFalse(Tdox._json_error(body))
        self.assertFalse(Tdox._json_error(None))

    def test_retry_delay_rules(self):
        with mock.patch.object(Tdox.random, "uniform",
                               return_value=0.0) as uniform:
            self.assertEqual(Tdox._retry_delay(0, ""), 0.4)
            uniform.assert_called_once_with(0.0, 0.25)
            self.assertEqual(Tdox._retry_delay(1, ""), 0.8)
            self.assertEqual(Tdox._retry_delay(10, ""), 4.0)
            self.assertEqual(Tdox._retry_delay(0, "3.5"), 3.5)
            self.assertEqual(Tdox._retry_delay(0, " 5 "), 5.0)
            self.assertEqual(Tdox._retry_delay(0, "100"), 8.0)
            self.assertEqual(Tdox._retry_delay(0, "abc"), 0.4)
            self.assertEqual(Tdox._retry_delay(0, "-2"), 0.4)
            self.assertEqual(Tdox._retry_delay(0, None), 0.4)


class TargetTests(unittest.TestCase):

    def test_detect_target_type_matrix(self):
        old_cfg = Tdox.CFG
        try:
            Tdox.CFG = Tdox.Config(phone_region=None, quiet=True,
                                   cache_ttl=0)
            cases = [
                ("https://example.com/a", "url"),
                ("  +14155550100  ", "phone"),
                ("+358 40 1234567", "phone"),
                ("+1 (415) 555-0100", "phone"),
                ("76561198000000000", "steam"),
                ("12345678901234567", "discord_id"),
                ("1234567890123456", "username"),
                ("2001:4860:4860::8888", "ip"),
                ("192.168.1.1", "ip"),
                ("8.8.8.8", "ip"),
                ("123.456.789.0", "username"),
                ("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "wallet"),
                ("0x1234", "username"),
                ("me@example.com", "email"),
                ("me@localhost", "username"),
                ("example.com", "domain"),
                ("Sub.Example.CO.UK", "domain"),
                ("example.123", "username"),
                ("octocat", "username"),
                ("0401234567", "username"),
                ("", "username"),
                (None, "username"),
            ]
            for value, expected in cases:
                with self.subTest(value=value):
                    self.assertEqual(Tdox.detect_target_type(value), expected)
            Tdox.CFG = Tdox.Config(phone_region="FI", quiet=True,
                                   cache_ttl=0)
            self.assertEqual(Tdox.detect_target_type("0401234567"), "phone")
            self.assertEqual(Tdox.detect_target_type("1234567890"),
                             "username")
        finally:
            Tdox.CFG = old_cfg

    def test_validate_target_trims_and_rejects_bad_values(self):
        self.assertEqual(Tdox.validate_target("  alice  ", "username"),
                         "alice")
        self.assertEqual(len(Tdox.validate_target("a" * 63, "username")), 63)
        for bad in ("", "a b", ".alice", "-alice", "alice/bob",
                    "älice", "a" * 64):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "username")
        self.assertEqual(Tdox.validate_target(" Alice@Site.DEV ", "email"),
                         "Alice@Site.DEV")
        for bad in ("alice@", "@x.fi", "alice@x", "a b@x.fi",
                    "alice@x.fi.evil extra"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "email")

    def test_validate_target_network_and_id_types(self):
        self.assertEqual(Tdox.validate_target("76561198000000000", "steam"),
                         "76561198000000000")
        self.assertEqual(Tdox.validate_target("vanity_name", "steam"),
                         "vanity_name")
        self.assertEqual(Tdox.validate_target("123456789012", "roblox"),
                         "123456789012")
        self.assertEqual(Tdox.validate_target("alice", "roblox"), "alice")
        self.assertEqual(
            Tdox.validate_target("12345678901234567", "discord_id"),
            "12345678901234567")
        self.assertEqual(Tdox.validate_target("1" * 20, "discord_id"),
                         "1" * 20)
        for value, kind in (
                ("bad steam!", "steam"), ("bad name", "roblox"),
                ("1234567890123456", "discord_id"),
                ("1" * 21, "discord_id"), ("1234567890123456x",
                                             "discord_id")):
            with self.subTest(value=value, kind=kind):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(value, kind)
        self.assertEqual(Tdox.validate_target("8.8.8.8", "ip"), "8.8.8.8")
        self.assertEqual(
            Tdox.validate_target("2001:4860:4860::8888", "ip"),
            "2001:4860:4860::8888")
        for bad in ("192.168.1.1", "10.0.0.5", "127.0.0.1", "::1",
                    "fe80::1", "169.254.1.1", "192.0.2.1", "999.1.1.1",
                    "not-an-ip"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "ip")
        for good in ("example.com", "Sub.Example.CO.UK"):
            self.assertEqual(Tdox.validate_target(good, "domain"), good)
        for bad in ("localhost", "-bad.com", "bad-.com", "a..com",
                    "example", "example.c", "example.com.",
                    "a" * 64 + ".com"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "domain")
        self.assertEqual(
            Tdox.validate_target("+1 (415) 555-0100", "phone"),
            "+14155550100")
        for bad in ("+123", "abc"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "phone")
        eth = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
        btc = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        self.assertEqual(Tdox.validate_target(eth, "wallet"), eth)
        self.assertEqual(Tdox.validate_target(btc, "wallet"), btc)
        for bad in ("0x123", "notawallet", "bc1short",
                    "0x" + "zz" * 20):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "wallet")
        for good in ("https://example.com/path?q=1", "http://a.bc"):
            self.assertEqual(Tdox.validate_target(good, "url"), good)
        for bad in ("ftp://x.test", "example.com", "http://a.b",
                    "https://exa mple.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Tdox.validate_target(bad, "url")
        with self.assertRaises(ValueError) as ctx:
            Tdox.validate_target("x", "nope")
        self.assertIn("unknown target type", str(ctx.exception))

    def test_normalize_phone_fallback_rules(self):
        with mock.patch.object(Tdox, "phonenumbers", None):
            info = Tdox.normalize_phone("+358 40 1234567")
            self.assertEqual(info["e164"], "+358401234567")
            self.assertTrue(info["valid"])
            self.assertEqual(info["country"], "FI")
            self.assertEqual(info["carrier"], "")
            self.assertEqual(info["timezones"], [])
            self.assertIn("phonenumbers", info["note"])
            info = Tdox.normalize_phone("+1 (415) 555-0100")
            self.assertEqual(info["e164"], "+14155550100")
            self.assertEqual(info["country"], "US/CA")
            self.assertTrue(info["valid"])
            info = Tdox.normalize_phone("+44 20 7946 0958")
            self.assertEqual(info["country"], "GB")
            info = Tdox.normalize_phone("040 123 4567", "fi")
            self.assertEqual(info["input"], "040 123 4567")
            self.assertEqual(info["region"], "FI")
            self.assertTrue(info["valid"])
            info = Tdox.normalize_phone("+123")
            self.assertFalse(info["valid"])
            self.assertEqual(info["e164"], "+123")
            info = Tdox.normalize_phone("abc")
            self.assertFalse(info["valid"])
            self.assertEqual(info["e164"], "+")
            info = Tdox.normalize_phone(None)
            self.assertEqual(info["input"], "")
            self.assertFalse(info["valid"])

    def test_normalize_phone_fallback_region_matches_country(self):
        with mock.patch.object(Tdox, "phonenumbers", None):
            info = Tdox.normalize_phone("+358 40 1234567")
        self.assertEqual(info["country"], "FI")
        self.assertEqual(info["region"], "FI")

    def test_email_local_handles(self):
        self.assertEqual(Tdox.email_local_handles("Jane.Doe+tag@Example.com"),
                         ["jane.doe", "janedoe"])
        self.assertEqual(Tdox.email_local_handles("a.b@x.fi"),
                         ["a.b", "a_b"])
        self.assertEqual(Tdox.email_local_handles("alice@x.fi"), ["alice"])
        self.assertEqual(Tdox.email_local_handles("john_doe@x.fi"),
                         ["john_doe"])
        self.assertEqual(Tdox.email_local_handles("UPPER.Case@x.fi"),
                         ["upper.case", "uppercase"])
        for value in ("support@x.fi", "info+news@x.fi", "ab@x.fi", "",
                      None, "a" * 70 + "@x.fi", "no at sign!"):
            with self.subTest(value=value):
                self.assertEqual(Tdox.email_local_handles(value), [])

    def test_extract_emails_filters_and_dedupes(self):
        text = ("Contact: Alice@Site.DEV. logo@2x.png noreply@x.fi "
                "user@example.org user@sub.example.com user@sentry.io "
                "jane.doe+tag@site.fi Jane@site.dev. a@b.js "
                "alice@site.dev; no-reply@site.dev")
        self.assertEqual(Tdox.extract_emails(text), [
            "alice@site.dev", "jane.doe+tag@site.fi", "jane@site.dev"])
        self.assertEqual(Tdox.extract_emails(None), [])
        self.assertEqual(Tdox.extract_emails(""), [])

    def test_extract_ips_global_only(self):
        text = ("8.8.8.8 192.168.1.1 1.1.1.1 999.1.1.1 192.0.2.1 "
                "127.0.0.1 10.0.0.1 172.16.0.1 169.254.1.1 "
                "240.0.0.1 255.255.255.255 0.0.0.0 8.8.8.8 8.8.4.4")
        self.assertEqual(Tdox.extract_ips(text), ["8.8.8.8", "1.1.1.1",
                                                  "8.8.4.4"])
        self.assertEqual(Tdox.extract_ips(None), [])
        self.assertEqual(Tdox.extract_ips("no addresses here"), [])


if __name__ == "__main__":
    unittest.main()

