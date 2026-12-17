"""Tests for the interactive console menu (v68)."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import Tdox  # noqa: E402


MENU_ACTIONS = (
    "_new_investigation", "_batch_run", "_monitor", "_open_case",
    "_site_health", "_registry_browser", "_site_audit", "_settings",
    "_token_screen", "_toolbox", "_help_screen", "_about_screen",
)


class DummySession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class MenuTestCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.old = (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.TOKEN_FILE,
                    Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE,
                    Tdox.COLOR)
        Tdox.OUTDIR = self.dir / "data"
        Tdox.OUTDIR.mkdir(parents=True, exist_ok=True)
        Tdox.CASE_DB = Tdox.OUTDIR / "cases.db"
        Tdox.TOKEN_FILE = Tdox.OUTDIR / "discord_token"
        Tdox.SPOTIFY_KEY_FILE = Tdox.OUTDIR / "spotify_key.json"
        Tdox.SPOTIFY_TOKEN_FILE = Tdox.OUTDIR / "spotify_token.json"
        Tdox.COLOR = False
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)
        self.conn = Tdox.db_init()

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        (Tdox.CFG, Tdox.OUTDIR, Tdox.CASE_DB, Tdox.TOKEN_FILE,
         Tdox.SPOTIFY_KEY_FILE, Tdox.SPOTIFY_TOKEN_FILE,
         Tdox.COLOR) = self.old
        self.tmp.cleanup()

    @staticmethod
    def _capture(func, *args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            result = func(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()

    def make_case(self, case_id="c1", target="alice",
                  target_type="username", created="2026-01-01 00:00:00",
                  hits=0):
        case = Tdox.Case(case_id, target, target_type, created)
        for index in range(hits):
            case.hits.append(Tdox.Hit(
                "github", "profile", target,
                confidence=90 if index == 0 else 60))
        return case


class PromptHelperTests(MenuTestCase):

    def test_ask_strips_text_and_returns_none_on_eof_or_interrupt(self):
        with mock.patch("builtins.input", return_value="  alice  "):
            self.assertEqual(Tdox._ask("p › "), "alice")
        with mock.patch("builtins.input", side_effect=EOFError):
            self.assertIsNone(Tdox._ask("p › "))
        with mock.patch("builtins.input",
                        side_effect=KeyboardInterrupt):
            self.assertIsNone(Tdox._ask("p › "))


class ExportMenuTests(MenuTestCase):

    def test_export_menu_runs_all_formats_in_lowercase(self):
        case = self.make_case(hits=2)
        paths = {name: self.dir / ("out." + name)
                 for name in ("json", "csv", "html", "md")}
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["J", "C", "H", "M", "B"]), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "export_case",
                                  return_value=paths["json"]) as ej, \
                mock.patch.object(Tdox, "export_csv",
                                  return_value=paths["csv"]) as ec, \
                mock.patch.object(Tdox, "export_html",
                                  return_value=paths["html"]) as eh, \
                mock.patch.object(Tdox, "export_markdown",
                                  return_value=paths["md"]) as em:
            _, out, _ = self._capture(Tdox._export_menu, self.conn, case)
        ej.assert_called_once_with(case)
        ec.assert_called_once_with(case.hits, target="alice")
        eh.assert_called_once_with(case)
        em.assert_called_once_with(case)
        self.assertEqual(pause.call_count, 4)
        for name in ("json", "csv", "html", "md"):
            self.assertIn("written: " + str(paths[name]), out)

    def test_export_menu_back_and_unknown_actions(self):
        case = self.make_case()
        for value in ("b", "q", "", None):
            with self.subTest(value=value):
                with mock.patch.object(Tdox, "_ask",
                                       return_value=value), \
                        mock.patch.object(Tdox, "_pause") as pause, \
                        mock.patch.object(Tdox, "export_case") as ej, \
                        mock.patch.object(Tdox, "export_csv") as ec, \
                        mock.patch.object(Tdox, "export_html") as eh, \
                        mock.patch.object(Tdox, "export_markdown") as em:
                    _, out, _ = self._capture(
                        Tdox._export_menu, self.conn, case)
                self.assertIn("export: j) json", out)
                self.assertEqual(pause.call_count, 0)
                for item in (ej, ec, eh, em):
                    item.assert_not_called()
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["x", "b"]), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "export_case") as ej:
            self._capture(Tdox._export_menu, self.conn, case)
        self.assertEqual(pause.call_count, 0)
        ej.assert_not_called()

    def test_export_menu_reports_oserror_and_continues(self):
        case = self.make_case()
        csv_path = self.dir / "out.csv"
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["j", "c", "b"]), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "export_case",
                                  side_effect=OSError("disk full")), \
                mock.patch.object(Tdox, "export_csv",
                                  return_value=csv_path):
            _, out, _ = self._capture(Tdox._export_menu, self.conn, case)
        self.assertIn("error: disk full", out)
        self.assertIn("written: " + str(csv_path), out)
        self.assertEqual(pause.call_count, 2)


class CaseActionsTests(MenuTestCase):

    def test_case_actions_back_variants(self):
        case = self.make_case(hits=1)
        for value in ("b", "q", "", None):
            with self.subTest(value=value):
                with mock.patch.object(Tdox, "_ask",
                                       return_value=value), \
                        mock.patch.object(Tdox, "render_board") as board, \
                        mock.patch.object(Tdox, "report") as rep, \
                        mock.patch.object(Tdox, "_export_menu") as export, \
                        mock.patch.object(Tdox, "save_case") as save:
                    _, out, _ = self._capture(
                        Tdox._case_actions, self.conn, case)
                self.assertIn("v) view  r) report  e) export  p) pin",
                              out)
                board.assert_not_called()
                rep.assert_not_called()
                export.assert_not_called()
                save.assert_not_called()

    def test_case_actions_view_report_and_export(self):
        case = self.make_case(hits=1)
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["v", "r", "e", "b"]), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "report") as rep, \
                mock.patch.object(Tdox, "_export_menu") as export, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(
                Tdox._case_actions, self.conn, case)
        board.assert_called_once_with(case)
        rep.assert_called_once_with(case, None)
        export.assert_called_once_with(self.conn, case)
        self.assertEqual(pause.call_count, 1)
        self.assertIn("p) pin", out)

    def test_case_actions_pin_toggles_and_saves(self):
        case = self.make_case(hits=2)
        Tdox.save_case(self.conn, case)
        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["p", "0", "p", "0", "p", "1", "b"]), \
                mock.patch.object(Tdox, "render_board") as board:
            self._capture(Tdox._case_actions, self.conn, case)
        loaded = [item for item in Tdox.load_cases(self.conn)
                  if item.case_id == "c1"][0]
        self.assertEqual(loaded.pins, [1])
        self.assertEqual(board.call_count, 3)

    def test_case_actions_bad_pin_index(self):
        case = self.make_case(hits=1)
        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["p", "abc", "p", None, "b"]), \
                mock.patch.object(Tdox, "save_case") as save, \
                mock.patch.object(Tdox, "render_board") as board:
            _, out, _ = self._capture(
                Tdox._case_actions, self.conn, case)
        self.assertEqual(out.count("bad index"), 2)
        save.assert_not_called()
        board.assert_not_called()

    def test_case_actions_pin_disabled_ignores_pin_command(self):
        # Regression: pin=False hides "p) pin" from the prompt, so typing
        # p must not pin, save or render the case.
        case = self.make_case(hits=1)
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["p", "0", "b"]), \
                mock.patch.object(Tdox, "pin_hit") as pin, \
                mock.patch.object(Tdox, "save_case") as save, \
                mock.patch.object(Tdox, "render_board") as board:
            _, out, _ = self._capture(
                Tdox._case_actions, self.conn, case, pin=False)
        self.assertNotIn("p) pin", out)
        pin.assert_not_called()
        save.assert_not_called()
        board.assert_not_called()


class NewInvestigationTests(MenuTestCase):

    def test_username_flow_updates_and_restores_settings(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            full=False, no_bundle=True, top=7, variants=3)
        case = self.make_case(hits=1)
        stream = Tdox.Stream()
        seen = {}

        def fake_run(conn, target, target_type):
            seen["settings"] = (Tdox.CFG.full, Tdox.CFG.no_bundle,
                                Tdox.CFG.top, Tdox.CFG.variants)
            seen["args"] = (conn, target, target_type)
            return case, stream

        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["", "alice", "", "4", "2", "y"]), \
                mock.patch.object(Tdox, "run_single",
                                  side_effect=fake_run) as run_single, \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "report") as rep, \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            _, out, _ = self._capture(
                Tdox._new_investigation, self.conn)
        self.assertEqual(seen["args"], (self.conn, "alice", "username"))
        self.assertEqual(seen["settings"], (False, False, 4, 2))
        run_single.assert_called_once()
        board.assert_called_once_with(case)
        rep.assert_called_once_with(case, stream)
        self.assertEqual(pause.call_count, 1)
        actions.assert_called_once_with(self.conn, case)
        self.assertEqual(
            (Tdox.CFG.full, Tdox.CFG.no_bundle,
             Tdox.CFG.top, Tdox.CFG.variants),
            (False, True, 7, 3))
        self.assertIn("target   alice  (username)", out)
        self.assertIn("registry bundle · limit 4 · variants 2", out)

    def test_explicit_email_type_uses_full_registry(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            full=False, no_bundle=True, top=0, variants=3)
        case = self.make_case(target="me@example.com", target_type="email")
        stream = Tdox.Stream()
        seen = {}

        def fake_run(conn, target, target_type):
            seen["settings"] = (Tdox.CFG.full, Tdox.CFG.no_bundle,
                                Tdox.CFG.top, Tdox.CFG.variants)
            seen["args"] = (conn, target, target_type)
            return case, stream

        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["2", "me@example.com", "2", "10", "y"]), \
                mock.patch.object(Tdox, "run_single",
                                  side_effect=fake_run), \
                mock.patch.object(Tdox, "render_board"), \
                mock.patch.object(Tdox, "report"), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            _, out, _ = self._capture(
                Tdox._new_investigation, self.conn)
        self.assertEqual(
            seen["args"], (self.conn, "me@example.com", "email"))
        self.assertEqual(seen["settings"], (True, False, 10, 3))
        self.assertIn("this target type uses its own enrichment path", out)
        self.assertEqual(pause.call_count, 1)
        actions.assert_called_once_with(self.conn, case)
        self.assertTrue(Tdox.CFG.no_bundle)

    def test_cancel_and_invalid_target_paths(self):
        with self.subTest(path="empty target"):
            with mock.patch.object(Tdox, "_ask",
                                   side_effect=["1", ""]), \
                    mock.patch.object(Tdox, "run_single") as run_single, \
                    mock.patch.object(Tdox, "_pause") as pause:
                self._capture(Tdox._new_investigation, self.conn)
            run_single.assert_not_called()
            pause.assert_not_called()
        with self.subTest(path="none target"):
            with mock.patch.object(Tdox, "_ask",
                                   side_effect=["1", None]), \
                    mock.patch.object(Tdox, "run_single") as run_single, \
                    mock.patch.object(Tdox, "_pause") as pause:
                self._capture(Tdox._new_investigation, self.conn)
            run_single.assert_not_called()
            pause.assert_not_called()
        with self.subTest(path="start no"):
            with mock.patch.object(
                    Tdox, "_ask",
                    side_effect=["", "alice", "", "", "", "n"]), \
                    mock.patch.object(Tdox, "run_single") as run_single, \
                    mock.patch.object(Tdox, "_pause") as pause:
                self._capture(Tdox._new_investigation, self.conn)
            run_single.assert_not_called()
            pause.assert_not_called()
        with self.subTest(path="invalid target"):
            with mock.patch.object(Tdox, "_ask",
                                   side_effect=["2", "not-an-email"]), \
                    mock.patch.object(Tdox, "run_single") as run_single, \
                    mock.patch.object(Tdox, "_pause") as pause:
                _, out, _ = self._capture(
                    Tdox._new_investigation, self.conn)
            run_single.assert_not_called()
            self.assertEqual(pause.call_count, 1)
            self.assertIn("error: invalid email address", out)

    def test_eof_at_start_prompt_cancels_instead_of_scanning(self):
        # Regression: _ask returns None on EOF/KeyboardInterrupt, while an
        # empty answer means the default "yes". None must not start a scan.
        case = self.make_case()
        stream = Tdox.Stream()
        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["", "alice", "", "", "", None]), \
                mock.patch.object(Tdox, "run_single",
                                  return_value=(case, stream)) as run_single, \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "report") as rep, \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            self._capture(Tdox._new_investigation, self.conn)
        run_single.assert_not_called()
        board.assert_not_called()
        rep.assert_not_called()
        pause.assert_not_called()
        actions.assert_not_called()

    def test_run_single_error_and_interrupt_restore_settings(self):
        case = self.make_case()
        stream = Tdox.Stream()
        for exc, expect_pause in ((RuntimeError("boom"), True),
                                  (KeyboardInterrupt(), False)):
            with self.subTest(exc=type(exc).__name__):
                Tdox.CFG = Tdox.Config(
                    quiet=True, cache_ttl=0, no_banner=True,
                    full=False, no_bundle=True, top=5, variants=2)
                with mock.patch.object(
                        Tdox, "_ask",
                        side_effect=["", "alice", "", "", "", "y"]), \
                        mock.patch.object(Tdox, "run_single",
                                          side_effect=exc), \
                        mock.patch.object(Tdox, "render_board") as board, \
                        mock.patch.object(Tdox, "report") as rep, \
                        mock.patch.object(Tdox, "_pause") as pause, \
                        mock.patch.object(Tdox, "_case_actions") as actions:
                    _, out, _ = self._capture(
                        Tdox._new_investigation, self.conn)
                board.assert_not_called()
                rep.assert_not_called()
                actions.assert_not_called()
                self.assertEqual(
                    (Tdox.CFG.full, Tdox.CFG.no_bundle,
                     Tdox.CFG.top, Tdox.CFG.variants),
                    (False, True, 5, 2))
                if expect_pause:
                    self.assertEqual(pause.call_count, 1)
                    self.assertIn("error: boom", out)
                else:
                    self.assertEqual(pause.call_count, 0)
                    self.assertNotIn("error:", out)


class BatchRunTests(MenuTestCase):

    def test_missing_path_and_no_valid_targets(self):
        Tdox.CFG.input_file = "old.txt"
        for value in (None, ""):
            with self.subTest(path=value):
                with mock.patch.object(Tdox, "_ask", return_value=value), \
                        mock.patch.object(Tdox, "_prepare_targets") as prep, \
                        mock.patch.object(Tdox, "_pause") as pause:
                    self._capture(Tdox._batch_run, self.conn)
                prep.assert_not_called()
                pause.assert_not_called()
                self.assertEqual(Tdox.CFG.input_file, "old.txt")
        empty = self.dir / "empty.txt"
        empty.write_text("# comment\n\n", encoding="utf-8")
        with mock.patch.object(Tdox, "_ask", side_effect=[str(empty)]), \
                mock.patch.object(Tdox, "run_batch") as run_batch, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._batch_run, self.conn)
        run_batch.assert_not_called()
        self.assertEqual(pause.call_count, 1)
        self.assertIn("no valid targets", out)
        self.assertEqual(Tdox.CFG.input_file, "old.txt")
        missing = self.dir / "missing.txt"
        with mock.patch.object(Tdox, "_ask",
                               side_effect=[str(missing)]), \
                mock.patch.object(Tdox, "run_batch") as run_batch, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, err = self._capture(Tdox._batch_run, self.conn)
        run_batch.assert_not_called()
        self.assertEqual(pause.call_count, 1)
        self.assertIn("no valid targets", out)
        self.assertIn("input file error", err)
        self.assertEqual(Tdox.CFG.input_file, "old.txt")

    def test_real_target_file_runs_batch_and_restores_input_file(self):
        target_file = self.dir / "targets.txt"
        target_file.write_text(
            "alice\n# comment\n\nalice\nbad name\nbob\n", encoding="utf-8")
        Tdox.CFG.input_file = "old.txt"
        with mock.patch.object(Tdox, "_ask",
                               side_effect=[str(target_file)]), \
                mock.patch.object(Tdox, "run_batch",
                                  return_value=(0, [])) as run_batch, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, err = self._capture(Tdox._batch_run, self.conn)
        run_batch.assert_called_once_with(
            self.conn, [("alice", "username"), ("bob", "username")])
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(Tdox.CFG.input_file, "old.txt")
        self.assertIn("2 targets", out)
        self.assertIn("exit 0 · 0 cases saved", out)
        self.assertIn("skip bad name", err)

    def test_csv_export_confirmed(self):
        case = self.make_case(target="alice")
        Tdox.CFG.input_file = "old.txt"
        out_path = self.dir / "batch.csv"
        with mock.patch.object(Tdox, "_prepare_targets",
                               return_value=[("alice", "username")]), \
                mock.patch.object(Tdox, "run_batch",
                                  return_value=(0, [(case, None)])), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=[str(self.dir / "in.txt"),
                                               "y"]), \
                mock.patch.object(Tdox, "export_batch_csv",
                                  return_value=out_path) as export, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._batch_run, self.conn)
        self.assertEqual(export.call_count, 1)
        cases_arg, path_arg = export.call_args[0]
        self.assertEqual(cases_arg, [(case, None)])
        self.assertEqual(path_arg.parent, Tdox.OUTDIR)
        self.assertRegex(path_arg.name, r"^batch-\d{8}-\d{6}\.csv$")
        self.assertIn("written: " + str(out_path), out)
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(Tdox.CFG.input_file, "old.txt")

    def test_csv_export_declined_and_no_cases(self):
        case = self.make_case()
        for answer, cases in (("n", [(case, None)]), ("", [(case, None)])):
            with self.subTest(answer=answer):
                with mock.patch.object(
                        Tdox, "_prepare_targets",
                        return_value=[("alice", "username")]), \
                        mock.patch.object(Tdox, "run_batch",
                                          return_value=(0, cases)), \
                        mock.patch.object(
                            Tdox, "_ask",
                            side_effect=[str(self.dir / "in.txt"),
                                         answer]), \
                        mock.patch.object(
                            Tdox, "export_batch_csv") as export, \
                        mock.patch.object(Tdox, "_pause") as pause:
                    self._capture(Tdox._batch_run, self.conn)
                export.assert_not_called()
                self.assertEqual(pause.call_count, 1)
        with mock.patch.object(Tdox, "_prepare_targets",
                               return_value=[("alice", "username")]), \
                mock.patch.object(Tdox, "run_batch",
                                  return_value=(0, [])), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=[str(self.dir / "in.txt")]), \
                mock.patch.object(Tdox, "export_batch_csv") as export, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._batch_run, self.conn)
        export.assert_not_called()
        self.assertIn("0 cases saved", out)
        self.assertEqual(pause.call_count, 1)

    def test_exception_and_keyboard_interrupt_restore_input_file(self):
        for exc, expect_pause in ((RuntimeError("boom"), True),
                                  (KeyboardInterrupt(), False)):
            with self.subTest(exc=type(exc).__name__):
                Tdox.CFG.input_file = "old.txt"
                with mock.patch.object(
                        Tdox, "_prepare_targets",
                        return_value=[("alice", "username")]), \
                        mock.patch.object(Tdox, "run_batch",
                                          side_effect=exc), \
                        mock.patch.object(
                            Tdox, "_ask",
                            side_effect=[str(self.dir / "in.txt")]), \
                        mock.patch.object(Tdox, "_pause") as pause:
                    _, out, _ = self._capture(Tdox._batch_run, self.conn)
                self.assertEqual(Tdox.CFG.input_file, "old.txt")
                if expect_pause:
                    self.assertEqual(pause.call_count, 1)
                    self.assertIn("error: boom", out)
                else:
                    self.assertEqual(pause.call_count, 0)
                    self.assertNotIn("error:", out)


class MonitorTests(MenuTestCase):

    def test_missing_and_invalid_target(self):
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["1", ""]), \
                mock.patch.object(Tdox, "run_watch") as watch, \
                mock.patch.object(Tdox, "_pause") as pause:
            self._capture(Tdox._monitor, self.conn)
        watch.assert_not_called()
        pause.assert_not_called()
        with mock.patch.object(Tdox, "_ask",
                               side_effect=["2", "bad-email"]), \
                mock.patch.object(Tdox, "run_watch") as watch, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._monitor, self.conn)
        watch.assert_not_called()
        self.assertEqual(pause.call_count, 1)
        self.assertIn("error: invalid email address", out)

    def test_valid_run_sets_flags_and_restores(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            watch=None, diff=False, webhook=None)
        seen = {}

        def fake_watch(conn, target, target_type):
            seen.update(conn=conn, target=target, target_type=target_type,
                        watch=Tdox.CFG.watch, diff=Tdox.CFG.diff,
                        webhook=Tdox.CFG.webhook)
            return 0

        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["", "alice", "60",
                             "https://hook.test/x"]), \
                mock.patch.object(Tdox, "run_watch",
                                  side_effect=fake_watch) as watch, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._monitor, self.conn)
        watch.assert_called_once()
        self.assertEqual(seen, {
            "conn": self.conn, "target": "alice",
            "target_type": "username", "watch": 60.0,
            "diff": True, "webhook": "https://hook.test/x"})
        self.assertEqual(pause.call_count, 1)
        self.assertIn("watching alice every 60s", out)
        self.assertEqual(
            (Tdox.CFG.watch, Tdox.CFG.diff, Tdox.CFG.webhook),
            (None, False, None))

    def test_explicit_type_default_interval_and_cleared_webhook(self):
        for value in ("off", "none", "-"):
            with self.subTest(webhook=value):
                Tdox.CFG = Tdox.Config(
                    quiet=True, cache_ttl=0, no_banner=True,
                    watch=None, diff=False, webhook="https://old.test/x")
                seen = {}

                def fake_watch(conn, target, target_type):
                    seen.update(target=target, target_type=target_type,
                                watch=Tdox.CFG.watch, diff=Tdox.CFG.diff,
                                webhook=Tdox.CFG.webhook)
                    return 0

                with mock.patch.object(
                        Tdox, "_ask",
                        side_effect=["3", "123456789012345678",
                                     "", value]), \
                        mock.patch.object(Tdox, "run_watch",
                                          side_effect=fake_watch), \
                        mock.patch.object(Tdox, "_pause") as pause:
                    self._capture(Tdox._monitor, self.conn)
                self.assertEqual(seen, {
                    "target": "123456789012345678",
                    "target_type": "discord_id", "watch": 300.0,
                    "diff": True, "webhook": ""})
                self.assertEqual(pause.call_count, 1)
                self.assertEqual(Tdox.CFG.webhook, "https://old.test/x")

    def test_invalid_interval_and_invalid_webhook(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            watch=None, diff=False, webhook=None)
        seen = {}

        def fake_watch(conn, target, target_type):
            seen["watch"] = Tdox.CFG.watch
            seen["webhook"] = Tdox.CFG.webhook
            return 0

        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["", "alice", "abc", "ftp://bad/x"]), \
                mock.patch.object(Tdox, "run_watch",
                                  side_effect=fake_watch), \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._monitor, self.conn)
        self.assertEqual(seen, {"watch": 300.0, "webhook": ""})
        self.assertIn("keep 300", out)
        self.assertIn("webhook must be http(s)", out)
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(Tdox.CFG.watch, None)

    def test_empty_webhook_keeps_existing(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            watch=None, diff=False, webhook="https://keep.test/x")
        seen = {}

        def fake_watch(conn, target, target_type):
            seen.update(watch=Tdox.CFG.watch, webhook=Tdox.CFG.webhook)
            return 0

        with mock.patch.object(
                Tdox, "_ask", side_effect=["", "alice", "10", ""]), \
                mock.patch.object(Tdox, "run_watch",
                                  side_effect=fake_watch), \
                mock.patch.object(Tdox, "_pause") as pause:
            self._capture(Tdox._monitor, self.conn)
        self.assertEqual(seen, {
            "watch": 10.0, "webhook": "https://keep.test/x"})
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(Tdox.CFG.webhook, "https://keep.test/x")

    def test_keyboard_interrupt_is_caught_and_settings_restored(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            watch=None, diff=False, webhook=None)
        with mock.patch.object(
                Tdox, "_ask", side_effect=["", "alice", "30", ""]), \
                mock.patch.object(Tdox, "run_watch",
                                  side_effect=KeyboardInterrupt), \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._monitor, self.conn)
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(
            (Tdox.CFG.watch, Tdox.CFG.diff, Tdox.CFG.webhook),
            (None, False, None))
        self.assertIn("watching alice every 30s", out)


class OpenCaseTests(MenuTestCase):

    def test_no_cases_and_query_no_match(self):
        with mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._open_case, self.conn)
        self.assertIn("no matching cases", out)
        self.assertEqual(pause.call_count, 1)
        Tdox.save_case(self.conn, self.make_case(target="alice"))
        with mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(
                Tdox._open_case, self.conn, "zzz")
        self.assertIn("no matching cases", out)
        self.assertEqual(pause.call_count, 1)

    def test_query_filter_and_back_variants(self):
        Tdox.save_case(self.conn, self.make_case(
            case_id="c1", target="alice", created="2026-01-01 00:00:00",
            hits=2))
        Tdox.save_case(self.conn, self.make_case(
            case_id="c2", target="bob", target_type="email",
            created="2026-01-02 00:00:00", hits=1))
        with mock.patch.object(Tdox, "_ask", return_value="b") as ask:
            _, out, _ = self._capture(
                Tdox._open_case, self.conn, "BOB")
        self.assertIn("bob", out)
        self.assertNotIn("alice", out)
        self.assertIn("page 1/1", out)
        self.assertEqual(ask.call_count, 1)
        for value in ("b", "q", "", None):
            with self.subTest(value=value):
                with mock.patch.object(
                        Tdox, "_ask", return_value=value), \
                        mock.patch.object(
                            Tdox, "render_board") as board, \
                        mock.patch.object(
                            Tdox, "_case_actions") as actions:
                    self._capture(Tdox._open_case, self.conn)
                board.assert_not_called()
                actions.assert_not_called()

    def test_pagination_moves_between_pages(self):
        for index in range(1, 14):
            Tdox.save_case(self.conn, self.make_case(
                case_id="c%02d" % index, target="u%02d" % index,
                created="2026-01-%02d 00:00:00" % index))
        with mock.patch.object(
                Tdox, "_ask", side_effect=["n", "n", "p", "b"]):
            _, out, _ = self._capture(Tdox._open_case, self.conn)
        self.assertEqual(out.count("page 1/2"), 2)
        self.assertEqual(out.count("page 2/2"), 2)
        self.assertIn("u13", out)
        self.assertIn("u01", out)

    def test_invalid_non_numeric_selections_are_ignored(self):
        Tdox.save_case(self.conn, self.make_case(
            case_id="c1", target="alice"))
        Tdox.save_case(self.conn, self.make_case(
            case_id="c2", target="bob", created="2026-01-02 00:00:00"))
        with mock.patch.object(
                Tdox, "_ask", side_effect=["99", "abc", "0.5", "b"]), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            self._capture(Tdox._open_case, self.conn)
        board.assert_not_called()
        actions.assert_not_called()

    def test_zero_and_negative_numbers_do_not_select_cases(self):
        # Regression: int(choice) - 1 makes "0" select cases[-1] and
        # negative numbers select from the end. Only 1..N are valid.
        Tdox.save_case(self.conn, self.make_case(
            case_id="c1", target="alice"))
        Tdox.save_case(self.conn, self.make_case(
            case_id="c2", target="bob", created="2026-01-02 00:00:00"))
        with mock.patch.object(
                Tdox, "_ask", side_effect=["0", "-1", "b"]), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            self._capture(Tdox._open_case, self.conn)
        board.assert_not_called()
        actions.assert_not_called()

    def test_selecting_a_case_renders_and_runs_actions(self):
        Tdox.save_case(self.conn, self.make_case(
            case_id="c1", target="alice", created="2026-01-01 00:00:00"))
        Tdox.save_case(self.conn, self.make_case(
            case_id="c2", target="bob", created="2026-01-02 00:00:00"))
        with mock.patch.object(
                Tdox, "_ask", side_effect=["2", "b"]), \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            self._capture(Tdox._open_case, self.conn)
        board.assert_called_once()
        self.assertEqual(board.call_args[0][0].target, "alice")
        actions.assert_called_once()
        self.assertEqual(actions.call_args[0][0], self.conn)
        self.assertEqual(actions.call_args[0][1].target, "alice")

    def test_search_slash_recurses_with_query(self):
        Tdox.save_case(self.conn, self.make_case(
            case_id="c1", target="alice", created="2026-01-01 00:00:00"))
        Tdox.save_case(self.conn, self.make_case(
            case_id="c2", target="bob", created="2026-01-02 00:00:00"))
        with mock.patch.object(
                Tdox, "_ask",
                side_effect=["/", "bob", "1", "b"]) as ask, \
                mock.patch.object(Tdox, "render_board") as board, \
                mock.patch.object(Tdox, "_case_actions") as actions:
            self._capture(Tdox._open_case, self.conn)
        board.assert_called_once()
        self.assertEqual(board.call_args[0][0].target, "bob")
        actions.assert_called_once()
        self.assertEqual(actions.call_args[0][1].target, "bob")
        prompts = [call[0][0] for call in ask.call_args_list]
        self.assertTrue(any("search" in prompt for prompt in prompts))


class SiteHealthTests(MenuTestCase):

    def test_empty_and_sorted_site_stats(self):
        with mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._site_health, self.conn)
        self.assertIn("no site statistics yet", out)
        self.assertEqual(pause.call_count, 1)
        rows = (
            ("alpha", 10, 5, "timeout"),
            ("beta", 5, 4, "ok"),
            ("gamma", 0, 0, ""),
        )
        self.conn.executemany(
            "INSERT INTO site_stats (name, checked, hits, last_reason, "
            "last_checked) VALUES (?, ?, ?, ?, ?)",
            [(name, checked, hits, reason, "2026-01-01")
             for name, checked, hits, reason in rows])
        self.conn.commit()
        with mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._site_health, self.conn)
        self.assertLess(out.index("beta"), out.index("alpha"))
        self.assertLess(out.index("alpha"), out.index("gamma"))
        self.assertIn("80%", out)
        self.assertIn("50%", out)
        self.assertIn("timeout", out)
        self.assertEqual(pause.call_count, 1)

    def test_at_most_30_rows_are_shown(self):
        rows = [("site%02d" % index, 10, 100 - index, "ok")
                for index in range(35)]
        self.conn.executemany(
            "INSERT INTO site_stats (name, checked, hits, last_reason, "
            "last_checked) VALUES (?, ?, ?, ?, ?)",
            [(name, checked, hits, reason, "2026-01-01")
             for name, checked, hits, reason in rows])
        self.conn.commit()
        with mock.patch.object(Tdox, "_pause"):
            _, out, _ = self._capture(Tdox._site_health, self.conn)
        self.assertIn("site00", out)
        self.assertIn("site29", out)
        for name in ("site30", "site31", "site34"):
            self.assertNotIn(name, out)


class RegistryBrowserTests(MenuTestCase):

    def _sites(self):
        return [
            {"name": "alpha", "category": "code",
             "url_tpl": "https://github.com/{u}"},
            {"name": "beta", "category": "music",
             "url_tpl": "https://open.spotify.com/user/{u}"},
            {"name": "gamma", "category": "music",
             "url_tpl": "https://soundcloud.com/{u}"},
        ]

    def test_errors_and_empty_registry(self):
        with mock.patch.object(Tdox, "collect_sites",
                               side_effect=RuntimeError("boom")), \
                mock.patch.object(Tdox, "_ask") as ask, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._registry_browser)
        self.assertIn("error: boom", out)
        self.assertEqual(pause.call_count, 1)
        ask.assert_not_called()
        with mock.patch.object(Tdox, "collect_sites",
                               return_value=[]), \
                mock.patch.object(Tdox, "_ask") as ask, \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._registry_browser)
        self.assertIn("no sites", out)
        self.assertEqual(pause.call_count, 1)
        ask.assert_not_called()

    def test_summary_and_filters(self):
        sites = self._sites()
        with mock.patch.object(Tdox, "collect_sites",
                               return_value=sites) as collect, \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["", "b"]):
            _, out, _ = self._capture(Tdox._registry_browser)
        collect.assert_called_once_with(apply_top=False)
        self.assertIn("3 sites · music 2 · code 1", out)
        for name in ("alpha", "beta", "gamma"):
            self.assertIn(name, out)
        self.assertIn("page 1/1", out)
        for query, expected_count, present, absent in (
                ("beta", 1, "beta", "alpha"),
                ("music", 2, "gamma", "alpha"),
                ("github", 1, "alpha", "beta")):
            with self.subTest(query=query):
                with mock.patch.object(Tdox, "collect_sites",
                                       return_value=sites), \
                        mock.patch.object(Tdox, "_ask",
                                          side_effect=[query, "b"]):
                    _, out, _ = self._capture(Tdox._registry_browser)
                self.assertIn("%d match" % expected_count, out)
                self.assertIn(present, out)
                self.assertNotIn(absent, out)

    def test_pagination_and_default_back(self):
        sites = [{"name": "site%02d" % index, "category": "other",
                  "url_tpl": "https://example.test/%d/{u}" % index}
                 for index in range(18)]
        with mock.patch.object(Tdox, "collect_sites",
                               return_value=sites), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["", "n", "p", "b"]):
            _, out, _ = self._capture(Tdox._registry_browser)
        self.assertEqual(out.count("page 1/2"), 2)
        self.assertEqual(out.count("page 2/2"), 1)
        self.assertIn("site17", out)
        for value in (None, "", "x"):
            with self.subTest(back=value):
                with mock.patch.object(Tdox, "collect_sites",
                                       return_value=sites), \
                        mock.patch.object(Tdox, "_ask",
                                          return_value=value) as ask:
                    _, out, _ = self._capture(Tdox._registry_browser)
                self.assertEqual(ask.call_count, 2)
                self.assertIn("page 1/2", out)

    def test_no_matches_returns_after_filter(self):
        with mock.patch.object(Tdox, "collect_sites",
                               return_value=self._sites()), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["zzz"]) as ask:
            _, out, _ = self._capture(Tdox._registry_browser)
        self.assertIn("0 match", out)
        self.assertEqual(ask.call_count, 1)


class SiteAuditTests(MenuTestCase):

    def test_count_prompt_default_bounds_and_audit(self):
        calls = []

        async def fake_audit(limit):
            calls.append(limit)
            return 0

        for raw, expected, note in (
                ("", 10, None),
                ("25", 25, None),
                ("999", 10, "keep 10 (range 1-100)")):
            with self.subTest(raw=raw):
                del calls[:]
                with mock.patch.object(Tdox, "audit_wmn",
                                       side_effect=fake_audit), \
                        mock.patch.object(Tdox, "_ask",
                                          return_value=raw), \
                        mock.patch.object(Tdox, "_pause") as pause:
                    _, out, _ = self._capture(Tdox._site_audit)
                self.assertEqual(calls, [expected])
                self.assertEqual(pause.call_count, 1)
                if note:
                    self.assertIn(note, out)

    def test_exception_and_keyboard_interrupt(self):
        async def boom(limit):
            raise RuntimeError("boom")

        with mock.patch.object(Tdox, "audit_wmn",
                               side_effect=boom), \
                mock.patch.object(Tdox, "_ask", return_value="5"), \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._site_audit)
        self.assertIn("error: boom", out)
        self.assertEqual(pause.call_count, 1)
        audit_mock = mock.MagicMock(return_value=None)
        with mock.patch.object(Tdox, "asyncio") as fake_asyncio, \
                mock.patch.object(Tdox, "audit_wmn", audit_mock), \
                mock.patch.object(Tdox, "_ask", return_value="5"), \
                mock.patch.object(Tdox, "_pause") as pause:
            fake_asyncio.run.side_effect = KeyboardInterrupt
            _, out, _ = self._capture(Tdox._site_audit)
        audit_mock.assert_called_once_with(5)
        self.assertEqual(pause.call_count, 0)
        self.assertNotIn("error:", out)


class ToolboxTests(MenuTestCase):

    def test_unknown_and_incompatible_tools(self):
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(
                    Tdox, "_ask",
                    side_effect=["nope", "steam", "8.8.8.8", ""]), \
                mock.patch.object(Tdox, "run_tool") as run_tool:
            _, out, _ = self._capture(Tdox._toolbox)
        run_tool.assert_not_called()
        self.assertIn("unknown tool", out)
        self.assertIn("this tool takes username, steam", out)
        self.assertEqual(pause.call_count, 2)

    def test_coerces_single_kind_and_uses_explicit_kind(self):
        url = "https://open.spotify.com/user/alice"
        for kind, tool, target, expected in (
                ("ip", "github", "alice",
                 ("github", "alice", "username")),
                ("url", "spotify", url, ("spotify", url, "url")),
                (None, "github", "octocat",
                 ("github", "octocat", "username"))):
            with self.subTest(kind=kind, tool=tool):
                Tdox.CFG = Tdox.Config(
                    quiet=True, cache_ttl=0, no_banner=True,
                    target_type=kind)
                with mock.patch.object(Tdox, "_screen"), \
                        mock.patch.object(Tdox, "_pause"), \
                        mock.patch.object(
                            Tdox, "_ask",
                            side_effect=[tool, target, ""]), \
                        mock.patch.object(Tdox, "run_tool") as run_tool:
                    self._capture(Tdox._toolbox)
                run_tool.assert_called_once_with(*expected)

    def test_invalid_target_and_run_errors(self):
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(
                    Tdox, "_ask",
                    side_effect=["github", "bad name",
                                 "github", "alice",
                                 "github", "alice"]), \
                mock.patch.object(
                    Tdox, "run_tool",
                    side_effect=[RuntimeError("boom"),
                                 KeyboardInterrupt]) as run_tool:
            _, out, _ = self._capture(Tdox._toolbox)
        self.assertEqual(run_tool.call_count, 2)
        self.assertEqual(run_tool.call_args_list,
                         [mock.call("github", "alice", "username")] * 2)
        self.assertIn("error: username must be", out)
        self.assertIn("error: boom", out)
        self.assertEqual(pause.call_count, 2)


class TokenScreenTests(MenuTestCase):

    def test_status_masking_and_back_variants(self):
        token = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAuYWJj.def"
        for value in ("b", "q", "", None, "B"):
            with self.subTest(value=value):
                with mock.patch.object(Tdox, "discord_token",
                                       return_value=None), \
                        mock.patch.object(Tdox, "discord_token_source",
                                          return_value=""), \
                        mock.patch.object(Tdox, "_ask",
                                          return_value=value), \
                        mock.patch.object(Tdox, "_pause") as pause, \
                        mock.patch.object(
                            Tdox, "find_token_command") as find:
                    _, out, _ = self._capture(Tdox._token_screen)
                self.assertIn("no token: discord id checks run in "
                              "public mode only", out)
                self.assertEqual(pause.call_count, 0)
                find.assert_not_called()
        with mock.patch.object(Tdox, "discord_token",
                               return_value=token), \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value="env"), \
                mock.patch.object(Tdox, "_ask", return_value="b"), \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._token_screen)
        self.assertIn("saved: " + Tdox.mask_token(token) + " (from env)",
                      out)
        self.assertNotIn(token, out)
        self.assertEqual(pause.call_count, 0)

    def test_find_paste_and_forget_dispatch(self):
        for choice, name, call_args in (
                ("1", "find_token_command", ()),
                ("2", "save_token_command", ("",)),
                ("4", "forget_token_command", ())):
            with self.subTest(choice=choice):
                with mock.patch.object(Tdox, "discord_token",
                                       return_value=None), \
                        mock.patch.object(Tdox, "discord_token_source",
                                          return_value=""), \
                        mock.patch.object(Tdox, "_ask",
                                          return_value=choice), \
                        mock.patch.object(Tdox, "_pause") as pause, \
                        mock.patch.object(
                            Tdox, "find_token_command") as find, \
                        mock.patch.object(
                            Tdox, "save_token_command") as save, \
                        mock.patch.object(
                            Tdox, "forget_token_command") as forget:
                    self._capture(Tdox._token_screen)
                mocks = {"find_token_command": find,
                         "save_token_command": save,
                         "forget_token_command": forget}
                for key, item in mocks.items():
                    if key == name:
                        item.assert_called_once_with(*call_args)
                    else:
                        item.assert_not_called()
                self.assertEqual(pause.call_count, 1)

    def test_check_without_token_and_unknown_choice(self):
        with mock.patch.object(Tdox, "discord_token",
                               return_value=None), \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["3"]), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(
                    Tdox.aiohttp, "ClientSession",
                    side_effect=AssertionError("network")):
            _, out, _ = self._capture(Tdox._token_screen)
        self.assertIn("no token saved", out)
        self.assertEqual(pause.call_count, 1)
        with mock.patch.object(Tdox, "discord_token",
                               return_value=None), \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["x"]), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "find_token_command") as find, \
                mock.patch.object(Tdox, "save_token_command") as save, \
                mock.patch.object(Tdox, "forget_token_command") as forget:
            self._capture(Tdox._token_screen)
        self.assertEqual(pause.call_count, 1)
        find.assert_not_called()
        save.assert_not_called()
        forget.assert_not_called()

    def test_check_saved_token_valid_and_invalid(self):
        token = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAuYWJj.def"
        for answer, text in (
                ({"id": "123", "username": "alice"},
                 "token ok: alice (id 123)"),
                (None, "token is not valid now; paste a fresh one")):
            with self.subTest(answer=answer):
                async def fake_whoami(session, value):
                    return answer

                with mock.patch.object(Tdox, "discord_token",
                                       return_value=token), \
                        mock.patch.object(Tdox, "discord_token_source",
                                          return_value="flag"), \
                        mock.patch.object(Tdox, "_ask",
                                          side_effect=["3"]), \
                        mock.patch.object(Tdox, "_pause") as pause, \
                        mock.patch.object(
                            Tdox.aiohttp, "ClientSession",
                            lambda *a, **k: DummySession()), \
                        mock.patch.object(
                            Tdox, "_discord_whoami",
                            side_effect=fake_whoami) as whoami:
                    _, out, _ = self._capture(Tdox._token_screen)
                self.assertIn(text, out)
                self.assertEqual(pause.call_count, 1)
                whoami.assert_called_once()
                self.assertEqual(whoami.call_args[0][1], token)


class SettingsTests(MenuTestCase):

    def test_back_variants(self):
        for value in ("b", "q", "", None, "B"):
            with self.subTest(value=value):
                with mock.patch.object(Tdox, "_screen"), \
                        mock.patch.object(Tdox, "_ask",
                                          return_value=value), \
                        mock.patch.object(Tdox, "init_color") as init:
                    self._capture(Tdox._settings)
                init.assert_not_called()

    def test_toggles_and_token_shortcuts(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            full=False, no_bundle=True, fast=False, no_color=False,
            offline=False)
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(
                    Tdox, "_ask",
                    side_effect=["1", "2", "3", "9", "d", "10", "b"]), \
                mock.patch.object(Tdox, "init_color") as init, \
                mock.patch.object(Tdox, "_token_screen") as token_screen:
            self._capture(Tdox._settings)
        self.assertTrue(Tdox.CFG.full)
        self.assertFalse(Tdox.CFG.no_bundle)
        self.assertTrue(Tdox.CFG.fast)
        self.assertTrue(Tdox.CFG.no_color)
        self.assertTrue(Tdox.CFG.offline)
        init.assert_called_once_with()
        self.assertEqual(token_screen.call_count, 2)

    def test_auto_update_toggle_is_shown_and_saved(self):
        Tdox.write_updater_state({"enabled": True})
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["u", "u", "b"]), \
                mock.patch.object(Tdox, "auto_update_command",
                                  wraps=Tdox.auto_update_command) as command, \
                mock.patch.object(Tdox, "maybe_auto_update"):
            _, out, _ = self._capture(Tdox._settings)
        self.assertIn("u auto-update    on", out)
        self.assertEqual([call.args[0] for call in command.call_args_list],
                         ["off", "on"])
        self.assertTrue(Tdox.read_updater_state()["enabled"])

    def test_numeric_values_and_timeout_validation(self):
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            top=0, variants=0, concurrency=16, timeout=12.0)
        answers = [
            "4", "25", "5", "3", "6", "32",
            "7", "30.5", "7", "999", "7", "abc", "7", "",
            "7", "1.5", "7", "120.0", "7", "0", "b",
        ]
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=answers):
            self._capture(Tdox._settings)
        self.assertEqual(Tdox.CFG.top, 25)
        self.assertEqual(Tdox.CFG.variants, 3)
        self.assertEqual(Tdox.CFG.concurrency, 32)
        self.assertEqual(Tdox.CFG.timeout, 120.0)

    def test_webhook_paths(self):
        cases = (
            (None, ["8", "https://hook.test/x", "b"], "set",
             "https://hook.test/x"),
            ("https://old.test/x", ["8", "off", "b"], "clear", None),
            ("https://old.test/x", ["8", "none", "b"], "clear", None),
            ("https://old.test/x", ["8", "-", "b"], "clear", None),
            ("https://old.test/x", ["8", "", "b"], "clear", None),
        )
        for old, answers, mode, expected in cases:
            with self.subTest(old=old, answers=answers):
                Tdox.CFG = Tdox.Config(
                    quiet=True, cache_ttl=0, no_banner=True,
                    webhook=old)
                with mock.patch.object(Tdox, "_screen"), \
                        mock.patch.object(Tdox, "_ask",
                                          side_effect=answers), \
                        mock.patch.object(Tdox, "_pause") as pause:
                    self._capture(Tdox._settings)
                self.assertEqual(Tdox.CFG.webhook, expected)
                self.assertEqual(pause.call_count, 0)
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            webhook="https://old.test/x")
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["8", "ftp://bad", "b"]), \
                mock.patch.object(Tdox, "_pause") as pause:
            _, out, _ = self._capture(Tdox._settings)
        self.assertEqual(Tdox.CFG.webhook, "https://old.test/x")
        self.assertEqual(pause.call_count, 1)
        self.assertIn("webhook must be an http(s) URL", out)
        Tdox.CFG = Tdox.Config(
            quiet=True, cache_ttl=0, no_banner=True,
            webhook="https://old.test/x")
        with mock.patch.object(Tdox, "_screen"), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["8", None]) as ask, \
                mock.patch.object(Tdox, "_pause") as pause:
            self._capture(Tdox._settings)
        self.assertEqual(Tdox.CFG.webhook, "https://old.test/x")
        self.assertEqual(pause.call_count, 0)
        self.assertEqual(ask.call_count, 2)


class HelpAndAboutTests(MenuTestCase):

    def test_help_and_about_screens(self):
        with mock.patch.object(Tdox, "_pause") as pause:
            _, help_out, _ = self._capture(Tdox._help_screen)
        for text in ("CLI examples", "Menu keys", "Exit codes",
                     "Targets", "Registries", "--save-token",
                     "130 interrupt",
                     "bundle %d" % len(Tdox.BUNDLED)):
            self.assertIn(text, help_out)
        self.assertEqual(pause.call_count, 1)
        with mock.patch.object(Tdox, "_pause") as pause:
            _, about_out, _ = self._capture(Tdox._about_screen)
        for text in ("TDOX %s" % Tdox.VERSION, "data dir",
                     str(Tdox.OUTDIR), str(Tdox.CASE_DB),
                     "%d single-run tools" % len(Tdox.TOOLKIT),
                     "%d bundled sites" % len(Tdox.BUNDLED),
                     "permission"):
            self.assertIn(text, about_out)
        self.assertEqual(pause.call_count, 1)


class MenuTests(MenuTestCase):

    def test_exit_keys_and_overview(self):
        with mock.patch.multiple(
                Tdox, **{name: mock.DEFAULT for name in MENU_ACTIONS}
        ) as actions, \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_ask",
                                  return_value="q") as ask:
            _, out, _ = self._capture(Tdox.menu, self.conn)
        self.assertEqual(ask.call_count, 1)
        for item in actions.values():
            item.assert_not_called()
        for text in ("TDOX %s · console" % Tdox.VERSION, "SCAN",
                     "cases      0 in 0 targets · 0 hits",
                     "registry   bundle (%d)" % len(Tdox.BUNDLED),
                     "discord    no token · d to add · alerts off",
                     "data       " + str(Tdox.OUTDIR)):
            self.assertIn(text, out)
        self.assertNotIn("recent", out)
        for value in (None, "QUIT", "0", "exit", "Q"):
            with self.subTest(value=value):
                with mock.patch.multiple(
                        Tdox,
                        **{name: mock.DEFAULT for name in MENU_ACTIONS}
                ) as mocks, \
                        mock.patch.object(
                            Tdox, "discord_token_source",
                            return_value=""), \
                        mock.patch.object(Tdox, "_ask",
                                          return_value=value):
                    self._capture(Tdox.menu, self.conn)
                for item in mocks.values():
                    item.assert_not_called()

    def test_overview_shows_recent_case_token_and_alerts(self):
        Tdox.save_case(self.conn, self.make_case(
            case_id="c1", target="alice", created="2026-01-01 00:00:00",
            hits=2))
        Tdox.CFG.webhook = "https://hook.test/x"
        with mock.patch.multiple(
                Tdox, **{name: mock.DEFAULT for name in MENU_ACTIONS}
        ) as actions, \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value="env"), \
                mock.patch.object(Tdox, "_ask", return_value="q"):
            _, out, _ = self._capture(Tdox.menu, self.conn)
        self.assertIn("cases      1 in 1 targets · 2 hits", out)
        self.assertIn("token via env", out)
        self.assertIn("alerts on", out)
        self.assertIn("recent", out)
        self.assertIn("alice", out)
        self.assertIn("2026-01-01 00:00", out)
        self.assertNotIn("no token", out)
        for item in actions.values():
            item.assert_not_called()

    def test_dispatches_all_keys_and_aliases(self):
        target_actions = {
            "_new_investigation", "_batch_run", "_monitor", "_open_case",
            "_site_health",
        }
        table = (
            (("1", "n", "new", "NEW"), "_new_investigation", False),
            (("2", "b", "batch"), "_batch_run", False),
            (("3", "m", "monitor"), "_monitor", False),
            (("4", "o", "open"), "_open_case", False),
            (("5", "/", "search"), "_open_case", True),
            (("6", "health"), "_site_health", False),
            (("7", "registry", "sites"), "_registry_browser", False),
            (("8", "audit"), "_site_audit", False),
            (("9", "settings"), "_settings", False),
            (("d", "discord", "token"), "_token_screen", False),
            (("t", "tool", "tools", "toolbox"), "_toolbox", False),
            (("h", "help", "?", "HELP"), "_help_screen", False),
            (("a", "about"), "_about_screen", False),
        )
        for keys, name, search in table:
            for key in keys:
                with self.subTest(key=key):
                    with mock.patch.multiple(
                            Tdox,
                            **{item: mock.DEFAULT
                               for item in MENU_ACTIONS}
                    ) as actions, \
                            mock.patch.object(Tdox, "_screen"), \
                            mock.patch.object(
                                Tdox, "discord_token_source",
                                return_value=""), \
                            mock.patch.object(
                                Tdox, "_ask",
                                side_effect=([key, "alice", "q"]
                                             if search
                                             else [key, "q"])):
                        self._capture(Tdox.menu, self.conn)
                    if search:
                        expected = (self.conn, "alice")
                    elif name in target_actions:
                        expected = (self.conn,)
                    else:
                        expected = ()
                    actions[name].assert_called_once_with(*expected)
                    total = sum(item.call_count
                                for item in actions.values())
                    self.assertEqual(total, 1, key)

    def test_keyboard_interrupt_continues_to_next_prompt(self):
        with mock.patch.object(
                Tdox, "_new_investigation",
                side_effect=KeyboardInterrupt) as action, \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["1", "q"]) as ask:
            _, out, _ = self._capture(Tdox.menu, self.conn)
        action.assert_called_once_with(self.conn)
        self.assertEqual(ask.call_count, 2)
        self.assertIn("TDOX %s · console" % Tdox.VERSION, out)
        self.assertNotIn("error:", out)

    def test_exception_reports_pauses_and_continues_with_debug(self):
        with mock.patch.object(
                Tdox, "_new_investigation",
                side_effect=RuntimeError("boom")), \
                mock.patch.object(Tdox, "discord_token_source",
                                  return_value=""), \
                mock.patch.object(Tdox, "_pause") as pause, \
                mock.patch.object(Tdox, "_ask",
                                  side_effect=["1", "q"]) as ask, \
                mock.patch.dict(os.environ, {"TDOX_DEBUG": "1"}), \
                mock.patch.object(Tdox, "_screen"):
            _, out, err = self._capture(Tdox.menu, self.conn)
        self.assertIn("error: boom", out)
        self.assertIn("Traceback", err)
        self.assertIn("RuntimeError: boom", err)
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(ask.call_count, 2)


if __name__ == "__main__":
    unittest.main()
