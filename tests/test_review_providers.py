from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import analyze_diff
from analysis_service import AnalysisService
from tests.helpers import TempDatabaseTestCase


class ProviderTests(TempDatabaseTestCase):
    def test_cursor_failure_stored_as_error_with_diff_not_raw_diagnostic(self):
        service = AnalysisService(self.db)
        self.addCleanup(service.close)
        failure = subprocess.CompletedProcess([], 1, "", "Model unavailable on Free. sensitive fixture")
        with mock.patch("analysis_service.diff_package", return_value=("fixture diff", None)), \
                mock.patch("analyze_diff._find_agent", return_value="agent"), \
                mock.patch("analyze_diff.subprocess.run", return_value=failure), \
                mock.patch.dict(sys.modules, {"copilot_review": None}):
            self.assertEqual(service.run_poll("pypi", "demo", "2", 1, selected=True,
                                             get_previous=lambda *_: "1"), "error")
        rid = self.db.list_releases()[0][0]["id"]
        row = self.db.get_release(rid)
        self.assertIn("model unavailable", row["error"])
        self.assertNotIn("sensitive fixture", row["error"])
        self.assertEqual((row["provider"], row["model"], self.db.get_diff(rid)),
                         ("cursor", "composer-2-fast", "fixture diff"))

    @unittest.skipIf(sys.version_info < (3, 11), "Copilot provider needs Python 3.11+")
    def test_explicit_copilot_rerun_updates_same_release_without_cursor(self):
        rid = self.add_release("unknown", package="demo", version="2")
        watch = self.db.add_watch("pypi", "demo", "demo", source="ui")
        run = mock.AsyncMock(return_value=("Verdict: benign", "reported-model"))
        with mock.patch.dict(sys.modules, {"copilot_review": SimpleNamespace(review=run)}), \
                mock.patch("analysis_service.registry_versions.get_version_choices",
                           return_value=[{"version": "2", "previous_version": "1"}]), \
                mock.patch("analysis_service.diff_package", return_value=("untrusted fixture", None)), \
                mock.patch("analyze_diff.run_cursor_agent") as cursor:
            service = AnalysisService(self.db, provider="copilot")
            self.addCleanup(service.close)
            self.assertEqual(service.run_manual(watch, "2", False), rid)
            run.assert_not_called()
            self.assertEqual(self.db.get_release(rid)["provider"], "cursor")
            self.assertEqual(service.run_manual(watch, "2", True), rid)
            cursor.assert_not_called()
        report, _, workspace, model, _ = run.await_args.args
        self.assertEqual((report, model), ("untrusted fixture", None))
        self.assertFalse(Path(workspace).exists())
        row = self.db.get_release(rid)
        self.assertEqual((row["status"], row["provider"], row["model"]), ("benign", "copilot", "reported-model"))

    def test_missing_dependency_is_actionable(self):
        reason = "requirements-copilot" if sys.version_info >= (3, 11) else "3.11"
        with mock.patch.dict(sys.modules, {"copilot_review": None}), self.assertRaisesRegex(ValueError, reason):
            AnalysisService(self.db, provider="copilot")

    @unittest.skipIf(sys.version_info < (3, 11), "Copilot provider needs Python 3.11+")
    def test_multipart_preserves_bytes_and_checks_budget_before_first_call(self):
        path = self.tmp / "diff.md"
        # A long UTF-8 line, including characters spanning the byte limit, and CRLF.
        original = ("a" + "\N{EURO SIGN}" * 24 + "\r\n### `f.js`\r\n+value\n").encode()
        path.write_bytes(original)
        run = mock.AsyncMock(return_value=("Verdict: benign\nNo finding.", "model"))
        with mock.patch.dict(sys.modules, {"copilot_review": SimpleNamespace(review=run)}), \
                mock.patch.object(analyze_diff, "MAX_COPILOT_BYTES", 48), \
                mock.patch.object(analyze_diff, "COPILOT_PART_BYTES", 24):
            with self.assertRaisesRegex(analyze_diff.ReviewError, "no review sent"):
                analyze_diff.review_diff(path, provider="copilot", model=None, max_parts=3)
            run.assert_not_called()
            verdict, details, _ = analyze_diff.review_diff(path, provider="copilot", model=None, max_parts=6)
            parts = [call.args[0].encode() for call in run.await_args_list]
            self.assertEqual(b"".join(parts), original)
            self.assertTrue(all(0 < len(part) <= 24 for part in parts))
            self.assertEqual(verdict, "benign")
            self.assertIn(f"Reviewed {len(parts)} of {len(parts)}", details)

    @unittest.skipIf(sys.version_info < (3, 11), "Copilot provider needs Python 3.11+")
    def test_multipart_does_not_hide_unknown_failure_or_malicious_finding(self):
        path = self.tmp / "diff.md"
        path.write_bytes(b"x" * 60)
        benign = ("Verdict: benign", None)
        for replies, expected, count in [
            ([benign, ("uncertain; not Verdict: benign", None), benign], "unknown", 3),
            ([benign, ("Verdict: malicious\nFinding", None)], "malicious", 2),
            ([benign, RuntimeError("quota exceeded")], "error", 2),
        ]:
            run = mock.AsyncMock(side_effect=replies)
            with self.subTest(expected=expected), \
                    mock.patch.dict(sys.modules, {"copilot_review": SimpleNamespace(review=run)}), \
                    mock.patch.object(analyze_diff, "MAX_COPILOT_BYTES", 40), \
                    mock.patch.object(analyze_diff, "COPILOT_PART_BYTES", 20):
                if expected == "error":
                    with self.assertRaisesRegex(analyze_diff.ReviewError, "quota.*Part 2/3; review incomplete"):
                        analyze_diff.review_diff(path, provider="copilot", model=None, max_parts=3)
                else:
                    verdict, details, _ = analyze_diff.review_diff(path, provider="copilot", model=None, max_parts=3)
                    self.assertEqual(verdict, expected)
                    self.assertIn(f"Reviewed {count} of 3", details)
            self.assertEqual(run.await_count, count)

    @unittest.skipIf(sys.version_info < (3, 11), "Copilot provider needs Python 3.11+")
    def test_cli_classifies_provider_failures_without_fallback(self):
        path = self.tmp / "diff.md"
        path.write_text("+ fixture", encoding="utf-8")
        for result, verdict, detail in [
            (("inconclusive", None), "unknown", "inconclusive"),
            ((" ", None), "error", "no assistant text"),
            (RuntimeError("unauthorized: sensitive fixture"), "error", "authentication"),
            (RuntimeError("quota exceeded: sensitive fixture"), "error", "quota"),
            (TimeoutError(), "error", "timed out"),
        ]:
            run = mock.AsyncMock()
            if isinstance(result, Exception):
                run.side_effect = result
            else:
                run.return_value = result
            output = io.StringIO()
            with self.subTest(detail=detail), \
                    mock.patch.dict(sys.modules, {"copilot_review": SimpleNamespace(review=run)}), \
                    mock.patch.object(sys, "argv", ["analyze_diff.py", str(path), "--provider", "copilot", "--json"]), \
                    mock.patch.object(analyze_diff, "run_cursor_agent") as cursor, \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as exited:
                analyze_diff.main()
            self.assertEqual(exited.exception.code, 2)
            response = json.loads(output.getvalue())
            self.assertEqual(response["verdict"], verdict)
            self.assertIn(detail, response["analysis"])
            self.assertNotIn("sensitive fixture", response["analysis"])
            cursor.assert_not_called()

        with mock.patch.dict(sys.modules, {"copilot_review": SimpleNamespace(review=run)}), \
                mock.patch.object(analyze_diff, "MAX_COPILOT_BYTES", 8), \
                self.assertRaisesRegex(ValueError, "input limit"):
            analyze_diff.review_diff(path, provider="copilot", model=None)
        self.assertEqual(run.await_count, 1)


@unittest.skipUnless(sys.version_info >= (3, 11) and find_spec("copilot"), "optional SDK not installed")
class CopilotAdapterTests(unittest.TestCase):
    def test_review_distinguishes_missing_and_unaccepted_credentials_before_submission(self):
        import copilot_review

        client = mock.MagicMock()
        client.__aenter__.return_value = client
        client.get_auth_status = mock.AsyncMock(return_value=SimpleNamespace(is_authenticated=False))
        with tempfile.TemporaryDirectory() as work, mock.patch.object(copilot_review, "CopilotClient", return_value=client):
            diff = Path(work) / "fixture.md"
            diff.write_text("test diff", encoding="utf-8")
            for env, detail in [({}, "no authenticated identity or exported token"),
                                ({"COPILOT_GITHUB_TOKEN": "fixture-value"}, "COPILOT_GITHUB_TOKEN is set")]:
                with self.subTest(detail=detail), mock.patch.dict(os.environ, env, clear=True), \
                        self.assertRaisesRegex(analyze_diff.ReviewError, detail) as error:
                    analyze_diff.review_diff(diff, provider="copilot", model=None)
                self.assertNotIn("fixture-value", str(error.exception))
        client.create_session.assert_not_called()

    def test_access_check_uses_catalog_without_inference_or_printing_raw_errors(self):
        import copilot_review

        client = mock.MagicMock()
        client.__aenter__.return_value = client
        client.get_auth_status = mock.AsyncMock(return_value=SimpleNamespace(is_authenticated=True))
        client.list_models = mock.AsyncMock(return_value=[SimpleNamespace(id="fixture-model")])
        with mock.patch.object(copilot_review, "CopilotClient", return_value=client), \
                mock.patch.object(sys, "argv", ["analyze_diff.py", "--check-copilot-auth", "--model", "fixture-model"]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            analyze_diff.main()
            self.assertIn("model catalog available", out.getvalue())
            with tempfile.TemporaryDirectory() as work:
                with self.assertRaisesRegex(analyze_diff.ReviewError, "not in this account"):
                    asyncio.run(copilot_review.check_access(work, "unlisted"))
                client.list_models.side_effect = RuntimeError("403 refused: fixture-value")
                with self.assertRaisesRegex(analyze_diff.ReviewError, "authenticated but catalog lookup failed") as err:
                    asyncio.run(copilot_review.check_access(work, None))
                self.assertNotIn("fixture-value", str(err.exception))
        client.create_session.assert_not_called()

    def test_session_denies_permissions_and_closes_even_on_timeout(self):
        import copilot_review

        client = mock.MagicMock()
        client.__aenter__.return_value = client
        client.get_auth_status = mock.AsyncMock(return_value=SimpleNamespace(is_authenticated=True))
        session = mock.MagicMock()
        session.__aenter__.return_value = session
        session.send_and_wait = mock.AsyncMock(side_effect=TimeoutError)
        client.create_session = mock.AsyncMock(return_value=session)
        with tempfile.TemporaryDirectory() as work, mock.patch.object(copilot_review, "CopilotClient", return_value=client), \
                self.assertRaises(TimeoutError):
            asyncio.run(copilot_review.review("fixture", "review", work, None, 2))
        options = client.create_session.await_args.kwargs
        self.assertEqual(options["tools"]["available_tools"], [])
        self.assertFalse(options["enable_config_discovery"])
        self.assertIsInstance(options["permissions"]["on_request"](None, {}), copilot_review.PermissionDecisionReject)
        session.send_and_wait.assert_awaited_once_with("fixture", timeout=2)
        session.__aexit__.assert_awaited_once()
        client.__aexit__.assert_awaited_once()
