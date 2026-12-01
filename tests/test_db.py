from __future__ import annotations

import sqlite3
import time
from unittest import mock

import db as db_module
from db import utc_timestamp
from tests.helpers import TempDatabaseTestCase


class ReleaseLifecycleTests(TempDatabaseTestCase):
    def test_diff_is_stored_compressed_and_listed_without_blob(self):
        report = "# Diff\n" + "+ line\n" * 2000
        release_id = self.add_release("benign", diff=report)

        self.assertEqual(self.db.get_diff(release_id), report)
        rows, total = self.db.list_releases()
        self.assertEqual(total, 1)
        self.assertNotIn("diff_report", rows[0])
        self.assertEqual(rows[0]["has_diff"], 1)
        self.assertEqual(rows[0]["diff_bytes"], len(report.encode()))
        stored = self.db.conn.execute("SELECT length(diff_report) FROM releases").fetchone()[0]
        self.assertLess(stored, len(report) // 10)

    def test_oversized_diff_is_truncated_with_note(self):
        with mock.patch.object(db_module, "MAX_DIFF_BYTES", 100):
            release_id = self.add_release("benign", diff="x" * 500)
        release = self.db.get_release(release_id)
        self.assertEqual(release["diff_truncated"], 1)
        self.assertEqual(release["diff_bytes"], 500)
        diff = self.db.get_diff(release_id)
        self.assertTrue(diff.startswith("x" * 100))
        self.assertIn("diff truncated by supply-chain-monitor: 500 bytes total", diff)

    def test_restart_resets_existing_row_to_processing(self):
        first = self.add_release("error", error="boom")
        again = self.db.start_release("pypi", "demo", "demo", "1.0.1", rank=3, selected=True, model="m")
        self.assertEqual(first, again)
        release = self.db.get_release(again)
        self.assertEqual(release["status"], "processing")
        self.assertIsNone(release["error"])
        self.assertEqual((release["rank"], release["selected"], release["model"]), (3, 1, "m"))

    def test_recover_interrupted_marks_processing_rows_as_error(self):
        release_id = self.db.start_release("npm", "x", "x", "2.0.0", rank=None, selected=True, model=None)
        self.add_release("benign", version="9.9.9")

        self.assertEqual(self.db.recover_interrupted(), 1)
        release = self.db.get_release(release_id)
        self.assertEqual(release["status"], "error")
        self.assertIn("Interrupted", release["error"])

    def test_finish_rejects_processing_and_unknown_statuses(self):
        release_id = self.db.start_release("pypi", "x", "x", "1", rank=None, selected=False, model=None)
        for status in ("processing", "evil"):
            with self.assertRaises(ValueError):
                self.db.finish_release(release_id, status)

    def test_purge_keeps_diffs_needed_for_review(self):
        benign = self.add_release("benign", version="1")
        malicious = self.add_release("malicious", version="2")
        error = self.add_release("error", version="3")
        recent = self.add_release("benign", version="4")
        old = utc_timestamp(time.time() - 40 * 86400)
        self.db.conn.execute("UPDATE releases SET completed_at = ? WHERE id != ?", (old, recent))

        self.assertEqual(self.db.purge_old_diffs(30), 1)
        self.assertIsNone(self.db.get_diff(benign))
        self.assertIsNotNone(self.db.get_diff(malicious))
        self.assertIsNotNone(self.db.get_diff(error))
        self.assertIsNotNone(self.db.get_diff(recent))
        self.assertEqual(self.db.get_release(benign)["diff_bytes"], len(b"--- a\n+++ b\n"))
        self.assertEqual(self.db.purge_old_diffs(0), 0)

    def test_list_filters_and_pagination(self):
        self.add_release("benign", package="alpha", version="1")
        self.add_release("malicious", ecosystem="npm", package="beta", version="1")
        self.add_release("benign", ecosystem="nuget", package="Gamma.Core", version="1", selected=True, rank=None)
        self.add_release("benign", package="under_score", version="1")
        self.add_release("benign", package="underXscore", version="1")

        self.assertEqual(self.db.list_releases(ecosystem="npm")[1], 1)
        self.assertEqual(self.db.list_releases(status="benign")[1], 4)
        self.assertEqual(self.db.list_releases(selected=True)[0][0]["package"], "Gamma.Core")
        self.assertEqual(self.db.list_releases(selected=False)[1], 4)
        # LIKE wildcards in the search text are matched literally.
        rows, total = self.db.list_releases(query="under_")
        self.assertEqual((total, rows[0]["package"]), (1, "under_score"))
        self.assertEqual(self.db.list_releases(query="%")[1], 0)
        rows, total = self.db.list_releases(limit=2, offset=4)
        self.assertEqual((len(rows), total), (1, 5))

    def test_summary_counts_by_window(self):
        self.add_release("benign", version="1")
        self.add_release("malicious", version="2")
        self.db.conn.execute(
            "UPDATE releases SET detected_at = ? WHERE version = '1'", (utc_timestamp(time.time() - 3 * 86400),),
        )
        summary = self.db.summary()["pypi"]
        self.assertEqual(summary["total"], {"benign": 1, "malicious": 1})
        self.assertEqual(summary["last_24h"], {"malicious": 1})
        self.assertEqual(summary["last_7d"], {"benign": 1, "malicious": 1})


class LibraryCatalogTests(TempDatabaseTestCase):
    def test_catalog_unites_selections_and_history_with_stable_pages(self):
        for spelling, version in (("Serilog", "1"), ("SERILOG", "2")):
            self.add_release("benign", ecosystem="nuget", package=spelling, version=version)
        watch = self.db.add_watch("nuget", "SeriLog", "serilog", source="ui")
        self.add_release("error", ecosystem="npm", package="serilog")
        self.db.replace_file_watchlist([("nuget", "Other.Lib", "other.lib")])

        pages = [self.db.list_libraries(limit=1, offset=i) for i in range(4)]
        self.assertEqual([total for _, total in pages], [3] * 4)
        self.assertEqual([(r["ecosystem"], r["package"]) for rows, _ in pages for r in rows],
                         [("npm", "serilog"), ("nuget", "Other.Lib"), ("nuget", "SeriLog")])
        self.assertEqual(self.db.list_libraries(ecosystem="nuget", query="oTHer")[1], 1)
        self.assertEqual(self.db.list_libraries(query="%")[1], 0)
        self.db.remove_watch(watch["id"])
        rows, total = self.db.list_libraries(ecosystem="nuget", query="Serilog")
        self.assertEqual((total, rows[0]["package_key"]), (1, "serilog"))


class NotificationTests(TempDatabaseTestCase):
    def test_only_successful_notifications_count_as_sent(self):
        release_id = self.add_release("malicious")
        self.db.record_notification(release_id, "mail", "malicious", success=False, error="SMTP down")
        self.assertFalse(self.db.notification_sent(release_id, "mail", "malicious"))

        self.db.record_notification(release_id, "mail", "malicious", success=True)
        self.assertTrue(self.db.notification_sent(release_id, "mail", "malicious"))
        self.assertFalse(self.db.notification_sent(release_id, "slack", "malicious"))
        self.assertFalse(self.db.notification_sent(release_id, "mail", "error"))

        release = self.db.get_release(release_id)
        self.assertEqual([n["success"] for n in release["notifications"]], [0, 1])
        self.assertEqual(release["notified"], "mail")


class WatchlistStorageTests(TempDatabaseTestCase):
    def test_ui_entries_are_removable_and_file_entries_locked(self):
        ui = self.db.add_watch("npm", "left-pad", "left-pad", source="ui", note="n")
        self.db.replace_file_watchlist([("nuget", "Serilog", "serilog")])
        file_entry = self.db.get_watch("nuget", "serilog")

        with self.assertRaises(sqlite3.IntegrityError):
            self.db.add_watch("npm", "Left-Pad", "left-pad", source="ui")
        self.assertEqual(self.db.remove_watch(file_entry["id"]), "locked")
        self.assertEqual(self.db.remove_watch(ui["id"]), "deleted")
        self.assertEqual(self.db.remove_watch(ui["id"]), "not_found")

    def test_file_sync_takes_over_ui_entries_and_forgets_versions_on_removal(self):
        self.db.add_watch("pypi", "requests", "requests", source="ui")
        self.db.add_watch("npm", "kept-ui", "kept-ui", source="ui")
        counts = self.db.replace_file_watchlist([
            ("pypi", "requests", "requests"), ("nuget", "Serilog", "serilog"),
        ])
        self.assertEqual(counts, {"added": 1, "updated": 1, "removed": 0})
        self.assertEqual(self.db.get_watch("pypi", "requests")["source"], "file")

        self.db.add_known_versions("nuget", "serilog", ["1.0.0"])
        counts = self.db.replace_file_watchlist([("pypi", "requests", "requests")])
        self.assertEqual(counts, {"added": 0, "updated": 0, "removed": 1})
        self.assertIsNone(self.db.get_watch("nuget", "serilog"))
        self.assertEqual(self.db.known_versions("nuget", "serilog"), set())
        self.assertIsNotNone(self.db.get_watch("npm", "kept-ui"))
        self.assertEqual(self.db.selected_packages("pypi"), {"requests": "requests"})


class PollStatusTests(TempDatabaseTestCase):
    def test_error_keeps_last_success_and_position(self):
        self.db.update_poll_status("pypi", success=True, position="serial 10")
        self.db.update_poll_status("pypi", success=False, error="timeout")
        status = self.db.poll_statuses()["pypi"]
        self.assertEqual(status["position"], "serial 10")
        self.assertEqual(status["last_error"], "timeout")
        self.assertIsNotNone(status["last_success_at"])
