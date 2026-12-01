from __future__ import annotations

import json
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from unittest import mock

import analysis_service
import monitor
from analysis_service import AnalysisService
from db import Database
from mailer import MailConfig, MailNotifier
from tests.helpers import TempDatabaseTestCase
from watchlist import Watchlist


class PipelineTestCase(TempDatabaseTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.mails: list[str] = []
        self.mail = MailNotifier(
            MailConfig(host="smtp.example.com", sender="m@example.com", to=["sec@example.com"]),
            self.db, error_interval=3600, sender=lambda _cfg, subject, _body: self.mails.append(subject),
        )
        self.patch(analysis_service, "load_mail_config", return_value=self.mail.config)
        self.patch(analysis_service, "MailNotifier", return_value=self.mail)
        self.service = AnalysisService(self.db)
        self.runtime = monitor.Runtime(self.service)
        self.analysis = ("malicious", "Verdict: MALICIOUS", None)
        self.analyze = self.patch(analysis_service, "analyze_report", side_effect=lambda *_a, **_k: self.analysis)
        self.diff = self.patch(analysis_service, "diff_package", return_value=("+evil()\n", None))
        self.slack = self.patch(analysis_service, "Slack")
        self.slack.return_value.SendMessage.return_value = {"ok": True}

    def tearDown(self):
        self.service.close()
        super().tearDown()

    def patch(self, target, name, *args, **kwargs):
        patcher = mock.patch.object(target, name, *args, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def run_pipeline(self, *, previous="1.0.0", differ=None, slack=True) -> str:
        self.db.set_notification_settings(mail=True, slack=slack)
        self.diff.side_effect = differ
        with mock.patch.object(monitor, "get_previous_version", return_value=previous):
            return self.runtime.process("pypi", "demo", "1.0.1", 7, selected=False)

    def release(self) -> dict:
        release_id = self.db.list_releases()[0][0]["id"]
        return self.db.get_release(release_id)


class PipelineTests(PipelineTestCase):
    def test_malicious_release_alerts_each_channel_once(self):
        work = self.tmp / "scm_test"
        work.mkdir()
        self.assertEqual(self.run_pipeline(differ=lambda *_: ("+evil()\n", work)), "malicious")
        self.assertFalse(work.exists())

        release = self.release()
        self.assertEqual((release["status"], release["previous_version"]), ("malicious", "1.0.0"))
        self.assertEqual(self.db.get_diff(release["id"]), "+evil()\n")
        self.assertEqual(self.mails, ["MALICIOUS: demo 1.0.1 (PyPI)"])
        self.assertEqual(self.slack.return_value.SendMessage.call_count, 1)
        self.assertEqual(
            [(n["channel"], n["success"]) for n in release["notifications"]], [("slack", 1), ("mail", 1)],
        )

        # Seen again in a later poll: not re-analyzed.
        self.assertEqual(self.run_pipeline(), "duplicate")
        self.assertEqual(self.analyze.call_count, 1)

        # --reanalyze runs the analysis again but does not repeat the alerts.
        self.runtime.reanalyze = True
        self.assertEqual(self.run_pipeline(), "malicious")
        self.assertEqual(self.analyze.call_count, 2)
        self.assertEqual(len(self.mails), 1)
        self.assertEqual(self.slack.return_value.SendMessage.call_count, 1)

    def test_failed_slack_delivery_is_recorded_and_retried(self):
        self.slack.return_value.SendMessage.return_value = {"ok": False, "error": "channel_not_found"}
        self.run_pipeline()
        self.assertEqual([(n["channel"], n["success"]) for n in self.release()["notifications"]],
                         [("slack", 0), ("mail", 1)])

        self.runtime.reanalyze = True
        self.slack.return_value.SendMessage.return_value = {"ok": True}
        self.run_pipeline()
        self.assertEqual(self.slack.return_value.SendMessage.call_count, 2)
        self.assertEqual(len(self.mails), 1)

    def test_slack_disabled_records_no_slack_notification(self):
        self.run_pipeline(slack=False)
        self.slack.assert_not_called()
        self.assertEqual([n["channel"] for n in self.release()["notifications"]], ["mail"])

    def test_benign_release_sends_nothing(self):
        self.analysis = ("benign", "Verdict: BENIGN", None)
        self.assertEqual(self.run_pipeline(), "benign")
        self.mail.close()
        self.assertEqual(self.mails, [])
        self.slack.assert_not_called()

    def test_errors_are_mailed_once_in_a_digest(self):
        self.analysis = ("error", "Traceback...\nFileNotFoundError: Cursor Agent CLI not found", None)
        self.assertEqual(self.run_pipeline(), "error")
        release = self.release()
        self.assertIn("Cursor Agent CLI not found", release["error"])
        self.assertIsNone(release["analysis"])
        self.assertEqual(self.mail.batcher.pending(), 1)
        self.mail.batcher.flush()
        self.assertEqual(self.mails, ["1 release could not be analyzed"])

        # Errors are retried on the next sighting, but the digest is not repeated.
        self.assertEqual(self.run_pipeline(), "error")
        self.assertEqual(self.analyze.call_count, 2)
        self.assertEqual(self.mail.batcher.pending(), 0)

    def test_release_without_previous_version_is_skipped(self):
        differ = mock.Mock()
        self.assertEqual(self.run_pipeline(previous=None, differ=differ), "skipped")
        differ.assert_not_called()
        self.assertEqual(self.release()["error"], "No previous version found")
        self.assertEqual(self.mail.batcher.pending(), 0)

    def test_diff_failures_become_errors(self):
        self.assertEqual(self.run_pipeline(differ=lambda *_: (None, None)), "error")
        self.assertIn("Diff failed for 1.0.0 -> 1.0.1", self.release()["error"])
        self.analyze.assert_not_called()

    def test_unexpected_exception_still_finishes_the_row(self):
        def explode(*_):
            raise KeyError("boom")

        with self.assertLogs("monitor", "ERROR"):
            self.assertEqual(self.run_pipeline(differ=explode), "error")
        release = self.release()
        self.assertEqual(release["status"], "error")
        self.assertIn("KeyError: 'boom'", release["error"])
        self.assertIsNotNone(release["completed_at"])
        self.assertEqual(self.mail.batcher.pending(), 1)


class NuGetPollCycleTests(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.watch = self.db.add_watch("nuget", "Serilog", "serilog", source="ui")
        self.watchlist = Watchlist("nuget", {}, self.db)
        self.registry = {"Serilog": ["1.0.0", "2.0.0"]}
        self.stats = {"checked": 0}
        self.processed: list[tuple] = []
        self.process = self.patch(self.runtime, "process", side_effect=self.fake_process)

    def fake_process(self, ecosystem, package, version, rank, *, selected, versions=None):
        self.processed.append((package, version, versions))
        return "benign"

    def cycle(self) -> None:
        monitor.nuget_poll_cycle(self.runtime, self.watchlist, self.stats, fetch_versions=self.registry.__getitem__)

    def test_baseline_then_new_versions(self):
        self.cycle()
        self.assertEqual(self.processed, [])
        status = self.db.poll_statuses()["nuget"]
        self.assertEqual((status["position"], status["last_error"]), ("1 selected packages", None))

        self.registry["Serilog"].append("2.1.0")
        self.cycle()
        self.assertEqual(self.processed, [("Serilog", "2.1.0", ["1.0.0", "2.0.0", "2.1.0"])])
        self.assertIn("2.1.0", self.db.known_versions("nuget", "serilog"))
        self.assertEqual(self.stats, {"checked": 1, "benign": 1})

        self.cycle()
        self.assertEqual(len(self.processed), 1)

    def test_package_unselected_during_processing_is_not_marked_known(self):
        self.cycle()
        self.registry["Serilog"].append("2.1.0")

        def unselect(*args, **kwargs):
            self.db.remove_watch(self.watch["id"])
            return self.fake_process(*args, **kwargs)

        self.process.side_effect = unselect
        self.cycle()
        self.assertEqual(self.db.known_versions("nuget", "serilog"), set())

    def test_fetch_errors_are_recorded_as_poll_failures(self):
        def broken(_name):
            raise OSError("registry down")

        with self.assertLogs("monitor.nuget", "WARNING"):
            monitor.nuget_poll_cycle(self.runtime, self.watchlist, self.stats, fetch_versions=broken)
        self.assertEqual(self.db.poll_statuses()["nuget"]["last_error"], "Serilog: OSError: registry down")


class ManualAnalysisTests(PipelineTestCase):
    def setUp(self):
        super().setUp()
        self.watch = self.db.add_watch("pypi", "demo", "demo", source="ui")
        self.versions = self.patch(analysis_service.registry_versions, "get_version_choices", return_value=[
            {"version": "2", "previous_version": "1.5", "published": None},
            {"version": "1.5", "previous_version": "1", "published": None},
            {"version": "1", "previous_version": None, "published": None},
        ])

    def test_exact_target_first_release_and_explicit_force(self):
        release_id = self.service.run_manual(self.watch, "1.5", False)
        self.diff.assert_called_once_with("demo", "1", "1.5")
        self.assertEqual(self.db.get_release(release_id)["previous_version"], "1")
        self.assertTrue(self.db.get_release(release_id)["selected"])
        self.assertEqual(self.service.run_manual(self.watch, "1.5", False), release_id)
        self.assertEqual(self.service.run_manual(self.watch, "1.5", True), release_id)
        self.assertFalse(self.runtime.reanalyze)
        first = self.service.run_manual(self.watch, "1", False)
        self.assertEqual(self.db.get_release(first)["status"], "skipped")
        self.assertEqual(self.analyze.call_count, 2)
        self.assertEqual(self.db.poll_statuses(), {})

    def test_registry_failure_and_removed_target_do_not_erase_prior_result(self):
        release_id = self.service.run_manual(self.watch, "2", False)
        self.versions.return_value = []
        with self.assertRaisesRegex(ValueError, "no longer available"):
            self.service.run_manual(self.watch, "2", True)
        self.versions.side_effect = OSError("offline")
        with self.assertRaises(OSError):
            self.service.run_manual(self.watch, "2", True)
        self.db.remove_watch(self.watch["id"])
        with self.assertRaisesRegex(ValueError, "no longer selected"):
            self.service.run_manual(self.watch, "2", True)
        self.assertEqual(self.db.get_release(release_id)["status"], "malicious")
        self.analyze.assert_called_once()

    def test_manual_links_to_poll_claim_held_through_alert(self):
        start, resume = threading.Event(), threading.Event()
        peer_db = Database(self.db.path)
        self.addCleanup(peer_db.close)
        peer = AnalysisService(peer_db)
        self.addCleanup(peer.close)
        self.db.set_notification_settings(mail=False, slack=True)

        def block(*_):
            start.set()
            self.assertTrue(resume.wait(5))
            return {"ok": True}

        self.slack.return_value.SendMessage.side_effect = block
        with ThreadPoolExecutor(max_workers=1) as pool:
            poll = pool.submit(self.service.run_poll, "pypi", "demo", "2", 7,
                               selected=True, get_previous=lambda *_: "1.5")
            try:
                self.assertTrue(start.wait(5))
                release_id = peer.run_manual(self.watch, "2", True)
                self.assertEqual(peer_db.get_release(release_id)["rank"], 7)
            finally:
                resume.set()
            self.assertEqual(poll.result(), "malicious")
        self.analyze.assert_called_once()
        self.assertEqual(self.slack.return_value.SendMessage.call_count, 1)

    def test_persistence_failure_is_not_reported_as_success(self):
        finish = self.db.finish_release

        def fail_once(release_id, status, **kwargs):
            if status == "malicious":
                raise sqlite3.OperationalError("disk full")
            finish(release_id, status, **kwargs)

        with mock.patch.object(self.db, "finish_release", side_effect=fail_once), self.assertRaises(sqlite3.Error):
            self.service.run_manual(self.watch, "2", False)
        self.assertEqual(self.release()["status"], "error")
        self.assertEqual(self.mails, [])
        self.slack.assert_not_called()


class NotificationSettingsTests(TempDatabaseTestCase):
    def test_digest_reserves_fresh_items_across_workers(self):
        release_id = self.add_release("error")
        release = self.db.get_release(release_id)
        peer = Database(self.db.path)
        self.addCleanup(peer.close)
        cfg = MailConfig(host="smtp.test", sender="m@e", to=["s@e"])
        entered, resume = threading.Event(), threading.Event()
        sent = []

        def block(_config, subject, _body):
            sent.append(subject)
            entered.set()
            self.assertTrue(resume.wait(5))

        first = MailNotifier(cfg, self.db, sender=block)
        second = MailNotifier(cfg, peer, sender=lambda *_: self.fail("duplicate digest"))
        for notifier in (first, second):
            notifier.queue_error(release)
        with ThreadPoolExecutor(max_workers=1) as pool:
            sending = pool.submit(first.close)
            try:
                self.assertTrue(entered.wait(5))
                second.close()  # Another notifier is still inside SMTP send.
            finally:
                resume.set()
            sending.result()
        second.queue_error(release)
        second.close()  # A delayed flush after successful delivery.
        self.assertEqual(len(sent), 1)
        self.assertEqual(len(self.db.get_release(release_id)["notifications"]), 1)

    def test_pending_digest_respects_switch_disabled_in_other_process(self):
        peer = Database(self.db.path)
        self.addCleanup(peer.close)
        service = AnalysisService(self.db)
        self.addCleanup(service.close)
        cfg = MailConfig(host="smtp.test", sender="m@e", to=["s@e"])
        with mock.patch.object(analysis_service, "load_mail_config", return_value=cfg):
            service.set_settings(mail=True, slack=False)
            service._notify(self.db.get_release(self.add_release("unknown")))
        peer.set_notification_settings(mail=False, slack=False)
        self.assertEqual(service._mail.batcher.pending(), 1)
        with mock.patch.object(service._mail, "_send") as send:
            service.close()
            send.assert_not_called()

    def test_saved_switches_and_cli_overrides_are_independent(self):
        mail_config = self.tmp / "mail.json"
        mail_config.write_text(json.dumps({"host": "smtp.test", "from": "a@b", "to": ["c@d"]}))
        standalone = AnalysisService(self.db, mail_config=mail_config)
        peer = Database(self.db.path)
        self.addCleanup(peer.close)
        monitor_service = AnalysisService(peer, mail=True, mail_config=mail_config)
        self.addCleanup(monitor_service.close)
        self.addCleanup(standalone.close)
        off = {"mail": False, "slack": False}
        self.assertEqual(standalone.settings(), {"saved": off, "effective": off, "overrides": off})
        self.assertTrue(monitor_service.settings()["effective"]["mail"])
        standalone.set_settings(mail=True, slack=False)
        self.assertTrue(monitor_service.settings()["saved"]["mail"])
        monitor_service.set_settings(mail=False, slack=False)
        self.assertEqual(standalone.settings()["effective"], off)
        self.assertTrue(monitor_service.settings()["effective"]["mail"])

    def test_invalid_configuration_does_not_save_or_expose_secrets(self):
        mail_config = self.tmp / "bad-mail"
        mail_config.write_text("invalid-password-example")
        slack_config = self.tmp / "bad-slack"
        slack_config.write_text('{"bot_token":"private-token-example"}')
        service = AnalysisService(self.db, mail_config=mail_config)
        self.addCleanup(service.close)
        with mock.patch("slack.slack_config_path", str(slack_config)):
            for mail, slack in [(True, False), (False, True)]:
                with self.assertRaises(ValueError) as error:
                    service.set_settings(mail=mail, slack=slack)
                self.assertNotIn("example", str(error.exception))
        self.assertEqual(service.settings()["saved"], {"mail": False, "slack": False})


class MonitorLifecycleTests(TempDatabaseTestCase):
    def test_dashboard_and_enabled_poller_share_service_and_close_in_order(self):
        events = []
        seen = {}

        def create_service(db, **kwargs):
            service = AnalysisService(db, **kwargs)
            seen["service"] = service
            service.close = mock.Mock(side_effect=lambda: events.append("service closed"))
            return service

        def start_dashboard(db, *, service, **_kwargs):
            self.assertIs(db, service.db)
            self.assertIs(service, seen["service"])
            server = mock.Mock()
            server.shutdown.side_effect = lambda: events.append("dashboard stopped")
            server.server_close.side_effect = lambda: events.append("dashboard worker closed")
            return server

        def fake_poll(runtime, *_args, **_kwargs):
            seen["poll_service"] = runtime.service

        argv = [
            "monitor.py", "--dashboard", "--selected-only", "--no-nuget", "--no-npm",
            "--db", str(self.db.path), "--watchlist", str(self.tmp / "watchlist.json"),
        ]
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(monitor, "AnalysisService", side_effect=create_service))
            stack.enter_context(mock.patch.object(monitor, "start_dashboard", side_effect=start_dashboard))
            stack.enter_context(mock.patch.object(monitor, "poll_loop", side_effect=fake_poll))
            stack.enter_context(mock.patch.object(monitor, "LOG_DIR", self.tmp))
            stack.enter_context(mock.patch.object(monitor.logging, "FileHandler"))
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            monitor.main()
        self.assertIs(seen["poll_service"], seen["service"])
        self.assertEqual(events, ["dashboard stopped", "dashboard worker closed", "service closed"])
