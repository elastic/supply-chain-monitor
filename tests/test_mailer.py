from __future__ import annotations

import json
import os
import smtplib
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import mailer
from mailer import (
    ErrorBatcher,
    MailConfig,
    MailNotifier,
    format_alert,
    format_error_digest,
    load_config,
    send_mail,
)
from tests.helpers import TempDatabaseTestCase


def config(**overrides) -> MailConfig:
    values = {"host": "smtp.example.com", "sender": "monitor@example.com", "to": ["sec@example.com"]}
    values.update(overrides)
    return MailConfig(**values)


class LoadConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "mail.json"
        env = mock.patch.dict(os.environ)
        env.start()
        os.environ.pop(mailer.PASSWORD_ENV, None)
        self.addCleanup(env.stop)
        self.addCleanup(self._tmp.cleanup)

    def load(self, data) -> MailConfig:
        self.path.write_text(json.dumps(data), encoding="utf-8")
        return load_config(self.path)

    def test_defaults_and_ports_by_security_mode(self):
        cfg = self.load({"host": "h", "from": "f@x", "to": "a@x", "dashboard_url": "http://127.0.0.1:8765/"})
        self.assertEqual((cfg.port, cfg.security, cfg.to), (587, "starttls", ["a@x"]))
        self.assertEqual(cfg.dashboard_url, "http://127.0.0.1:8765")
        self.assertEqual(self.load({"host": "h", "from": "f@x", "to": ["a@x"], "security": "ssl"}).port, 465)
        self.assertEqual(self.load({"host": "h", "from": "f@x", "to": ["a@x"], "security": "none"}).port, 25)
        self.assertEqual(self.load({"host": "h", "from": "f@x", "to": ["a@x"], "port": "2525"}).port, 2525)

    def test_password_from_environment_wins(self):
        base = {"host": "h", "from": "f@x", "to": ["a@x"], "username": "u"}
        with self.assertRaises(ValueError):
            self.load(base)
        self.assertEqual(self.load({**base, "password": "from-file"}).password, "from-file")
        os.environ[mailer.PASSWORD_ENV] = "from-env"
        cfg = self.load({**base, "password": "from-file"})
        self.assertEqual(cfg.password, "from-env")
        self.assertNotIn("from-env", repr(cfg))

    def test_invalid_configs(self):
        with self.assertRaises(FileNotFoundError):
            load_config(self.path)
        for bad, error in [
            ([], TypeError), ({"from": "f@x", "to": ["a@x"]}, ValueError),
            ({"host": "h", "from": "f@x", "to": []}, ValueError),
            ({"host": "h", "from": "f@x", "to": ["a@x"], "security": "tls"}, ValueError),
            ({"host": "h", "from": "f@x", "to": ["a@x"], "port": "smtp"}, ValueError),
            ({"host": 1, "from": "f@x", "to": ["a@x"]}, TypeError),
        ]:
            with self.subTest(bad=bad), self.assertRaises(error):
                self.load(bad)


RELEASE = {
    "id": 7, "ecosystem": "nuget", "package": "Serilog", "version": "4.0.1", "status": "malicious",
    "rank": None, "selected": 1, "previous_version": "4.0.0",
    "analysis": "Downloads https://evil.example/x\nVerdict: MALICIOUS",
}


class FormatTests(unittest.TestCase):
    def test_alert(self):
        subject, body = format_alert(RELEASE, "http://127.0.0.1:8765")
        self.assertEqual(subject, "MALICIOUS: Serilog 4.0.1 (NuGet)")
        self.assertIn("Previous:  4.0.0", body)
        self.assertIn("https://www.nuget.org/packages/Serilog/4.0.1", body)
        self.assertIn("Dashboard: http://127.0.0.1:8765/#release-7", body)
        self.assertIn("Verdict: MALICIOUS", body)

    def test_alert_truncates_long_analysis(self):
        _, body = format_alert({**RELEASE, "analysis": "x" * (mailer.MAX_ANALYSIS_CHARS + 50)})
        self.assertIn("[... truncated ...]", body)
        self.assertNotIn("Dashboard:", body)

    def test_error_digest_uses_last_error_line(self):
        items = [
            {"id": 1, "ecosystem": "pypi", "package": "a", "version": "1", "status": "error",
             "error": "Traceback...\nRuntimeError: boom"},
            {"id": 2, "ecosystem": "npm", "package": "b", "version": "2", "status": "unknown", "analysis": None},
        ]
        subject, body = format_error_digest(items)
        self.assertEqual(subject, "2 releases could not be analyzed")
        self.assertIn("- [PyPI] a 1: ERROR - RuntimeError: boom", body)
        self.assertIn("- [npm] b 2: UNKNOWN - no details", body)
        self.assertEqual(format_error_digest(items[:1])[0], "1 release could not be analyzed")


class NotifierTests(TempDatabaseTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.sent: list[tuple[str, str]] = []
        self.fail = False

    def sender(self, _config: MailConfig, subject: str, body: str) -> None:
        if self.fail:
            raise smtplib.SMTPServerDisconnected("connection closed")
        self.sent.append((subject, body))

    def notifier(self) -> MailNotifier:
        return MailNotifier(config(), self.db, error_interval=3600, sender=self.sender)

    def test_alert_records_success_and_failure(self):
        release_id = self.add_release("malicious", analysis="bad")
        release = self.db.get_release(release_id)
        notifier = self.notifier()

        self.fail = True
        with self.assertLogs("monitor.mail", "ERROR"):
            self.assertFalse(notifier.send_alert(release))
        self.assertFalse(self.db.notification_sent(release_id, "mail", "malicious"))

        self.fail = False
        self.assertTrue(notifier.send_alert(release))
        self.assertTrue(self.db.notification_sent(release_id, "mail", "malicious"))
        notifications = self.db.get_release(release_id)["notifications"]
        self.assertEqual([n["success"] for n in notifications], [0, 1])
        self.assertIn("SMTPServerDisconnected", notifications[0]["error"])

    def test_errors_are_batched_deduplicated_and_flushed_on_close(self):
        ids = [self.add_release("error", package=f"p{i}", error="boom") for i in range(2)]
        notifier = self.notifier()
        notifier.start()
        for release_id in ids + ids:
            notifier.queue_error(self.db.get_release(release_id))
        self.assertEqual(self.sent, [])
        notifier.close()

        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0][0], "2 releases could not be analyzed")
        for release_id in ids:
            self.assertTrue(self.db.notification_sent(release_id, "mail", "error"))

    def test_notification_db_errors_do_not_escape(self):
        release = self.db.get_release(self.add_release("malicious"))
        notifier = self.notifier()
        with mock.patch.object(self.db, "record_notification", side_effect=mailer.sqlite3.OperationalError("locked")), \
                self.assertLogs("monitor.mail", "ERROR"):
            self.assertTrue(notifier.send_alert(release))


class ErrorBatcherTests(unittest.TestCase):
    def test_timer_flushes_periodically(self):
        flushed: list[list[dict]] = []
        done = threading.Event()

        def flush(items):
            flushed.append(items)
            done.set()

        batcher = ErrorBatcher(flush, interval=0.05)
        batcher.start()
        try:
            batcher.add({"id": 1})
            self.assertTrue(done.wait(5))
        finally:
            batcher.stop()
        self.assertEqual(flushed, [[{"id": 1}]])
        self.assertEqual(batcher.pending(), 0)


class SendMailTests(unittest.TestCase):
    def send(self, cfg: MailConfig) -> tuple[mock.MagicMock, mock.MagicMock]:
        with mock.patch.object(smtplib, "SMTP") as plain, mock.patch.object(smtplib, "SMTP_SSL") as tls:
            send_mail(cfg, "subject", "body")
        return plain, tls

    def test_starttls_with_login(self):
        plain, tls = self.send(config(username="u", password="p"))
        smtp = plain.return_value
        plain.assert_called_once_with("smtp.example.com", 587, timeout=30.0)
        tls.assert_not_called()
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("u", "p")
        message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["Subject"], "[supply-chain-monitor] subject")
        self.assertEqual(message["To"], "sec@example.com")

    def test_ssl_and_plain_modes(self):
        plain, tls = self.send(config(security="ssl", port=465))
        plain.assert_not_called()
        self.assertEqual(tls.call_args.args, ("smtp.example.com", 465))
        tls.return_value.starttls.assert_not_called()

        plain, _ = self.send(config(security="none", port=25))
        smtp = plain.return_value
        smtp.starttls.assert_not_called()
        smtp.login.assert_not_called()
        smtp.send_message.assert_called_once()
