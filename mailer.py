# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
Email notifications over SMTP (standard library only).

* Malicious verdicts are mailed immediately.
* Error/unknown verdicts are batched into a digest sent at most once per
  interval, so a broken analysis backend can't flood the inbox.

Configure in ``etc/mail.json`` (see ``etc/mail.example.json``). The SMTP
password may instead be supplied via the ``SCM_SMTP_PASSWORD`` environment
variable.

Usage:
    python mailer.py --test        # send a test message using etc/mail.json
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import smtplib
import sqlite3
import ssl
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from watchlist import ECOSYSTEM_LABELS, package_url, rank_text

if TYPE_CHECKING:
    from db import Database

log = logging.getLogger("monitor.mail")

MAIL_CONFIG_PATH = Path(__file__).resolve().parent / "etc" / "mail.json"
PASSWORD_ENV = "SCM_SMTP_PASSWORD"
SECURITY_MODES = ("starttls", "ssl", "none")
MAX_ANALYSIS_CHARS = 20000
DEFAULT_ERROR_INTERVAL = 1800


@dataclass
class MailConfig:
    host: str
    sender: str
    to: list[str]
    port: int = 587
    security: str = "starttls"
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    subject_prefix: str = "[supply-chain-monitor]"
    dashboard_url: str | None = None
    timeout: float = 30.0


def load_config(path: Path = MAIL_CONFIG_PATH) -> MailConfig:
    """Load and validate the SMTP configuration.

    Raises FileNotFoundError, ValueError (bad values/JSON) or TypeError (wrong types).
    """
    if not path.exists():
        raise FileNotFoundError(f"Mail config not found: {path} (copy etc/mail.example.json)")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"{path}: expected a JSON object")

    def text(key: str, *, required: bool = False) -> str | None:
        value = data.get(key)
        if value is None or value == "":
            if required:
                raise ValueError(f"{path}: '{key}' is required")
            return None
        if not isinstance(value, str):
            raise TypeError(f"{path}: '{key}' must be a string")
        return value

    recipients = data.get("to")
    if isinstance(recipients, str):
        recipients = [recipients]
    if not isinstance(recipients, list) or not recipients or not all(isinstance(r, str) and r.strip() for r in recipients):
        raise ValueError(f"{path}: 'to' must be a non-empty list of addresses")

    security = text("security") or "starttls"
    if security not in SECURITY_MODES:
        raise ValueError(f"{path}: 'security' must be one of {', '.join(SECURITY_MODES)}")

    default_port = {"starttls": 587, "ssl": 465, "none": 25}[security]
    try:
        port = int(data.get("port", default_port))
        timeout = float(data.get("timeout", 30))
    except (OverflowError, TypeError, ValueError) as e:
        raise ValueError(f"{path}: 'port' and 'timeout' must be numbers") from e
    if not 0 < port <= 65535 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"{path}: expected a valid SMTP port and a positive timeout")

    username = text("username")
    password = os.environ.get(PASSWORD_ENV) or text("password")
    if username and not password:
        raise ValueError(f"{path}: 'username' is set but no password (config or ${PASSWORD_ENV})")

    dashboard_url = text("dashboard_url")
    return MailConfig(
        host=text("host", required=True) or "",
        sender=text("from", required=True) or "",
        to=list(recipients),
        port=port,
        security=security,
        username=username,
        password=password,
        subject_prefix=text("subject_prefix") or "[supply-chain-monitor]",
        dashboard_url=dashboard_url.rstrip("/") if dashboard_url else None,
        timeout=timeout,
    )


def send_mail(config: MailConfig, subject: str, body: str) -> None:
    """Send a plain-text message. Raises smtplib.SMTPException/OSError on failure."""
    msg = EmailMessage()
    msg["Subject"] = f"{config.subject_prefix} {subject}".strip()
    msg["From"] = config.sender
    msg["To"] = ", ".join(config.to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="supply-chain-monitor")
    msg.set_content(body)

    context = ssl.create_default_context()
    smtp: smtplib.SMTP
    if config.security == "ssl":
        smtp = smtplib.SMTP_SSL(config.host, config.port, timeout=config.timeout, context=context)
    else:
        smtp = smtplib.SMTP(config.host, config.port, timeout=config.timeout)
    with smtp:
        if config.security == "starttls":
            smtp.starttls(context=context)
        if config.username:
            smtp.login(config.username, config.password or "")
        smtp.send_message(msg)


# ---------------------------------------------------------------------------
# Message formatting
# ---------------------------------------------------------------------------

def _release_link(dashboard_url: str | None, release: dict[str, Any]) -> str | None:
    if not dashboard_url or release.get("id") is None:
        return None
    return f"{dashboard_url}/#release-{release['id']}"


def format_alert(release: dict[str, Any], dashboard_url: str | None = None) -> tuple[str, str]:
    """Return (subject, body) for a malicious-verdict alert."""
    eco = release["ecosystem"]
    label = ECOSYSTEM_LABELS.get(eco, eco)
    package, version = release["package"], release["version"]
    analysis = release.get("analysis") or ""
    if len(analysis) > MAX_ANALYSIS_CHARS:
        analysis = analysis[:MAX_ANALYSIS_CHARS] + "\n[... truncated ...]"

    lines = [
        f"Supply chain alert: {package} {version}",
        "",
        f"Ecosystem: {label}",
        f"Verdict:   {release['status'].upper()}",
        f"Watched:   {rank_text(eco, release.get('rank'), bool(release.get('selected')))}",
        f"Previous:  {release.get('previous_version') or '-'}",
        f"Registry:  {package_url(eco, package, version)}",
    ]
    link = _release_link(dashboard_url, release)
    if link:
        lines.append(f"Dashboard: {link}")
    lines += [
        "",
        "Analysis (LLM output; may quote attacker-controlled code and URLs - do not open them):",
        "",
        analysis or "(no analysis text)",
        "",
    ]
    subject = f"MALICIOUS: {package} {version} ({label})"
    return subject, "\n".join(lines)


def format_error_digest(items: list[dict[str, Any]], dashboard_url: str | None = None) -> tuple[str, str]:
    """Return (subject, body) summarizing releases that could not be analyzed."""
    count = len(items)
    subject = f"{count} release{'s' if count != 1 else ''} could not be analyzed"
    lines = [
        f"{count} watched release{'s' if count != 1 else ''} ended with an error or unknown verdict",
        f"and {'need' if count != 1 else 'needs'} manual review:",
        "",
    ]
    for item in items:
        eco = item["ecosystem"]
        label = ECOSYSTEM_LABELS.get(eco, eco)
        reason = (item.get("error") or item.get("analysis") or "no details").strip()
        summary_line = reason.splitlines()[-1] if reason else "no details"
        if len(summary_line) > 300:
            summary_line = summary_line[:300] + "..."
        lines.append(f"- [{label}] {item['package']} {item['version']}: {item['status'].upper()} - {summary_line}")
        lines.append(f"    {package_url(eco, item['package'], item['version'])}")
        link = _release_link(dashboard_url, item)
        if link:
            lines.append(f"    {link}")
    lines.append("")
    return subject, "\n".join(lines)


# ---------------------------------------------------------------------------
# Batching and notifier
# ---------------------------------------------------------------------------

class ErrorBatcher:
    """Collect items and hand them to *flush_fn* at most once per *interval* seconds."""

    def __init__(self, flush_fn: Callable[[list[dict[str, Any]]], None], interval: float, *,
                 on_exit: Callable[[], None] | None = None):
        self._flush_fn = flush_fn
        self.interval = interval
        self._items: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._on_exit = on_exit

    def add(self, item: dict[str, Any]) -> None:
        with self._lock:
            key = item.get("id")
            if key is not None and any(i.get("id") == key and i.get("status") == item.get("status") for i in self._items):
                return
            self._items.append(item)

    def pending(self) -> int:
        with self._lock:
            return len(self._items)

    def flush(self) -> int:
        with self._lock:
            items, self._items = self._items, []
        if items:
            self._flush_fn(items)
        return len(items)

    def _run(self) -> None:
        try:
            while not self._stop.wait(self.interval):
                try:
                    self.flush()
                except Exception:
                    log.exception("Error digest flush failed")
        finally:
            if self._on_exit is not None:
                self._on_exit()

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="mail-error-batcher", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Stop the timer thread and send anything still pending."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        self.flush()


class MailNotifier:
    """Sends alert mails and error digests, recording each attempt in the database."""

    def __init__(
        self,
        config: MailConfig,
        db: Database | None = None,
        *,
        error_interval: float = DEFAULT_ERROR_INTERVAL,
        sender: Callable[[MailConfig, str, str], None] = send_mail,
        enabled: Callable[[], bool] | None = None,
    ):
        self.config = config
        self.db = db
        self._send = sender
        self._enabled = enabled
        self.batcher = ErrorBatcher(self._send_digest, error_interval, on_exit=db.close if db is not None else None)

    def _deliver(self, subject: str, body: str) -> tuple[bool, str | None]:
        try:
            self._send(self.config, subject, body)
        except (smtplib.SMTPException, OSError, ValueError) as e:
            # SMTP responses can echo sensitive data. Store only the exception class.
            log.error("Failed to send mail %r (%s)", subject, type(e).__name__)
            return False, type(e).__name__
        return True, None

    def _record(self, release: dict[str, Any], ok: bool, error: str | None) -> None:
        if self.db is None or release.get("id") is None:
            return
        try:
            self.db.record_notification(release["id"], "mail", release["status"], success=ok, error=error)
        except sqlite3.Error:
            log.exception("Could not record mail notification for release %s", release["id"])

    def send_alert(self, release: dict[str, Any]) -> bool:
        subject, body = format_alert(release, self.config.dashboard_url)
        ok, error = self._deliver(subject, body)
        if ok:
            log.info("Mail alert sent for %s %s to %s", release["package"], release["version"], ", ".join(self.config.to))
        self._record(release, ok, error)
        return ok

    def queue_error(self, release: dict[str, Any]) -> None:
        self.batcher.add(release)
        log.info(
            "Queued %s %s (%s) for the next error digest mail",
            release["package"], release["version"], release["status"],
        )

    def _send_digest(self, items: list[dict[str, Any]]) -> None:
        if self._enabled is not None and not self._enabled():
            return
        claimed: list[dict[str, Any]] = []
        try:
            for item in items:
                if self.db is None or item.get("id") is None or self.db.claim_digest(
                    item["id"], item["status"], self.db.owner,
                ):
                    claimed.append(item)
            if not claimed:
                return
            subject, body = format_error_digest(claimed, self.config.dashboard_url)
            ok, error = self._deliver(subject, body)
            if ok:
                log.info("Error digest mail sent (%d releases)", len(claimed))
            for item in claimed:
                self._record(item, ok, error)
        finally:
            if self.db is not None:
                for item in claimed:
                    if item.get("id") is not None:
                        self.db.release_digest(item["id"], item["status"], self.db.owner)

    def start(self) -> None:
        self.batcher.start()

    def close(self) -> None:
        self.batcher.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Supply chain monitor mail helper")
    parser.add_argument("--test", action="store_true", help="Send a test message")
    parser.add_argument("--config", type=Path, default=MAIL_CONFIG_PATH, help="Mail config (default: etc/mail.json)")
    args = parser.parse_args()
    if not args.test:
        parser.print_help()
        return

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError, TypeError) as e:
        sys.exit(f"Invalid mail config: {e}")
    try:
        send_mail(
            config,
            "Test message",
            "This is a test message from supply-chain-monitor. Mail alerts are configured correctly.\n",
        )
    except (smtplib.SMTPException, OSError) as e:
        sys.exit(f"Sending failed: {type(e).__name__}: {e}")
    print(f"Test message sent to {', '.join(config.to)} via {config.host}:{config.port} ({config.security})")


if __name__ == "__main__":
    main()
