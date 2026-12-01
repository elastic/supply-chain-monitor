# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""Release analysis and notification services shared by polling and manual jobs."""

from __future__ import annotations

import logging
import shutil
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import registry_versions
from analyze_diff import CURSOR_MODEL, ReviewError, check_provider, review_diff
from db import Database
from mailer import DEFAULT_ERROR_INTERVAL, MAIL_CONFIG_PATH, MailConfig, MailNotifier
from mailer import load_config as load_mail_config
from package_diff import (
    _label_from_archive,
    collect_files,
    diff_nuget_versions,
    download_npm_package,
    download_package,
    extract_archive,
    generate_report,
)
from slack import Slack
from watchlist import ECOSYSTEM_LABELS, normalize, package_url, rank_text

log = logging.getLogger("monitor.analysis")


def _diff_one_artifact(
    package: str, old_version: str, new_version: str,
    tmp: Path, packagetype: str,
) -> str | None:
    """Download, extract, and diff a single artifact type. Returns report or None."""
    tag = packagetype.replace("bdist_", "")
    try:
        archive_old = download_package(package, old_version, tmp / f"dl_old_{tag}", packagetype=packagetype)
        archive_new = download_package(package, new_version, tmp / f"dl_new_{tag}", packagetype=packagetype)
    except RuntimeError:
        return None

    root_old = extract_archive(archive_old, tmp / f"ext_old_{tag}")
    root_new = extract_archive(archive_new, tmp / f"ext_new_{tag}")

    files_old = collect_files(root_old)
    files_new = collect_files(root_new)

    label_old = _label_from_archive(archive_old)
    label_new = _label_from_archive(archive_new)

    return generate_report(package, label_old, label_new, files_old, files_new)


def diff_package(package: str, old_version: str, new_version: str) -> tuple[str | None, Path | None]:
    """Download, extract, and diff two versions. Returns (report_text, temp_dir) or (None, None).

    Diffs both wheel and sdist when both are available for the old and new
    version, so attacks hidden in only one artifact type are still caught.
    """
    safe_name = package.replace("/", "_").replace("@", "")
    tmp = Path(tempfile.mkdtemp(prefix=f"scm_{safe_name}_"))
    try:
        reports: list[str] = []
        for ptype in ("bdist_wheel", "sdist"):
            report = _diff_one_artifact(package, old_version, new_version, tmp, ptype)
            if report:
                reports.append(report)

        if not reports:
            raise RuntimeError(f"No common artifact types for {package} {old_version} / {new_version}")

        if len(reports) > 1:
            log.info("Diffed both wheel and sdist for %s", package)

        combined = "\n\n---\n\n".join(reports)
        return combined, tmp
    except Exception:
        log.exception("Diff failed for %s %s->%s", package, old_version, new_version)
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None


def analyze_report(
    report: str,
    package: str,
    new_version: str,
    *,
    model: str | None = None,
    provider: str = "cursor",
    max_parts: int = 1,
) -> tuple[str, str, str | None]:
    """Review a diff in a disposable workspace with the configured provider."""
    safe_name = package.replace("/", "_").replace("@", "")
    with tempfile.TemporaryDirectory(prefix=f"scm_analyze_{safe_name}_") as workspace:
        diff_file = Path(workspace) / f"{safe_name}_diff.md"
        diff_file.write_text(report, encoding="utf-8")
        try:
            return review_diff(diff_file, provider=provider, model=model, max_parts=max_parts)
        except ReviewError as exc:
            log.error("Analysis failed for %s %s: %s", package, new_version, exc)
            return "error", str(exc), model


def send_slack_alert(
    package: str,
    version: str,
    rank: int | None,
    verdict: str,
    analysis: str,
    *, ecosystem: str, selected: bool,
) -> bool:
    """Send a malicious-verdict alert; return True only on confirmed delivery."""
    eco_label = ECOSYSTEM_LABELS.get(ecosystem, ecosystem)
    pkg_url = package_url(ecosystem, package, version)

    header = f":rotating_light: *Supply Chain Alert: {package} {version}*"
    body = (
        f"{header}\n\n"
        f"*Rank:* {rank_text(ecosystem, rank, selected)}\n"
        f"*Verdict:* `{verdict.upper()}`\n"
        f"*{eco_label}:* {pkg_url}\n\n"
        f"*Analysis summary (truncated):*\n"
        f"```\n{analysis[:2800]}\n```"
    )

    try:
        s = Slack()
        response = s.SendMessage(s.channel, body)
    except Exception as exc:  # noqa: BLE001 -- don't expose transport credentials in exceptions
        log.error("Failed to send Slack alert (%s)", type(exc).__name__)
        return False
    if isinstance(response, dict) and response.get("ok"):
        log.info("Slack alert sent for %s %s", package, version)
        return True
    log.error("Slack did not accept the alert for %s %s", package, version)
    return False


@dataclass
class Outcome:
    verdict: str
    previous_version: str | None = None
    report: str | None = None
    analysis: str | None = None
    error: str | None = None
    model: str | None = None


def _analyze_release(
    ecosystem: str,
    package: str,
    new_version: str,
    get_previous: Callable[[str, str], str | None],
    differ: Callable[[str, str, str], tuple[str | None, Path | None]],
    model: str | None,
    provider: str = "cursor",
    max_parts: int = 1,
) -> Outcome:
    tag = f"[{ecosystem}]"
    old_version = get_previous(package, new_version)
    if not old_version:
        log.warning("%s No previous version found for %s, skipping diff", tag, package)
        return Outcome("skipped", error="No previous version found")

    log.info("%s Diffing %s %s -> %s", tag, package, old_version, new_version)
    report, tmp_dir = differ(package, old_version, new_version)
    if not report:
        return Outcome(
            "error", old_version,
            error=f"Diff failed for {old_version} -> {new_version} (see monitor log)",
        )

    try:
        log.info("%s Analyzing diff for %s...", tag, package)
        verdict, analysis, reported_model = analyze_report(report, package, new_version, model=model,
                                                          provider=provider, max_parts=max_parts)
        log.info("%s Verdict for %s %s: %s", tag, package, new_version, verdict.upper())
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    if verdict == "error":
        return Outcome("error", old_version, report, error=analysis)
    return Outcome(verdict, old_version, report, analysis=analysis, model=reported_model)


def npm_diff_package(
    package: str, old_version: str, new_version: str
) -> tuple[str | None, Path | None]:
    """Download, extract, and diff two npm package versions."""
    safe_name = package.replace("/", "_").replace("@", "")
    tmp = Path(tempfile.mkdtemp(prefix=f"scm_npm_{safe_name}_"))
    try:
        archive_old = download_npm_package(package, old_version, tmp / "dl_old")
        archive_new = download_npm_package(package, new_version, tmp / "dl_new")

        root_old = extract_archive(archive_old, tmp / "ext_old")
        root_new = extract_archive(archive_new, tmp / "ext_new")

        files_old = collect_files(root_old)
        files_new = collect_files(root_new)

        label_old = _label_from_archive(archive_old)
        label_new = _label_from_archive(archive_new)

        report = generate_report(package, label_old, label_new, files_old, files_new)
        return report, tmp
    except Exception:
        log.exception("npm diff failed for %s %s->%s", package, old_version, new_version)
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None


def nuget_diff_package(
    package: str, old_version: str, new_version: str,
) -> tuple[str | None, Path | None]:
    """Download, extract, (optionally decompile,) and diff two NuGet package versions."""
    safe_name = package.replace("/", "_")
    tmp = Path(tempfile.mkdtemp(prefix=f"scm_nuget_{safe_name}_"))
    try:
        report = diff_nuget_versions(package, old_version, new_version, tmp)
        return report, tmp
    except Exception:
        log.exception("[nuget] Diff failed for %s %s->%s", package, old_version, new_version)
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None


class AnalysisService:
    """Run one release under a DB claim shared by pollers and dashboard workers."""

    def __init__(
        self, db: Database, *, provider: str = "cursor", model: str | None = None, max_parts: int = 1, mail: bool = False,
        slack: bool = False, mail_config: Path = MAIL_CONFIG_PATH,
        error_interval: float = DEFAULT_ERROR_INTERVAL,
    ):
        self.db = db
        check_provider(provider, max_parts)
        self.provider = provider
        self.max_parts = max_parts
        self.model = model or (CURSOR_MODEL if provider == "cursor" else None)
        self._overrides = {"mail": mail, "slack": slack}
        self._mail_config = Path(mail_config)
        self._error_interval = error_interval
        self._mail: MailNotifier | None = None
        self._lock = threading.Condition()
        self._active = 0
        self._closing = False
        if mail:
            self._load_mail()
        if slack:
            Slack()

    def _load_mail(self) -> MailConfig:
        try:
            return load_mail_config(self._mail_config)
        except (OSError, ValueError, TypeError):
            raise ValueError("Configure valid local SMTP settings before enabling e-mail") from None

    def settings(self) -> dict:
        saved = self.db.notification_settings()
        return {
            "saved": saved,
            "effective": {key: value or self._overrides[key] for key, value in saved.items()},
            "overrides": self._overrides.copy(),
        }

    def set_settings(self, mail: bool, slack: bool) -> dict:
        if not isinstance(mail, bool) or not isinstance(slack, bool):
            raise ValueError("Mail and Slack switches must be booleans")  # noqa: TRY004 -- settings validation contract
        # Validate before persisting either switch. Never make a test delivery.
        saved = self.db.notification_settings()
        mail_config = self._load_mail() if mail and not saved["mail"] else None
        if slack and not saved["slack"]:
            Slack()
        self.db.set_notification_settings(mail=mail, slack=slack)
        if mail_config is not None:
            with self._lock:
                if self._mail is not None:
                    self._mail.config = mail_config
        return self.settings()

    def _mail_enabled(self) -> bool:
        return self._overrides["mail"] or self.db.notification_settings()["mail"]

    def _mailer(self) -> MailNotifier:
        with self._lock:
            if self._mail is None:
                self._mail = MailNotifier(
                    self._load_mail(), self.db, error_interval=self._error_interval,
                    enabled=self._mail_enabled,
                )
                self._mail.start()
            return self._mail

    @contextmanager
    def _activity(self) -> Iterator[None]:
        with self._lock:
            if self._closing:
                raise RuntimeError("The analysis service is stopping")
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1
                self._lock.notify_all()

    def close(self) -> None:
        with self._lock:
            self._closing = True
            self._lock.wait_for(lambda: self._active == 0)
            mail, self._mail = self._mail, None
        if mail is not None:
            mail.close()

    def run_manual(self, watch: dict, version: str, force: bool) -> int:
        ecosystem, package = watch["ecosystem"], watch["package"]
        key = normalize(ecosystem, package)
        with self._activity():
            def ensure_selected() -> None:
                current = self.db.get_watch(ecosystem, key)
                if current is None or current["id"] != watch["id"]:
                    raise ValueError("This library is no longer selected")

            ensure_selected()
            choices = registry_versions.get_version_choices(ecosystem, package)
            target = next((choice for choice in choices if choice["version"] == version), None)
            if target is None:
                raise ValueError("The selected version is no longer available")
            ensure_selected()
            release_id, _ = self._run(
                ecosystem, package, version, rank=None, selected=True, force=force, manual=True,
                get_previous=lambda _pkg, _ver: target["previous_version"],
            )
            return release_id

    def run_poll(
        self, ecosystem: str, package: str, version: str, rank: int | None, *,
        selected: bool, get_previous: Callable[[str, str], str | None], force: bool = False,
    ) -> str:
        with self._activity():
            _, verdict = self._run(
                ecosystem, package, version, rank=rank, selected=selected, force=force,
                manual=False, get_previous=get_previous,
            )
            return verdict

    def _run(
        self, ecosystem: str, package: str, version: str, *, rank: int | None, selected: bool,
        get_previous: Callable[[str, str], str | None], force: bool, manual: bool,
    ) -> tuple[int, str]:
        differ = {"pypi": diff_package, "npm": npm_diff_package, "nuget": nuget_diff_package}[ecosystem]
        release_id, action = self.db.claim_release(
            ecosystem, package, normalize(ecosystem, package), version, rank=rank, selected=selected,
            provider=self.provider, model=self.model, force=force, manual=manual, owner=self.db.owner,
        )
        if action != "claimed":
            log.info("[%s] %s %s is %s, skipping", ecosystem, package, version, action)
            return release_id, "duplicate"
        try:
            started = time.monotonic()
            try:
                outcome = _analyze_release(ecosystem, package, version, get_previous, differ, self.model,
                                           self.provider, self.max_parts)
            except Exception:
                log.exception("[%s] Unexpected failure processing %s %s", ecosystem, package, version)
                outcome = Outcome("error", error=traceback.format_exc())
            duration_ms = int((time.monotonic() - started) * 1000)
            try:
                self.db.finish_release(
                    release_id, outcome.verdict, previous_version=outcome.previous_version,
                    analysis=outcome.analysis, error=outcome.error, diff_report=outcome.report,
                    duration_ms=duration_ms, model=outcome.model,
                )
            except Exception:
                self.db.finish_release(release_id, "error", error="Could not store the analysis result")
                raise
            self._notify({
                "id": release_id, "ecosystem": ecosystem, "package": package, "version": version,
                "rank": rank, "selected": selected, "status": outcome.verdict,
                "previous_version": outcome.previous_version, "analysis": outcome.analysis,
                "error": outcome.error,
            })
            return release_id, outcome.verdict
        finally:
            self.db.release_claim(release_id, self.db.owner)

    def _notify(self, release: dict) -> None:
        release_id, verdict = release["id"], release["status"]
        if verdict not in ("malicious", "error", "unknown"):
            return
        enabled = self.settings()["effective"]
        if verdict == "malicious" and enabled["slack"] and not self.db.notification_sent(release_id, "slack", verdict):
            sent = send_slack_alert(
                release["package"], release["version"], release["rank"], verdict, release["analysis"] or "",
                ecosystem=release["ecosystem"], selected=release["selected"],
            )
            self.db.record_notification(
                release_id, "slack", verdict, success=sent, error=None if sent else "Slack alert was not delivered",
            )
        if enabled["mail"] and not self.db.notification_sent(release_id, "mail", verdict):
            try:
                mail = self._mailer()
            except ValueError as exc:
                self.db.record_notification(release_id, "mail", verdict, success=False, error=str(exc))
                log.warning("%s", exc)
                return
            if verdict == "malicious":
                mail.send_alert(release)
            else:
                mail.queue_error(release)
