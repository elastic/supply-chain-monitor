# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""Bounded manual-analysis worker. SQLite arbitrates the FIFO across processes."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from typing import Any

from db import Database, ManualQueueFull

MAX_WAITING = 10
__all__ = ["MAX_WAITING", "ManualJobs", "ManualQueueFull"]


class ManualJobs:
    def __init__(self, db: Database, run: Callable[[dict[str, Any], str, bool], int]):
        self._db = db
        self._run = run
        self._service = uuid.uuid4().hex
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._closed = False
        self._running: int | None = None
        self._thread = threading.Thread(target=self._work, name="manual-analysis", daemon=True)
        self._thread.start()

    def submit(self, watch: dict[str, Any], version: str, force: bool = False) -> dict[str, Any]:
        if not isinstance(version, str) or not version.strip() or not isinstance(force, bool):
            raise ValueError("Expected a version string and a boolean force flag")
        with self._lock:
            if self._closed:
                raise ValueError("The manual analysis worker has stopped")
            result = self._db.enqueue_manual(watch, version, force, self._service, MAX_WAITING)
            self._wake.set()
            return result

    def recent(self) -> list[dict[str, Any]]:
        return self._db.recent_manual_jobs()

    def close(self) -> None:
        """Stop admission, interrupt unstarted jobs, then drain the active callback."""
        with self._lock:
            self._closed = True
            self._db.interrupt_manual_jobs(self._service, self._running)
            self._wake.set()
        self._thread.join()

    def _work(self) -> None:
        wait: float | None = None
        try:
            while True:
                self._wake.wait(wait)
                with self._lock:
                    self._wake.clear()
                    if self._closed:
                        return
                    job, blocked = self._db.next_manual_job(self._service)
                    if not job:
                        # Another process cannot signal our Event. Poll only
                        # while this service actually has work waiting for it.
                        wait = 0.25 if blocked else None
                        continue
                    self._running = job["id"]
                try:
                    watch = self._db.get_watch_by_id(job["watch_id"])
                    if not watch or (watch["ecosystem"], watch["package_key"]) != (
                        job["ecosystem"], job["package_key"],
                    ):
                        raise ValueError("This library is no longer selected")
                    release_id = self._run(watch, job["version"], bool(job["force"]))
                    if not isinstance(release_id, int) or isinstance(release_id, bool) or release_id <= 0:
                        raise ValueError("Analysis did not return a stored release")
                    self._db.finish_manual_job(job["id"], self._service, release_id, None)
                except Exception as exc:  # noqa: BLE001 - record callback failures without dropping the queue
                    error = (str(exc) or type(exc).__name__)[:2000]
                    self._db.finish_manual_job(job["id"], self._service, None, error)
                with self._lock:
                    self._running = None
                wait = 0
        finally:
            try:
                with self._lock:
                    self._closed = True
                    self._db.interrupt_manual_jobs(self._service)
            finally:
                self._db.close()
