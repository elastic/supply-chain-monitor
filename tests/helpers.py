"""Shared test helpers (no network access)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from db import Database


class TempDatabaseTestCase(unittest.TestCase):
    """Gives each test a fresh SQLite database in a temporary directory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db = Database(self.tmp / "monitor.db")
        self.addCleanup(self.db.close)

    def add_release(
        self,
        status: str,
        *,
        ecosystem: str = "pypi",
        package: str = "demo",
        version: str = "1.0.1",
        selected: bool = False,
        rank: int | None = 10,
        diff: str | None = "--- a\n+++ b\n",
        error: str | None = None,
        analysis: str | None = None,
    ) -> int:
        release_id = self.db.start_release(
            ecosystem, package, package.lower(), version, rank=rank, selected=selected, model=None,
        )
        self.db.finish_release(
            release_id, status, previous_version="1.0.0", analysis=analysis, error=error,
            diff_report=diff, duration_ms=5,
        )
        return release_id
