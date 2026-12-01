# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
SQLite storage for monitor results, selected libraries, and polling health.

One connection is opened per thread (the monitor runs one polling thread per
ecosystem and the dashboard serves requests from worker threads). WAL mode
lets the dashboard read while the monitor writes.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
import uuid
import weakref
import zlib
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "monitor.db"

SCHEMA_VERSION = 3
MAX_DIFF_BYTES = 5 * 1024 * 1024
TRUNCATION_NOTE = "\n\n[... diff truncated by supply-chain-monitor: {total:,} bytes total ...]\n"

STATUSES = ("processing", "benign", "malicious", "unknown", "error", "skipped")
FINAL_VERDICTS = ("benign", "malicious", "skipped")
KEEP_DIFF_STATUSES = ("malicious", "unknown", "error")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS releases (
    id               INTEGER PRIMARY KEY,
    ecosystem        TEXT NOT NULL,
    package          TEXT NOT NULL,
    package_key      TEXT NOT NULL,
    version          TEXT NOT NULL,
    previous_version TEXT,
    rank             INTEGER,
    selected         INTEGER NOT NULL DEFAULT 0,
    status           TEXT NOT NULL,
    analysis         TEXT,
    error            TEXT,
    diff_report      BLOB,
    diff_bytes       INTEGER,
    diff_truncated   INTEGER NOT NULL DEFAULT 0,
    model            TEXT,
    detected_at      TEXT NOT NULL,
    completed_at     TEXT,
    duration_ms      INTEGER,
    UNIQUE (ecosystem, package_key, version)
);
CREATE INDEX IF NOT EXISTS idx_releases_detected ON releases (detected_at);
CREATE INDEX IF NOT EXISTS idx_releases_status ON releases (status);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY,
    release_id INTEGER NOT NULL REFERENCES releases (id) ON DELETE CASCADE,
    channel    TEXT NOT NULL,
    verdict    TEXT NOT NULL,
    sent_at    TEXT NOT NULL,
    success    INTEGER NOT NULL,
    error      TEXT
);
CREATE INDEX IF NOT EXISTS idx_notifications_release ON notifications (release_id);

CREATE TABLE IF NOT EXISTS watchlist (
    id          INTEGER PRIMARY KEY,
    ecosystem   TEXT NOT NULL,
    package     TEXT NOT NULL,
    package_key TEXT NOT NULL,
    source      TEXT NOT NULL CHECK (source IN ('file', 'ui')),
    note        TEXT,
    added_at    TEXT NOT NULL,
    UNIQUE (ecosystem, package_key)
);

CREATE TABLE IF NOT EXISTS known_versions (
    ecosystem     TEXT NOT NULL,
    package_key   TEXT NOT NULL,
    version       TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package_key, version)
);

CREATE TABLE IF NOT EXISTS poll_status (
    ecosystem       TEXT PRIMARY KEY,
    last_poll_at    TEXT,
    last_success_at TEXT,
    last_error      TEXT,
    last_error_at   TEXT,
    position        TEXT
);
"""

# Additive migration: the original release IDs, diffs and delivery history
# remain in place. A release claim outlives its verdict until delivery ends.
_SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS release_claims (
    release_id INTEGER PRIMARY KEY REFERENCES releases(id),
    owner TEXT NOT NULL, lease TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS digest_claims (
    release_id INTEGER NOT NULL REFERENCES releases(id),
    verdict TEXT NOT NULL, owner TEXT NOT NULL, lease TEXT NOT NULL,
    PRIMARY KEY (release_id, verdict)
);
CREATE TABLE IF NOT EXISTS manual_jobs (
    id INTEGER PRIMARY KEY, watch_id INTEGER NOT NULL,
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, package_key TEXT NOT NULL,
    version TEXT NOT NULL, force INTEGER NOT NULL, owner TEXT NOT NULL, lease TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued','running','completed','error','interrupted')),
    submitted_at TEXT NOT NULL, started_at TEXT, completed_at TEXT,
    release_id INTEGER REFERENCES releases(id), error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS manual_active_target ON manual_jobs(ecosystem, package_key, version)
    WHERE state IN ('queued','running');
CREATE UNIQUE INDEX IF NOT EXISTS manual_single_runner ON manual_jobs(state) WHERE state='running';
CREATE INDEX IF NOT EXISTS manual_waiting ON manual_jobs(id) WHERE state='queued';
CREATE TABLE IF NOT EXISTS notification_settings (
    id INTEGER PRIMARY KEY CHECK(id=1), mail INTEGER NOT NULL, slack INTEGER NOT NULL
);
INSERT OR IGNORE INTO notification_settings(id,mail,slack) VALUES(1,0,0);
"""

_JOB_COLUMNS = """
    j.id, j.watch_id, j.ecosystem, j.package, j.package_key, j.version, j.force, j.state,
    j.submitted_at, j.started_at, j.completed_at, j.release_id, j.error, r.status AS release_status
"""
_UNFINISHED = "state IN ('queued','running')"
_INTERRUPTED = "Interrupted: monitor stopped while this release was being processed"


class ManualQueueFull(Exception):
    """All waiting slots are occupied; duplicate submissions still succeed."""

_RELEASE_LIST_COLUMNS = """
    r.id, r.ecosystem, r.package, r.version, r.previous_version, r.rank,
    r.selected, r.status, r.detected_at, r.completed_at, r.duration_ms,
    r.diff_bytes, r.diff_truncated, (r.diff_report IS NOT NULL) AS has_diff,
    (SELECT GROUP_CONCAT(DISTINCT n.channel) FROM notifications n
      WHERE n.release_id = r.id AND n.success = 1) AS notified
"""


def utc_timestamp(epoch: float | None = None) -> str:
    """Return an ISO 8601 UTC timestamp (``YYYY-MM-DDTHH:MM:SSZ``) that sorts lexically."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def compress_report(report: str) -> tuple[bytes, int, bool]:
    """Return (zlib blob, original size in bytes, truncated?) for a diff report."""
    raw = report.encode("utf-8", errors="replace")
    total = len(raw)
    truncated = total > MAX_DIFF_BYTES
    if truncated:
        raw = raw[:MAX_DIFF_BYTES] + TRUNCATION_NOTE.format(total=total).encode("utf-8")
    return zlib.compress(raw, 6), total, truncated


def decompress_report(blob: bytes) -> str:
    return zlib.decompress(blob).decode("utf-8", errors="replace")


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def _close_lease(conn: sqlite3.Connection, path: Path, pid: int) -> None:
    conn.close()
    if os.getpid() == pid:
        path.unlink(missing_ok=True)


class Database:
    """Thread-safe facade over the monitor's SQLite database."""

    def __init__(self, path: str | Path = DEFAULT_DB_PATH):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self.owner = uuid.uuid4().hex
        self._lease: weakref.finalize | None = None
        self._init_schema()
        self.recover_interrupted()

    # -- connection handling -------------------------------------------------

    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")

    def _init_schema(self) -> None:
        conn = self.conn
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(
                f"{self.path} has schema version {version}, newer than supported {SCHEMA_VERSION}"
            )
        if version < 2:
            conn.executescript(f"BEGIN IMMEDIATE;{_SCHEMA}{_SCHEMA_V2}COMMIT;")
        if version < 3:
            with self.transaction() as tx:
                # Another process may have migrated while we waited for the lock.
                if tx.execute("PRAGMA user_version").fetchone()[0] < 3:
                    tx.execute("ALTER TABLE releases ADD COLUMN provider TEXT NOT NULL DEFAULT 'cursor'")
                    tx.execute("PRAGMA user_version = 3")

    # SQLite's OS locks are portable, released on process death, and do not
    # expire during a long model call. Hold an exclusive transaction on a tiny
    # private sidecar *only* while this instance owns work. Access to these
    # sidecars is serialized by BEGIN IMMEDIATE on the main DB. In particular
    # close() from an HTTP thread must never relinquish the process lease.
    def _lease_path(self, token: str) -> Path:
        if len(token) != 32 or any(ch not in "0123456789abcdef" for ch in token):
            raise ValueError("Invalid database lease")
        return self.path.with_name(f"{self.path.name}.lease-{token}")

    def _ensure_lease(self) -> None:
        if self._lease is None:
            path = self._lease_path(self.owner)
            lease = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
            try:
                lease.execute("BEGIN EXCLUSIVE")
            except BaseException:
                lease.close()
                raise
            self._lease = weakref.finalize(self, _close_lease, lease, path, os.getpid())

    def _release_idle_lease(self, tx: sqlite3.Connection) -> None:
        if self._lease is not None and not tx.execute(
            "SELECT 1 FROM release_claims WHERE lease=? UNION ALL "
            "SELECT 1 FROM digest_claims WHERE lease=? UNION ALL "
            f"SELECT 1 FROM manual_jobs WHERE lease=? AND {_UNFINISHED} LIMIT 1",
            (self.owner,) * 3,
        ).fetchone():
            self._lease()
            self._lease = None

    def _is_orphan(self, token: str) -> bool:
        if token == self.owner and self._lease is not None:
            return False
        path = self._lease_path(token)
        if not path.exists():
            return True
        probe = sqlite3.connect(str(path), timeout=0, isolation_level=None)
        try:
            probe.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
            return False
        finally:
            probe.close()
        path.unlink(missing_ok=True)
        return True

    # -- releases --------------------------------------------------------------

    def get_release_status(self, ecosystem: str, package_key: str, version: str) -> str | None:
        row = self.conn.execute(
            "SELECT status FROM releases WHERE ecosystem = ? AND package_key = ? AND version = ?",
            (ecosystem, package_key, version),
        ).fetchone()
        return row["status"] if row else None

    def recorded_versions(self, ecosystem: str, package_key: str) -> dict[str, dict[str, Any]]:
        return {
            row["version"]: {"release_id": row["id"], "status": row["status"]}
            for row in self.conn.execute(
                "SELECT version,id,status FROM releases WHERE ecosystem=? AND package_key=?",
                (ecosystem, package_key),
            )
        }

    def claim_release(
        self, ecosystem: str, package: str, package_key: str, version: str, *,
        rank: int | None, selected: bool, model: str | None, force: bool = False,
        owner: str, manual: bool = False, provider: str = "cursor",
    ) -> tuple[int, str]:
        target = (ecosystem, package_key, version)
        with self.transaction() as tx:
            job = tx.execute(
                "SELECT id,owner,lease,state FROM manual_jobs WHERE ecosystem=? AND package_key=? "
                f"AND version=? AND {_UNFINISHED}", target,
            ).fetchone()
            if job and self._is_orphan(job["lease"]):
                self._recover_lease(tx, job["lease"])
                job = None
            row = tx.execute(
                "SELECT r.id,r.status,c.lease,c.owner FROM releases r LEFT JOIN release_claims c "
                "ON c.release_id=r.id WHERE ecosystem=? AND package_key=? AND version=?", target,
            ).fetchone()
            if job and not manual:
                # The manual request won admission, even if its worker is
                # queued or still checking registry metadata. A poller needs a
                # real release ID to report; reserve it on behalf of that job.
                if row:
                    return row["id"], "active"
                rid = self.start_release(
                    ecosystem, package, package_key, version, rank=rank, selected=selected, model=model, provider=provider,
                )
                tx.execute("INSERT INTO release_claims VALUES(?,?,?)", (rid, job["owner"], job["lease"]))
                tx.execute("UPDATE manual_jobs SET release_id=? WHERE id=?", (rid, job["id"]))
                return rid, "active"
            if row is not None:
                status, lease = row["status"], row["lease"]
                reserved = (job and manual and job["state"] == "running" and
                            job["lease"] == self.owner == lease and row["owner"] == job["owner"])
                if reserved:
                    tx.execute("DELETE FROM release_claims WHERE release_id=?", (row["id"],))
                elif lease is not None:
                    if not self._is_orphan(lease):
                        return row["id"], "active"
                    self._recover_lease(tx, lease)
                    if status == "processing":
                        status = "error"
                if not reserved and status == "processing":
                    return row["id"], "active"
                if not reserved and not force and (manual or status not in ("unknown", "error")):
                    return row["id"], "existing"
            self._ensure_lease()
            release_id = self.start_release(
                ecosystem, package, package_key, version, rank=rank, selected=selected, model=model, provider=provider,
            )
            tx.execute("INSERT INTO release_claims VALUES(?,?,?)", (release_id, owner, self.owner))
            tx.execute(
                "UPDATE manual_jobs SET release_id=? WHERE ecosystem=? AND package_key=? AND version=? "
                "AND state='running'", (release_id, *target),
            )
            return release_id, "claimed"

    def release_claim(self, release_id: int, owner: str) -> None:
        with self.transaction() as tx:
            freed = tx.execute(
                "DELETE FROM release_claims WHERE release_id=? AND owner=? AND lease=?",
                (release_id, owner, self.owner),
            ).rowcount
            if freed:
                tx.execute(
                    "UPDATE releases SET status='error', completed_at=?,error=? "
                    "WHERE id=? AND status='processing'", (utc_timestamp(), _INTERRUPTED, release_id),
                )
                self._release_idle_lease(tx)

    def start_release(
        self,
        ecosystem: str,
        package: str,
        package_key: str,
        version: str,
        *,
        rank: int | None,
        selected: bool,
        model: str | None,
        provider: str = "cursor",
    ) -> int:
        """Insert (or reset) a release row in ``processing`` state and return its id."""
        now = utc_timestamp()
        self.conn.execute(
            """
            INSERT INTO releases
                (ecosystem, package, package_key, version, rank, selected, status, model, provider, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, 'processing', ?, ?, ?)
            ON CONFLICT (ecosystem, package_key, version) DO UPDATE SET
                package = excluded.package,
                rank = excluded.rank,
                selected = excluded.selected,
                status = 'processing',
                model = excluded.model,
                provider = excluded.provider,
                analysis = NULL,
                error = NULL,
                previous_version = NULL,
                diff_report = NULL,
                diff_bytes = NULL,
                diff_truncated = 0,
                completed_at = NULL,
                duration_ms = NULL
            """,
            (ecosystem, package, package_key, version, rank, int(selected), model, provider, now),
        )
        row = self.conn.execute(
            "SELECT id FROM releases WHERE ecosystem = ? AND package_key = ? AND version = ?",
            (ecosystem, package_key, version),
        ).fetchone()
        return int(row["id"])

    def finish_release(
        self,
        release_id: int,
        status: str,
        *,
        previous_version: str | None = None,
        analysis: str | None = None,
        error: str | None = None,
        diff_report: str | None = None,
        duration_ms: int | None = None,
        model: str | None = None,
    ) -> None:
        if status not in STATUSES or status == "processing":
            raise ValueError(f"Invalid final status: {status!r}")
        blob, size, truncated = (None, None, False)
        if diff_report:
            blob, size, truncated = compress_report(diff_report)
        self.conn.execute(
            """
            UPDATE releases SET
                status = ?, previous_version = ?, analysis = ?, error = ?,
                diff_report = ?, diff_bytes = ?, diff_truncated = ?,
                completed_at = ?, duration_ms = ?, model = COALESCE(?, model)
            WHERE id = ?
            """,
            (
                status, previous_version, analysis, error,
                blob, size, int(truncated),
                utc_timestamp(), duration_ms, model, release_id,
            ),
        )

    def recover_interrupted(self) -> int:
        """Recover abandoned work, including processing rows from before v2."""
        with self.transaction() as tx:
            count = tx.execute(
                "UPDATE releases SET status='error', completed_at=?,error=? "
                "WHERE status='processing' AND id NOT IN (SELECT release_id FROM release_claims)",
                (utc_timestamp(), _INTERRUPTED),
            ).rowcount
            return count + self._recover_orphans(tx)

    def _recover_orphans(self, tx: sqlite3.Connection) -> int:
        tokens = tx.execute(
            "SELECT lease FROM release_claims UNION SELECT lease FROM digest_claims UNION "
            f"SELECT lease FROM manual_jobs WHERE {_UNFINISHED}"
        ).fetchall()
        return sum(self._recover_lease(tx, r[0]) for r in tokens if self._is_orphan(r[0]))

    def _recover_lease(self, tx: sqlite3.Connection, token: str) -> int:
        now = utc_timestamp()
        count = tx.execute(
            "UPDATE releases SET status='error', completed_at=?, error=? WHERE status='processing' "
            "AND id IN (SELECT release_id FROM release_claims WHERE lease=?)", (now, _INTERRUPTED, token),
        ).rowcount
        tx.execute("DELETE FROM release_claims WHERE lease=?", (token,))
        tx.execute("DELETE FROM digest_claims WHERE lease=?", (token,))
        tx.execute(
            f"UPDATE manual_jobs SET state='interrupted',completed_at=?,error=? WHERE {_UNFINISHED} AND lease=?",
            (now, "Interrupted: the worker stopped before this job finished", token),
        )
        return count

    # -- manual work -----------------------------------------------------------

    def enqueue_manual(
        self, watch: dict[str, Any], version: str, force: bool, service: str, max_waiting: int,
    ) -> dict[str, Any]:
        target = (watch["ecosystem"], watch["package_key"], version)
        with self.transaction() as tx:
            current = self.get_watch_by_id(watch["id"])
            if not current or (current["ecosystem"], current["package_key"]) != target[:2]:
                raise ValueError("This library is no longer selected")
            self._recover_orphans(tx)
            job = tx.execute(
                f"SELECT id FROM manual_jobs WHERE ecosystem=? AND package_key=? AND version=? AND {_UNFINISHED}",
                target,
            ).fetchone()
            if job:
                return {"job": self._manual_job(job["id"])}
            release = tx.execute(
                "SELECT r.id,r.status,c.lease FROM releases r LEFT JOIN release_claims c ON c.release_id=r.id "
                "WHERE ecosystem=? AND package_key=? AND version=?", target,
            ).fetchone()
            if release:
                if release["lease"] or release["status"] == "processing":
                    return {"release_id": release["id"], "active": True}
                if not force:
                    return {"release_id": release["id"], "existing": True}
            # Reserve the running slot synchronously: even a burst of submits
            # before the worker gets CPU can admit exactly 1 + max_waiting.
            self._promote_manual(tx)
            occupied = tx.execute("SELECT 1 FROM manual_jobs WHERE state='running'").fetchone()
            if occupied and tx.execute(
                "SELECT COUNT(*) FROM manual_jobs WHERE state='queued'"
            ).fetchone()[0] >= max_waiting:
                raise ManualQueueFull("The manual analysis queue is full")
            self._ensure_lease()
            now = utc_timestamp()
            inserted = tx.execute(
                "INSERT INTO manual_jobs(watch_id,ecosystem,package,package_key,version,force,owner,"
                "lease,state,submitted_at,started_at,release_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (current["id"], target[0], current["package"], target[1], version, force, service,
                 self.owner, "queued" if occupied else "running", now, None if occupied else now,
                 release["id"] if release else None),
            )
            assert inserted.lastrowid is not None
            return {"job": self._manual_job(inserted.lastrowid)}

    @staticmethod
    def _promote_manual(tx: sqlite3.Connection) -> None:
        tx.execute(
            "UPDATE manual_jobs SET state='running',started_at=? "
            "WHERE id=(SELECT MIN(id) FROM manual_jobs WHERE state='queued') "
            "AND NOT EXISTS (SELECT 1 FROM manual_jobs WHERE state='running')", (utc_timestamp(),),
        )

    def _manual_job(self, job_id: int) -> dict[str, Any]:
        return dict(self.conn.execute(
            f"SELECT {_JOB_COLUMNS} FROM manual_jobs j LEFT JOIN releases r ON r.id=j.release_id WHERE j.id=?",
            (job_id,),
        ).fetchone())

    def recent_manual_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        return [dict(row) for row in self.conn.execute(
            f"WITH active AS (SELECT id FROM manual_jobs WHERE {_UNFINISHED}), "
            f"recent AS (SELECT id FROM manual_jobs WHERE NOT ({_UNFINISHED}) ORDER BY id DESC "
            "LIMIT MAX(0, ? - (SELECT COUNT(*) FROM active))) "
            f"SELECT {_JOB_COLUMNS} FROM manual_jobs j LEFT JOIN releases r ON r.id=j.release_id "
            "WHERE j.id IN (SELECT id FROM active UNION ALL SELECT id FROM recent) ORDER BY j.id DESC",
            (limit,),
        )]

    def next_manual_job(self, service: str) -> tuple[dict[str, Any] | None, bool]:
        """Return this worker's active job or whether another worker blocks it."""
        with self.transaction() as tx:
            if not tx.execute(
                f"SELECT 1 FROM manual_jobs WHERE owner=? AND {_UNFINISHED} LIMIT 1", (service,),
            ).fetchone():
                return None, False
            self._recover_orphans(tx)
            self._promote_manual(tx)
            row = tx.execute(
                "SELECT id FROM manual_jobs WHERE owner=? AND state='running'", (service,),
            ).fetchone()
            return (self._manual_job(row["id"]), False) if row else (None, True)

    def finish_manual_job(
        self, job_id: int, service: str, release_id: int | None, error: str | None,
    ) -> None:
        with self.transaction() as tx:
            tx.execute(
                "UPDATE manual_jobs SET state=?,completed_at=?,release_id=COALESCE(?,release_id),error=? "
                "WHERE id=? AND owner=? AND state='running'",
                ("completed" if error is None else "error", utc_timestamp(), release_id, error, job_id, service),
            )
            self._cancel_reservations(tx, service)
            self._release_idle_lease(tx)

    def interrupt_manual_jobs(self, service: str, except_job: int | None = None) -> None:
        with self.transaction() as tx:
            tx.execute(
                "UPDATE manual_jobs SET state='interrupted',completed_at=?,error=? "
                f"WHERE owner=? AND {_UNFINISHED} AND id IS NOT ?",
                (utc_timestamp(), "Interrupted: the worker stopped before this job finished", service, except_job),
            )
            self._cancel_reservations(tx, service)
            self._release_idle_lease(tx)

    def _cancel_reservations(self, tx: sqlite3.Connection, service: str) -> None:
        # A registry/selection error or shutdown can retire a job before its
        # worker takes over the release ID reserved on its behalf by a poller.
        retired = (
            "SELECT c.release_id FROM release_claims c WHERE c.owner=? AND c.lease=? "
            "AND NOT EXISTS (SELECT 1 FROM manual_jobs a WHERE a.release_id=c.release_id "
            f"AND a.owner=c.owner AND a.{_UNFINISHED})"
        )
        tx.execute(
            f"UPDATE releases SET status='error', completed_at=?,error=? WHERE status='processing' AND id IN ({retired})",
            (utc_timestamp(), _INTERRUPTED, service, self.owner),
        )
        tx.execute(f"DELETE FROM release_claims WHERE release_id IN ({retired})", (service, self.owner))

    def purge_old_diffs(self, days: int) -> int:
        """Drop stored diffs older than *days*, keeping malicious/unknown/error ones."""
        if days <= 0:
            return 0
        cutoff = utc_timestamp(time.time() - days * 86400)
        placeholders = ",".join("?" for _ in KEEP_DIFF_STATUSES)
        cur = self.conn.execute(
            f"UPDATE releases SET diff_report = NULL "
            f"WHERE diff_report IS NOT NULL AND completed_at < ? AND status NOT IN ({placeholders})",
            (cutoff, *KEEP_DIFF_STATUSES),
        )
        return cur.rowcount

    def list_releases(
        self,
        *,
        ecosystem: str | None = None,
        package_key: str | None = None,
        status: str | None = None,
        selected: bool | None = None,
        query: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if ecosystem:
            where.append("r.ecosystem = ?")
            params.append(ecosystem)
        if package_key is not None:
            where.append("r.package_key = ?")
            params.append(package_key)
        if status:
            where.append("r.status = ?")
            params.append(status)
        if selected is not None:
            where.append("r.selected = ?")
            params.append(int(selected))
        if query:
            escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("(r.package LIKE ? ESCAPE '\\' OR r.version LIKE ? ESCAPE '\\')")
            params.extend([f"%{escaped}%", f"%{escaped}%"])
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        total = self.conn.execute(
            f"SELECT COUNT(*) FROM releases r {clause}", params,
        ).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT {_RELEASE_LIST_COLUMNS} FROM releases r {clause} "
            "ORDER BY r.detected_at DESC, r.id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [dict(r) for r in rows], int(total)

    def list_libraries(
        self, *, ecosystem: str | None = None, query: str = "", limit: int = 50, offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        catalog = """
            WITH libraries AS (
                SELECT ecosystem, package_key, package FROM watchlist
                UNION ALL
                SELECT r.ecosystem, r.package_key, MIN(r.package) AS package FROM releases r
                WHERE NOT EXISTS (
                    SELECT 1 FROM watchlist w
                    WHERE w.ecosystem = r.ecosystem AND w.package_key = r.package_key
                )
                GROUP BY r.ecosystem, r.package_key
            )
        """
        filters = []
        params: list[str] = []
        if ecosystem:
            filters.append("ecosystem = ?")
            params.append(ecosystem)
        if query:
            filters.append("(instr(lower(package), ?) > 0 OR instr(package_key, ?) > 0)")
            params.extend([query.lower(), query.lower()])
        source = "FROM libraries"
        if filters:
            source += " WHERE " + " AND ".join(filters)
        total = self.conn.execute(f"{catalog} SELECT COUNT(*) {source}", params).fetchone()[0]
        rows = self.conn.execute(
            f"{catalog} SELECT ecosystem, package_key, package {source} "
            "ORDER BY ecosystem, package_key LIMIT ? OFFSET ?", [*params, limit, offset],
        )
        return [dict(r) for r in rows], int(total)

    def get_release(self, release_id: int) -> dict[str, Any] | None:
        row = self.conn.execute(
            f"SELECT {_RELEASE_LIST_COLUMNS}, r.analysis, r.error, r.model, r.provider "
            "FROM releases r WHERE r.id = ?",
            (release_id,),
        ).fetchone()
        release = _row_to_dict(row)
        if release is None:
            return None
        release["notifications"] = [
            dict(n) for n in self.conn.execute(
                "SELECT channel, verdict, sent_at, success, error FROM notifications "
                "WHERE release_id = ? ORDER BY id",
                (release_id,),
            )
        ]
        return release

    def get_diff(self, release_id: int) -> str | None:
        row = self.conn.execute(
            "SELECT diff_report FROM releases WHERE id = ?", (release_id,),
        ).fetchone()
        if row is None or row["diff_report"] is None:
            return None
        return decompress_report(row["diff_report"])

    def summary(self, now: float | None = None) -> dict[str, Any]:
        """Status counts per ecosystem for all time, last 24h, and last 7 days."""
        now = time.time() if now is None else now
        windows = {
            "total": None,
            "last_24h": utc_timestamp(now - 86400),
            "last_7d": utc_timestamp(now - 7 * 86400),
        }
        result: dict[str, Any] = {}
        for name, cutoff in windows.items():
            sql = "SELECT ecosystem, status, COUNT(*) AS n FROM releases"
            params: tuple[Any, ...] = ()
            if cutoff:
                sql += " WHERE detected_at >= ?"
                params = (cutoff,)
            for row in self.conn.execute(sql + " GROUP BY ecosystem, status", params):
                eco = result.setdefault(row["ecosystem"], {})
                eco.setdefault(name, {})[row["status"]] = row["n"]
        return result

    # -- notifications ---------------------------------------------------------

    def notification_settings(self) -> dict[str, bool]:
        row = self.conn.execute("SELECT mail,slack FROM notification_settings WHERE id=1").fetchone()
        return {"mail": bool(row["mail"]), "slack": bool(row["slack"])}

    def set_notification_settings(self, mail: bool, slack: bool) -> None:
        if not isinstance(mail, bool) or not isinstance(slack, bool):
            raise TypeError("Mail and Slack settings must be booleans")
        self.conn.execute("UPDATE notification_settings SET mail=?,slack=? WHERE id=1", (mail, slack))

    def claim_digest(self, release_id: int, verdict: str, owner: str) -> bool:
        with self.transaction() as tx:
            if self.notification_sent(release_id, "mail", verdict):
                return False
            held = tx.execute(
                "SELECT lease FROM digest_claims WHERE release_id=? AND verdict=?", (release_id, verdict),
            ).fetchone()
            if held:
                if not self._is_orphan(held[0]):
                    return False
                self._recover_lease(tx, held[0])
            self._ensure_lease()
            tx.execute("INSERT INTO digest_claims VALUES(?,?,?,?)", (release_id, verdict, owner, self.owner))
            return True

    def release_digest(self, release_id: int, verdict: str, owner: str) -> None:
        with self.transaction() as tx:
            tx.execute(
                "DELETE FROM digest_claims WHERE release_id=? AND verdict=? AND owner=? AND lease=?",
                (release_id, verdict, owner, self.owner),
            )
            self._release_idle_lease(tx)

    def notification_sent(self, release_id: int, channel: str, verdict: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM notifications WHERE release_id = ? AND channel = ? "
            "AND verdict = ? AND success = 1 LIMIT 1",
            (release_id, channel, verdict),
        ).fetchone()
        return row is not None

    def record_notification(
        self, release_id: int, channel: str, verdict: str, *, success: bool, error: str | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO notifications (release_id, channel, verdict, sent_at, success, error) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (release_id, channel, verdict, utc_timestamp(), int(success), error),
        )

    # -- selected libraries ----------------------------------------------------

    def list_watchlist(self, ecosystem: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT id, ecosystem, package, package_key, source, note, added_at FROM watchlist"
        params: tuple[Any, ...] = ()
        if ecosystem:
            sql += " WHERE ecosystem = ?"
            params = (ecosystem,)
        return [dict(r) for r in self.conn.execute(sql + " ORDER BY ecosystem, package_key", params)]

    def selected_packages(self, ecosystem: str) -> dict[str, str]:
        """Return {package_key: display name} for one ecosystem's selected libraries."""
        rows = self.conn.execute(
            "SELECT package_key, package FROM watchlist WHERE ecosystem = ?", (ecosystem,),
        )
        return {r["package_key"]: r["package"] for r in rows}

    def get_watch(self, ecosystem: str, package_key: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT id, ecosystem, package, package_key, source, note, added_at FROM watchlist "
            "WHERE ecosystem = ? AND package_key = ?",
            (ecosystem, package_key),
        ).fetchone()
        return _row_to_dict(row)

    def get_watch_by_id(self, watch_id: int) -> dict[str, Any] | None:
        return _row_to_dict(self.conn.execute("SELECT * FROM watchlist WHERE id=?", (watch_id,)).fetchone())

    def add_watch(
        self, ecosystem: str, package: str, package_key: str, *, source: str, note: str | None = None,
    ) -> dict[str, Any]:
        """Insert a selected library. Raises sqlite3.IntegrityError if it already exists."""
        self.conn.execute(
            "INSERT INTO watchlist (ecosystem, package, package_key, source, note, added_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (ecosystem, package, package_key, source, note, utc_timestamp()),
        )
        watch = self.get_watch(ecosystem, package_key)
        assert watch is not None
        return watch

    def remove_watch(self, watch_id: int) -> str:
        """Delete a UI-managed entry. Returns 'deleted', 'not_found', or 'locked'."""
        with self.transaction() as tx:
            row = tx.execute(
                "SELECT ecosystem, package_key, source FROM watchlist WHERE id = ?", (watch_id,),
            ).fetchone()
            if row is None:
                return "not_found"
            if row["source"] != "ui":
                return "locked"
            tx.execute("DELETE FROM watchlist WHERE id = ?", (watch_id,))
            self._forget_versions(tx, row["ecosystem"], row["package_key"])
        return "deleted"

    def replace_file_watchlist(self, entries: Iterable[tuple[str, str, str]]) -> dict[str, int]:
        """Make the ``source='file'`` rows match *entries* of (ecosystem, package, key).

        Entries also present as UI rows are taken over by the file. UI rows that
        are not in the file are never touched.
        """
        wanted = {(eco, key): pkg for eco, pkg, key in entries}
        now = utc_timestamp()
        added = updated = removed = 0
        with self.transaction() as tx:
            existing = {
                (r["ecosystem"], r["package_key"]): r
                for r in tx.execute("SELECT id, ecosystem, package, package_key, source FROM watchlist")
            }
            for (eco, key), pkg in wanted.items():
                row = existing.get((eco, key))
                if row is None:
                    tx.execute(
                        "INSERT INTO watchlist (ecosystem, package, package_key, source, added_at) "
                        "VALUES (?, ?, ?, 'file', ?)",
                        (eco, pkg, key, now),
                    )
                    added += 1
                elif row["source"] != "file" or row["package"] != pkg:
                    tx.execute(
                        "UPDATE watchlist SET source = 'file', package = ? WHERE id = ?", (pkg, row["id"]),
                    )
                    updated += 1
            for (eco, key), row in existing.items():
                if row["source"] == "file" and (eco, key) not in wanted:
                    tx.execute("DELETE FROM watchlist WHERE id = ?", (row["id"],))
                    self._forget_versions(tx, eco, key)
                    removed += 1
        return {"added": added, "updated": updated, "removed": removed}

    @staticmethod
    def _forget_versions(tx: sqlite3.Connection, ecosystem: str, package_key: str) -> None:
        # Re-adding a package later should start from a fresh baseline instead
        # of analyzing every version released while it was not selected.
        tx.execute(
            "DELETE FROM known_versions WHERE ecosystem = ? AND package_key = ?",
            (ecosystem, package_key),
        )

    # -- known versions (NuGet change detection) -------------------------------

    def known_versions(self, ecosystem: str, package_key: str) -> set[str]:
        rows = self.conn.execute(
            "SELECT version FROM known_versions WHERE ecosystem = ? AND package_key = ?",
            (ecosystem, package_key),
        )
        return {r["version"] for r in rows}

    def add_known_versions(self, ecosystem: str, package_key: str, versions: Iterable[str]) -> None:
        now = utc_timestamp()
        with self.transaction() as tx:
            tx.executemany(
                "INSERT OR IGNORE INTO known_versions (ecosystem, package_key, version, first_seen_at) "
                "VALUES (?, ?, ?, ?)",
                [(ecosystem, package_key, v, now) for v in versions],
            )

    # -- polling health ----------------------------------------------------------

    def update_poll_status(
        self, ecosystem: str, *, success: bool, error: str | None = None, position: str | None = None,
    ) -> None:
        now = utc_timestamp()
        if success:
            self.conn.execute(
                """
                INSERT INTO poll_status (ecosystem, last_poll_at, last_success_at, position)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (ecosystem) DO UPDATE SET
                    last_poll_at = excluded.last_poll_at,
                    last_success_at = excluded.last_success_at,
                    position = COALESCE(excluded.position, poll_status.position)
                """,
                (ecosystem, now, now, position),
            )
        else:
            self.conn.execute(
                """
                INSERT INTO poll_status (ecosystem, last_poll_at, last_error, last_error_at, position)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (ecosystem) DO UPDATE SET
                    last_poll_at = excluded.last_poll_at,
                    last_error = excluded.last_error,
                    last_error_at = excluded.last_error_at,
                    position = COALESCE(excluded.position, poll_status.position)
                """,
                (ecosystem, now, (error or "unknown error")[:2000], now, position),
            )

    def poll_statuses(self) -> dict[str, dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT ecosystem, last_poll_at, last_success_at, last_error, last_error_at, position "
            "FROM poll_status",
        )
        return {r["ecosystem"]: dict(r) for r in rows}
