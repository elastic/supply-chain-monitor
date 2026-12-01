from __future__ import annotations

import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from db import _SCHEMA, _SCHEMA_V2, Database, compress_report
from manual_jobs import MAX_WAITING, ManualJobs, ManualQueueFull
from tests.helpers import TempDatabaseTestCase


def claim(db, *, version="1", force=False, manual=False, owner=None):
    return db.claim_release(
        "pypi", "Demo", "demo", version, rank=1, selected=True, model="test",
        owner=owner or db.owner, force=force, manual=manual,
    )


class ManualStorageTests(TempDatabaseTestCase):
    def tearDown(self):
        self.doCleanups()
        super().tearDown()

    def test_v2_migration_preserves_unknown_result_and_diff(self):
        path = self.tmp / "v2.db"
        fixture = sqlite3.connect(path)
        with fixture:
            fixture.executescript(_SCHEMA + _SCHEMA_V2 + "PRAGMA user_version=2;")
            blob, length, _ = compress_report("old diff")
            fixture.execute("INSERT INTO releases(id,ecosystem,package,package_key,version,status,detected_at,"
                            "diff_report,diff_bytes,error) VALUES(7,'pypi','demo','demo','1','unknown','now',?,?,?)",
                            (blob, length, "original diagnosis"))
        fixture.close()
        db = Database(path)
        self.addCleanup(db.close)
        result = db.get_release(7)
        self.assertEqual((result["status"], result["error"], result["provider"], result["model"], db.get_diff(7)),
                         ("unknown", "original diagnosis", "cursor", None, "old diff"))

    def test_v1_migration_keeps_history_links_and_recovers_legacy_processing(self):
        path = self.tmp / "legacy.db"
        fixture = sqlite3.connect(path)
        fixture.executescript(_SCHEMA + """
            PRAGMA user_version=1;
            INSERT INTO releases(id,ecosystem,package,package_key,version,status,detected_at)
                VALUES(45,'pypi','Demo','demo','1','malicious','yesterday'),
                      (46,'pypi','Demo','demo','2','processing','today');
            INSERT INTO notifications(release_id,channel,verdict,sent_at,success)
                VALUES(45,'mail','malicious','yesterday',1);
        """)
        fixture.close()
        db = Database(path)
        self.addCleanup(db.close)
        self.assertEqual(db.get_release(45)["notifications"][0]["success"], 1)
        self.assertEqual((db.get_release(45)["provider"], db.get_release(45)["model"]), ("cursor", None))
        self.assertEqual(db.recorded_versions("pypi", "demo"), {
            "1": {"release_id": 45, "status": "malicious"}, "2": {"release_id": 46, "status": "error"},
        })
        self.assertIn("Interrupted", db.get_release(46)["error"])
        self.assertEqual(db.notification_settings(), {"mail": False, "slack": False})
        db.set_notification_settings(True, False)
        second = Database(path)
        self.addCleanup(second.close)
        self.assertEqual(second.notification_settings(), {"mail": True, "slack": False})
        with self.assertRaises(TypeError):
            db.set_notification_settings(True, "false")

    def test_concurrent_claim_and_recovery_through_delivery(self):
        second = Database(self.db.path)
        self.addCleanup(second.close)
        gate = threading.Barrier(2)

        def acquire(db):
            try:
                gate.wait(5)
                return claim(db)
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(acquire, (self.db, second)))
        self.assertCountEqual([action for _, action in results], ["claimed", "active"])
        rid, _ = results[0]
        self.assertEqual(results[1][0], rid)
        holder, other = (self.db, second) if results[0][1] == "claimed" else (second, self.db)
        self.assertEqual(other.recover_interrupted(), 0)
        holder.finish_release(rid, "unknown")
        other.release_claim(rid, holder.owner)
        self.assertEqual(claim(other, manual=True, force=True), (rid, "active"))
        holder.release_claim(rid, holder.owner)
        self.assertEqual(claim(other, manual=True), (rid, "existing"))
        self.assertEqual(claim(other), (rid, "claimed"))
        other.finish_release(rid, "benign")
        other.release_claim(rid, other.owner)
        self.assertEqual(claim(holder), (rid, "existing"))
        self.assertEqual(claim(holder, manual=True, force=True), (rid, "claimed"))
        holder.release_claim(rid, holder.owner)

    def test_digest_reservation_only_retries_failed_delivery(self):
        rid = self.add_release("unknown")
        second = Database(self.db.path)
        self.addCleanup(second.close)
        self.assertTrue(self.db.claim_digest(rid, "unknown", self.db.owner))
        self.db.close()
        self.assertFalse(second.claim_digest(rid, "unknown", second.owner))
        self.db.record_notification(rid, "mail", "unknown", success=False)
        self.db.release_digest(rid, "unknown", self.db.owner)
        self.assertTrue(second.claim_digest(rid, "unknown", second.owner))
        second.record_notification(rid, "mail", "unknown", success=True)
        second.release_digest(rid, "unknown", second.owner)
        self.assertFalse(self.db.claim_digest(rid, "unknown", self.db.owner))

    def test_dead_process_recovery_does_not_replay_jobs_or_drop_finished_verdict(self):
        self.db.add_watch("pypi", "Demo", "demo", source="ui")
        child = textwrap.dedent("""
            import os, sys, threading
            from db import Database
            from manual_jobs import ManualJobs
            db = Database(sys.argv[1])
            entered = threading.Event()
            def work(watch, version, force):
                db.claim_release('pypi','Demo','demo',version,rank=None,selected=True,model=None,
                                 owner=db.owner, manual=True)
                entered.set()
                threading.Event().wait(20)
            jobs = ManualJobs(db, work)
            watch = db.get_watch('pypi','demo')
            jobs.submit(watch,'1')
            assert entered.wait(5)
            jobs.submit(watch,'2')
            rid,_ = db.claim_release('pypi','Demo','demo','3',rank=None,selected=True,model=None,owner=db.owner)
            db.finish_release(rid,'malicious')
            print('ready', flush=True)
            sys.stdin.readline()
            os._exit(0)
        """)
        with subprocess.Popen([sys.executable, "-c", child, str(self.db.path)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(), "ready")
                live = Database(self.db.path)
                try:
                    self.assertEqual([j["state"] for j in live.recent_manual_jobs()], ["queued", "running"])
                    self.assertEqual(claim(live, version="3", force=True)[1], "active")
                finally:
                    live.close()
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)
        self.assertEqual(proc.returncode, 0)
        reopened = Database(self.db.path)
        self.addCleanup(reopened.close)
        jobs = ManualJobs(reopened, lambda *args: self.fail("interrupted job replayed"))
        try:
            self.assertEqual([j["state"] for j in jobs.recent()], ["interrupted", "interrupted"])
            self.assertEqual(reopened.get_release_status("pypi", "demo", "1"), "error")
            self.assertEqual(reopened.get_release_status("pypi", "demo", "3"), "malicious")
            self.assertEqual(claim(reopened, version="3")[1], "existing")
        finally:
            jobs.close()


class ManualWorkerTests(TempDatabaseTestCase):
    def setUp(self):
        super().setUp()
        self.watch = self.db.add_watch("pypi", "Demo", "demo", source="ui")
        self.gate = threading.Event()
        self.entered = threading.Event()
        self.calls = []
        self.services = []

    def tearDown(self):
        self.gate.set()
        for jobs in self.services:
            jobs.close()
        self.doCleanups()
        super().tearDown()

    def worker(self, db, run=None):
        def execute(watch, version, force):
            self.calls.append(version)
            self.entered.set()
            if not self.gate.wait(5):
                raise TimeoutError("test gate")
            rid, action = claim(db, version=version, force=force, manual=True)
            if action == "claimed":
                db.finish_release(rid, "benign")
                db.release_claim(rid, db.owner)
            return rid
        jobs = ManualJobs(db, run or execute)
        self.services.append(jobs)
        return jobs

    def until(self, probe):
        deadline = time.monotonic() + 6
        while not probe():
            if time.monotonic() >= deadline:
                self.fail("Timed out waiting for manual worker")
            time.sleep(0.01)

    def test_queue_is_global_fifo_bounded_and_deduplicates_before_capacity(self):
        first = self.worker(self.db)
        active = first.submit(self.watch, "0")["job"]
        self.assertTrue(self.entered.wait(5))
        second_db = Database(self.db.path)
        self.addCleanup(second_db.close)
        other = self.worker(second_db)
        self.assertEqual(other.submit(self.watch, "0", True)["job"]["id"], active["id"])
        for i in range(1, MAX_WAITING + 1):
            (first if i % 2 else other).submit(self.watch, str(i))
        with self.assertRaises(ManualQueueFull):
            other.submit(self.watch, "overflow")
        rows = other.recent()
        self.assertEqual(sum(r["state"] == "running" for r in rows), 1)
        self.assertEqual(sum(r["state"] == "queued" for r in rows), MAX_WAITING)
        self.assertEqual(other.submit(self.watch, "1")["job"]["id"], rows[-2]["id"])
        self.gate.set()
        self.until(lambda: all(r["state"] == "completed" for r in first.recent()))
        self.assertEqual(self.calls, list(map(str, range(MAX_WAITING + 1))))
        self.assertTrue(all(r["release_status"] == "benign" for r in first.recent()))

    def test_removed_watch_and_callback_failure_produce_visible_errors(self):
        second_watch = self.db.add_watch("npm", "other", "other", source="ui")
        jobs = self.worker(self.db)
        jobs.submit(self.watch, "1")
        self.assertTrue(self.entered.wait(5))
        jobs.submit(second_watch, "2")
        self.db.remove_watch(second_watch["id"])
        with self.assertRaisesRegex(ValueError, "selected"):
            jobs.submit(second_watch, "2")
        self.gate.set()
        self.until(lambda: jobs.recent()[0]["state"] == "error")
        self.assertEqual(self.calls, ["1"])
        self.assertIn("selected", jobs.recent()[0]["error"])

        def broken(*args):
            raise RuntimeError("offline tool failed")

        other = self.worker(self.db, broken)
        other.submit(self.watch, "3")
        self.until(lambda: other.recent()[0]["state"] == "error")
        self.assertEqual(other.recent()[0]["error"], "offline tool failed")

    def test_simultaneous_submits_and_poller_during_registry_check_share_one_run(self):
        other_db = Database(self.db.path)
        self.addCleanup(other_db.close)
        pairs = [(self.worker(db), db) for db in (self.db, other_db)]
        barrier = threading.Barrier(2)

        def submit(pair):
            jobs, db = pair
            try:
                barrier.wait(5)
                return jobs.submit(self.watch, "1", True)["job"]["id"]
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            ids = list(pool.map(submit, pairs))
        self.assertEqual(ids[0], ids[1])
        self.assertTrue(self.entered.wait(5))
        rid, action = claim(self.db, force=True)
        self.assertEqual(action, "active")
        self.gate.set()
        jobs = pairs[0][0]
        self.until(lambda: jobs.recent()[0]["state"] == "completed")
        self.assertEqual((jobs.recent()[0]["release_status"], jobs.recent()[0]["release_id"]), ("benign", rid))
        self.assertEqual(self.calls, ["1"])

    def test_existing_active_and_force_reuse_release(self):
        jobs = self.worker(self.db)
        rid, _ = claim(self.db)
        self.db.finish_release(rid, "error")
        self.assertEqual(jobs.submit(self.watch, "1", True), {"release_id": rid, "active": True})
        self.db.release_claim(rid, self.db.owner)
        self.assertEqual(jobs.submit(self.watch, "1"), {"release_id": rid, "existing": True})
        self.gate.set()
        jobs.submit(self.watch, "1", True)
        self.until(lambda: jobs.recent()[0]["state"] == "completed")
        self.assertEqual((jobs.recent()[0]["release_id"], self.calls), (rid, ["1"]))

    def test_close_rejects_admission_interrupts_only_waiting_then_joins_callback(self):
        jobs = self.worker(self.db)
        jobs.submit(self.watch, "1")
        self.assertTrue(self.entered.wait(5))
        jobs.submit(self.watch, "2")
        reserved, action = claim(self.db, version="2")
        self.assertEqual(action, "active")
        def stop():
            try:
                jobs.close()
            finally:
                self.db.close()

        closer = threading.Thread(target=stop)
        closer.start()
        try:
            self.until(lambda: jobs.recent()[0]["state"] == "interrupted")
            self.assertEqual(self.db.get_release(reserved)["status"], "error")
            self.assertTrue(closer.is_alive())
            with self.assertRaisesRegex(ValueError, "stopped"):
                jobs.submit(self.watch, "3")
        finally:
            self.gate.set()
            closer.join(5)
        self.assertFalse(closer.is_alive())
        self.assertEqual([j["state"] for j in jobs.recent()], ["interrupted", "completed"])
        self.assertEqual(self.calls, ["1"])


if __name__ == "__main__":
    unittest.main()
