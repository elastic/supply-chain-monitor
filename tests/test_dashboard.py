from __future__ import annotations

import http.client
import json
import logging
import threading
import time
from typing import Any
from unittest import mock

import dashboard
from tests.helpers import TempDatabaseTestCase


def setUpModule() -> None:
    logging.getLogger("monitor").setLevel(logging.CRITICAL)


def tearDownModule() -> None:
    logging.getLogger("monitor").setLevel(logging.NOTSET)


class DashboardApiTests(TempDatabaseTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.lookups: list[tuple[str, str]] = []
        self.registry: dict[tuple[str, str], Any] = {("nuget", "serilog"): "Serilog"}
        run = mock.patch.object(dashboard.AnalysisService, "run_manual", autospec=True)
        self.run_manual = run.start()
        self.addCleanup(run.stop)
        self.server = dashboard.make_server(self.db, port=0, watchlist_path=None, lookup=self.lookup)
        self.port = self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def lookup(self, ecosystem: str, name: str) -> str | None:
        self.lookups.append((ecosystem, name))
        result = self.registry.get((ecosystem, name.lower()))
        if isinstance(result, Exception):
            raise result
        return result

    def request(
        self, method: str, path: str, body: Any = None, headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, http.client.HTTPResponse]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        headers = dict(headers or {})
        payload = None
        if body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        data: Any = raw.decode()
        if response.getheader("Content-Type", "").startswith("application/json"):
            data = json.loads(raw)
        return response.status, data, response

    def test_rejects_foreign_hosts_and_cross_site_writes(self):
        status, _, _ = self.request("GET", "/api/summary", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        origin = f"http://127.0.0.1:{self.port}"
        for headers in (
            {"Origin": "http://evil.example"},
            {"Origin": f"https://127.0.0.1:{self.port}"},
            {"Origin": origin, "Sec-Fetch-Site": "cross-site"},
        ):
            with self.subTest(headers=headers):
                status, _, _ = self.request("POST", "/api/watchlist", {"ecosystem": "nuget", "package": "Serilog"},
                                            headers=headers)
                self.assertEqual(status, 403)
        self.assertEqual(self.db.list_watchlist(), [])

    def test_add_and_remove_selected_libraries(self):
        origin = {"Origin": f"http://127.0.0.1:{self.port}", "Sec-Fetch-Site": "same-origin"}
        status, watch, _ = self.request(
            "POST", "/api/watchlist", {"ecosystem": "nuget", "package": "SERILOG", "note": " logs "}, headers=origin,
        )
        self.assertEqual(status, 201)
        self.assertEqual((watch["package"], watch["source"], watch["note"]), ("Serilog", "ui", "logs"))
        self.assertEqual(watch["package_url"], "https://www.nuget.org/packages/Serilog")

        status, body, _ = self.request("POST", "/api/watchlist", {"ecosystem": "nuget", "package": "serilog"})
        self.assertEqual(status, 409)
        self.assertEqual(body["watch"]["id"], watch["id"])
        self.assertEqual(len(self.lookups), 1)  # duplicates are rejected before any registry call

        status, items, _ = self.request("GET", "/api/watchlist")
        self.assertEqual([w["package"] for w in items["items"]], ["Serilog"])

        status, body, response = self.request("DELETE", f"/api/watchlist/{watch['id']}", headers=origin)
        self.assertEqual((status, body), (204, ""))
        self.assertIn("frame-ancestors 'none'", response.getheader("Content-Security-Policy"))
        self.assertEqual(self.request("DELETE", f"/api/watchlist/{watch['id']}")[0], 404)

    def test_add_validation_and_registry_failures(self):
        self.registry[("pypi", "flaky")] = OSError("timeout")
        cases = [
            ({"ecosystem": "maven", "package": "x"}, 400),
            ({"ecosystem": "pypi", "package": "../x"}, 400),
            ({"ecosystem": "pypi", "package": 5}, 400),
            ({"ecosystem": "pypi", "package": "ok", "note": 5}, 400),
            ({"ecosystem": "pypi", "package": "missing"}, 422),
            ({"ecosystem": "pypi", "package": "flaky"}, 502),
            (b"[1]", 400),
            (b"{not json", 400),
            (b"x" * (dashboard.MAX_BODY_BYTES + 1), 413),
        ]
        for body, expected in cases:
            with self.subTest(body=body):
                self.assertEqual(self.request("POST", "/api/watchlist", body)[0], expected)
        status, _, _ = self.request("POST", "/api/watchlist", b"{}", headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        self.assertEqual(self.db.list_watchlist(), [])

    def test_file_managed_entries_cannot_be_removed(self):
        self.db.replace_file_watchlist([("pypi", "requests", "requests")])
        watch_id = self.db.get_watch("pypi", "requests")["id"]
        self.assertEqual(self.request("DELETE", f"/api/watchlist/{watch_id}")[0], 409)
        self.assertIsNotNone(self.db.get_watch("pypi", "requests"))

    def test_release_listing_detail_and_diff(self):
        bad = self.add_release("malicious", ecosystem="nuget", package="Serilog", selected=True, rank=None,
                               diff="+evil()\n", analysis="Verdict: MALICIOUS")
        self.add_release("benign", package="requests", diff=None)

        status, page, _ = self.request("GET", "/api/releases?ecosystem=nuget&status=malicious&selected=1&q=seri")
        self.assertEqual(status, 200)
        self.assertEqual((page["total"], page["items"][0]["id"]), (1, bad))
        self.assertEqual(page["items"][0]["package_url"], "https://www.nuget.org/packages/Serilog/1.0.1")
        self.assertEqual(self.request("GET", "/api/releases")[1]["total"], 2)

        for query in ("ecosystem=maven", "status=evil", "selected=yes", "limit=0", "limit=x", "offset=-1"):
            with self.subTest(query=query):
                self.assertEqual(self.request("GET", f"/api/releases?{query}")[0], 400)

        status, release, _ = self.request("GET", f"/api/releases/{bad}")
        self.assertEqual(release["analysis"], "Verdict: MALICIOUS")
        self.assertEqual(release["previous_url"], "https://www.nuget.org/packages/Serilog/1.0.0")
        status, diff, response = self.request("GET", f"/api/releases/{bad}/diff")
        self.assertEqual((status, diff), (200, "+evil()\n"))
        self.assertTrue(response.getheader("Content-Type").startswith("text/plain"))
        self.assertEqual(self.request("GET", f"/api/releases/{bad + 1}/diff")[0], 404)
        self.assertEqual(self.request("GET", "/api/releases/999")[0], 404)

        summary = self.request("GET", "/api/summary")[1]
        self.assertEqual(summary["counts"]["nuget"]["total"], {"malicious": 1})

    def test_static_allow_list_and_methods(self):
        status, html, response = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("<script", html)
        self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
        for path in ("/../db.py", "/dashboard.py", "/web/app.js", "/api/nope"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0], 404)
        self.assertEqual(self.request("DELETE", "/api/summary")[0], 405)
        self.assertEqual(self.request("POST", "/index.html", {})[0], 405)

    def test_exact_library_history_is_scoped_normalized_and_paginated(self):
        older = self.db.start_release("pypi", "My.Lib", "my-lib", "2", rank=None, selected=True, model=None)
        newer = self.add_release("error", package="my-lib", version="1", error="timeout")
        self.add_release("benign", ecosystem="npm", package="my-lib")
        self.add_release("malicious", package="my-lib-utils")
        self.add_release("benign", package="unrelated", version="my-lib")
        scoped = self.add_release("benign", ecosystem="npm", package="@scope/pkg")
        self.db.add_watch("nuget", "Waiting", "waiting", source="ui")
        self.db.conn.execute("UPDATE releases SET detected_at = '2020-01-01T00:00:00Z' WHERE id = ?", (older,))

        path = "/api/releases?ecosystem=pypi&package=MY_lib&limit=1"
        for offset, release in enumerate((newer, older)):
            status, data, _ = self.request("GET", f"{path}&offset={offset}")
            self.assertEqual((status, data["total"], [r["id"] for r in data["items"]]), (200, 2, [release]))
        scoped_page = self.request("GET", "/api/releases?ecosystem=npm&package=%40scope%2Fpkg")[1]
        self.assertEqual([r["id"] for r in scoped_page["items"]], [scoped])
        self.assertEqual(self.request("GET", "/api/releases?ecosystem=nuget&package=waiting")[1]["total"], 0)
        self.assertEqual(self.request("GET", "/api/releases?ecosystem=pypi&q=my-lib")[1]["total"], 3)
        for query in ("package=my-lib", "ecosystem=maven&package=my-lib", "ecosystem=npm&package="):
            with self.subTest(query=query):
                self.assertEqual(self.request("GET", f"/api/releases?{query}")[0], 400)

    def test_library_picker_search_and_file_sync_without_registry(self):
        path = self.tmp / "watchlist.json"
        self.server.watchlist_sync = dashboard.WatchlistFileSync(self.db, path)
        path.write_text('{"nuget":["Serilog", "Serilog.Sinks.Console"]}', encoding="utf-8")
        self.add_release("benign", ecosystem="nuget", package="SERILOG")
        self.add_release("benign", ecosystem="npm", package="serilog")
        status, page, _ = self.request("GET", "/api/libraries?ecosystem=nuget&q=seri&limit=1&offset=0")
        self.assertEqual((status, page), (200, {
            "items": [{"ecosystem": "nuget", "package_key": "serilog", "package": "Serilog"}],
            "total": 2, "limit": 1, "offset": 0,
        }))
        self.assertEqual(self.lookups, [])
        self.assertEqual(self.request("GET", "/api/libraries?ecosystem=maven")[0], 400)
        self.assertEqual(self.request("POST", "/api/libraries", {})[0], 405)

    def test_manual_analysis_preview_validation_and_admission(self):
        watch = self.db.add_watch("nuget", "Test", "test", source="ui")
        versions = [{"version": "2", "published": "2026-01-01T00:00:00Z", "previous_version": "1"},
                    {"version": "1", "published": "2025-01-01T00:00:00Z", "previous_version": None}]
        self.server.version_lookup = mock.Mock(return_value=versions)
        preview = f"/api/analysis/versions?watch_id={watch['id']}"
        jobs = "/api/analysis/jobs"
        with mock.patch.object(self.server.jobs, "submit", wraps=self.server.jobs.submit) as submit:
            self.server.service.provider = "copilot"
            status, data, _ = self.request("GET", preview)
            self.assertEqual(data["provider"], "copilot")
            self.assertEqual(data["max_parts"], 1)
            self.assertEqual((status, data["items"][0]), (200, {**versions[0], "release_id": None, "status": None}))
            self.assertEqual(self.request("POST", jobs, {
                "watch_id": watch["id"], "version": "2", "expected_provider": "cursor",
            })[0], 409)
            with mock.patch.object(self.server.service, "max_parts", 12):
                self.assertEqual(self.request("POST", jobs, {"watch_id": watch["id"], "version": "2"})[0], 409)
            for fields, expected in (({"version": "3"}, 422), ({"version": "1"}, 422), ({"force": "true"}, 400),
                                     ({"watch_id": 0}, 400), ({"watch_id": 999999}, 404), ({"model": "other"}, 400)):
                self.assertEqual(self.request("POST", jobs, {"watch_id": watch["id"], "version": "2", **fields})[0],
                                 expected)
            self.assertEqual(self.request("POST", jobs, {"watch_id": watch["id"], "version": "2"},
                                          headers={"Origin": "http://example.test"})[0], 403)
            self.assertEqual(self.request("GET", jobs)[1]["items"], [])
            submit.assert_not_called()
        with mock.patch.object(self.server.jobs, "submit", side_effect=dashboard.ManualQueueFull("Queue full")):
            self.assertEqual(self.request("POST", jobs, {"watch_id": watch["id"], "version": "2"})[0], 429)
        existing = self.add_release("error", ecosystem="nuget", package="Test", version="2")
        body = {"watch_id": watch["id"], "version": "2", "force": False}
        self.assertEqual(self.request("GET", preview)[1]["items"][0]["release_id"], existing)
        status, response, _ = self.request("POST", jobs, body)
        self.assertEqual((status, response["existing"], response["release_id"]), (200, True, existing))
        self.run_manual.assert_not_called()

        def finish(_service, _watch, _version, _force):
            self.db.finish_release(existing, "benign", analysis="Fixture verdict")
            return existing

        self.run_manual.side_effect = finish
        status, response, _ = self.request("POST", jobs, {**body, "force": True})
        self.assertEqual(status, 202)
        job_id = response["job"]["id"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            job = self.request("GET", jobs)[1]["items"][0]
            if job["state"] not in ("queued", "running"):
                break
            time.sleep(.02)
        self.assertEqual((job["id"], job["state"], job["release_id"]), (job_id, "completed", existing))
        self.assertEqual(self.request("GET", f"/api/releases/{existing}")[1]["analysis"], "Fixture verdict")
        self.run_manual.assert_called_once()
        self.server.version_lookup = mock.Mock(side_effect=TimeoutError("fixture timeout"))
        self.assertEqual(self.request("GET", preview)[0], 502)
        self.assertEqual(self.request("POST", jobs, body)[0], 502)
        self.run_manual.assert_called_once()

    def test_notification_settings_accept_only_channel_switches(self):
        url = "/api/settings/notifications"
        off = {"mail": False, "slack": False}
        self.assertEqual(self.request("GET", url)[1]["saved"], off)
        self.assertEqual(self.request("POST", url, off)[1]["effective"], off)
        self.assertEqual(self.request("POST", url, {**off, "password": "no credentials here"})[0], 400)
        self.assertEqual(self.request("POST", url, {**off, "slack": "true"})[0], 400)
        with mock.patch.object(self.server.service, "set_settings", side_effect=ValueError("private detail")):
            code, data, _ = self.request("POST", url, {**off, "mail": True})
            self.assertEqual(code, 422)
            self.assertNotIn("private detail", str(data))
