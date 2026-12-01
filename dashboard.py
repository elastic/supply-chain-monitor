# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
Local web dashboard for the supply chain monitor (standard library only).

Serves the single-page UI in ``web/`` plus a small JSON API over the SQLite
results database. It listens on 127.0.0.1 only and has NO authentication:
anyone who can reach the port can change selections and notification preferences
and trigger a provider analysis of a selected library. For
remote access, use an SSH tunnel (``ssh -L 8765:127.0.0.1:8765 host``).

Usage:
    python dashboard.py                      # http://127.0.0.1:8765/
    python dashboard.py --port 9000 --db data/monitor.db

API:
    GET    /api/summary                 verdict counts, poll health, selected counts
    GET    /api/libraries               ?ecosystem=&q=&limit=&offset= (recorded or selected)
    GET    /api/releases                ?ecosystem=&package=&status=&selected=1|0&q=&limit=&offset=
    GET    /api/releases/{id}           release details incl. analysis and notifications
    GET    /api/releases/{id}/diff      stored diff report (text/plain)
    GET    /api/watchlist               selected libraries
    POST   /api/watchlist               {"ecosystem", "package", "note"} -> 201
    DELETE /api/watchlist/{id}          remove a dashboard-added library -> 204
    GET    /api/analysis/versions       ?watch_id=N; preview only, no execution
    GET    /api/analysis/jobs           current and recent manual analyses
    POST   /api/analysis/jobs           {"watch_id", "version", "force": false}
    GET/POST /api/settings/notifications    saved and effective mail/Slack switches
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sqlite3
import threading
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from analysis_service import AnalysisService
from analyze_diff import add_provider_arguments
from db import DEFAULT_DB_PATH, STATUSES, Database, utc_timestamp
from mailer import DEFAULT_ERROR_INTERVAL, MAIL_CONFIG_PATH
from manual_jobs import MAX_WAITING, ManualJobs, ManualQueueFull
from registry_versions import VersionChoice, get_version_choices
from watchlist import (
    DEFAULT_WATCHLIST_PATH,
    ECOSYSTEM_LABELS,
    ECOSYSTEMS,
    WatchlistFileSync,
    normalize,
    package_url,
    registry_lookup,
    validate_name,
    watch_to_api,
)

log = logging.getLogger("monitor.dashboard")

DEFAULT_PORT = 8765
BIND_HOST = "127.0.0.1"
WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_BODY_BYTES = 10 * 1024
MAX_NOTE_LENGTH = 500
MAX_PAGE_SIZE = 500
LOCAL_HOSTNAMES = {"127.0.0.1", "localhost", "::1"}

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_RELEASE_PATH = re.compile(r"^/api/releases/(\d{1,12})$")
_DIFF_PATH = re.compile(r"^/api/releases/(\d{1,12})/diff$")
_WATCH_PATH = re.compile(r"^/api/watchlist/(\d{1,12})$")


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str, extra: dict[str, Any] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra or {}


def _split_host(value: str) -> str:
    """Return the lower-case hostname of a Host header value (without port/brackets)."""
    value = value.strip().lower()
    if value.startswith("["):
        return value[1:].split("]", 1)[0]
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        db: Database,
        watchlist_sync: WatchlistFileSync | None = None,
        *,
        verify_registry: bool = True,
        lookup: Callable[[str, str], str | None] = registry_lookup,
        service: AnalysisService | None = None,
        version_lookup: Callable[[str, str], list[VersionChoice]] = get_version_choices,
        web_dir: Path = WEB_DIR,
    ):
        self.db = db
        self.watchlist_sync = watchlist_sync
        self.verify_registry = verify_registry
        self.lookup = lookup
        self.version_lookup = version_lookup
        self._owns_service = service is None
        self.web_dir = web_dir
        super().__init__(address, DashboardHandler)
        try:
            self.service = service if service is not None else AnalysisService(db)
            self.jobs = ManualJobs(db, self.service.run_manual)
        except BaseException:
            self.server_close()
            raise

    def server_close(self) -> None:
        # HTTPServer also calls this hook when binding fails, before a worker exists.
        try:
            if hasattr(self, "jobs"):
                self.jobs.close()
        finally:
            try:
                if self._owns_service and hasattr(self, "service"):
                    self.service.close()
            finally:
                super().server_close()


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer
    server_version = "supply-chain-monitor"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        log.debug("%s - " + format, self.address_string(), *args)

    # -- plumbing ----------------------------------------------------------------

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        try:
            self._check_request(method)
            path = urlsplit(self.path).path
            if path.startswith("/api/"):
                self._api(method, path)
            elif method == "GET":
                self._static(path)
            else:
                raise ApiError(HTTPStatus.METHOD_NOT_ALLOWED, "Method not allowed")
        except ApiError as e:
            self._send_json({"error": e.message, **e.extra}, e.status)
        except Exception:
            log.exception("Dashboard request failed: %s %s", method, self.path)
            try:
                self._send_json({"error": "Internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)
            except OSError:
                pass
        finally:
            self.server.db.close()

    def _check_request(self, method: str) -> None:
        # Reject DNS-rebinding attempts: only accept requests addressed to a local name.
        host = self.headers.get("Host", "")
        if _split_host(host) not in LOCAL_HOSTNAMES:
            raise ApiError(HTTPStatus.FORBIDDEN, "Invalid Host header")
        if method == "GET":
            return
        # State-changing requests must come from the dashboard page itself.
        origin = self.headers.get("Origin")
        if origin is not None:
            parts = urlsplit(origin)
            if parts.scheme != "http" or parts.netloc.lower() != host.strip().lower():
                raise ApiError(HTTPStatus.FORBIDDEN, "Cross-origin request rejected")
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            raise ApiError(HTTPStatus.FORBIDDEN, "Cross-site request rejected")

    def _send(self, body: bytes, status: HTTPStatus, content_type: str, cache: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _send_json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self._send(body, status, "application/json; charset=utf-8", "no-store")

    def _send_empty(self, status: HTTPStatus) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()

    def _static(self, path: str) -> None:
        entry = STATIC_FILES.get(path)
        if entry is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "Not found")
        filename, content_type = entry
        try:
            body = (self.server.web_dir / filename).read_bytes()
        except FileNotFoundError:
            raise ApiError(HTTPStatus.NOT_FOUND, f"{filename} is missing from {self.server.web_dir}") from None
        self._send(body, HTTPStatus.OK, content_type, "no-cache")

    def _read_json(self) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ApiError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise ApiError(HTTPStatus.LENGTH_REQUIRED, "Content-Length is required") from None
        if length < 0 or length > MAX_BODY_BYTES:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"Body must be at most {MAX_BODY_BYTES} bytes")
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Body is not valid JSON") from None
        if not isinstance(data, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Body must be a JSON object")
        return data

    # -- API ---------------------------------------------------------------------------

    def _api(self, method: str, path: str) -> None:
        db = self.server.db
        if method == "GET":
            if path == "/api/summary":
                return self._send_json(self._summary(db))
            if path == "/api/libraries":
                return self._send_json(self._libraries(db))
            if path == "/api/releases":
                return self._send_json(self._releases(db))
            match = _RELEASE_PATH.match(path)
            if match:
                return self._send_json(self._release(db, int(match.group(1))))
            match = _DIFF_PATH.match(path)
            if match:
                diff = db.get_diff(int(match.group(1)))
                if diff is None:
                    raise ApiError(HTTPStatus.NOT_FOUND, "No diff stored for this release")
                return self._send(diff.encode("utf-8"), HTTPStatus.OK, "text/plain; charset=utf-8", "no-store")
            if path == "/api/watchlist":
                return self._send_json(self._watchlist(db))
            if path == "/api/analysis/versions":
                return self._send_json(self._versions_preview(db))
            if path == "/api/analysis/jobs":
                return self._send_json({"items": self.server.jobs.recent(), "capacity": MAX_WAITING})
            if path == "/api/settings/notifications":
                return self._send_json(self.server.service.settings())
        elif method == "POST" and path == "/api/analysis/jobs":
            submitted = self._submit_job(db, self._read_json())
            return self._send_json(submitted, HTTPStatus.ACCEPTED if "job" in submitted else HTTPStatus.OK)
        elif method == "POST" and path == "/api/settings/notifications":
            payload = self._read_json()
            if set(payload) != {"mail", "slack"} or not all(isinstance(v, bool) for v in payload.values()):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Expected mail and slack boolean switches")
            try:
                settings = self.server.service.set_settings(mail=payload["mail"], slack=payload["slack"])
            except (OSError, ValueError, TypeError):
                raise ApiError(HTTPStatus.UNPROCESSABLE_ENTITY,
                               "Cannot enable notifications. Check local configuration for the selected channels.") from None
            return self._send_json(settings)
        elif method == "POST" and path == "/api/watchlist":
            watch = self._add_watch(db, self._read_json())
            return self._send_json(watch, HTTPStatus.CREATED)
        elif method == "DELETE":
            match = _WATCH_PATH.match(path)
            if match:
                result = db.remove_watch(int(match.group(1)))
                if result == "not_found":
                    raise ApiError(HTTPStatus.NOT_FOUND, "Selected library not found")
                if result == "locked":
                    raise ApiError(
                        HTTPStatus.CONFLICT,
                        "This library is managed by the watchlist file; remove it there",
                    )
                return self._send_empty(HTTPStatus.NO_CONTENT)
        if (path in ("/api/summary", "/api/releases", "/api/libraries", "/api/watchlist",
                     "/api/analysis/jobs", "/api/analysis/versions", "/api/settings/notifications")
                or _RELEASE_PATH.match(path) or _DIFF_PATH.match(path) or _WATCH_PATH.match(path)):
            raise ApiError(HTTPStatus.METHOD_NOT_ALLOWED, "Method not allowed")
        raise ApiError(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def _selected_watch(self, watch_id: Any) -> dict[str, Any]:
        if type(watch_id) is not int or not 1 <= watch_id <= 2**63 - 1:
            raise ApiError(HTTPStatus.BAD_REQUEST, "A positive watch_id is required")
        if self.server.watchlist_sync is not None:
            self.server.watchlist_sync.maybe_sync()
        watch = self.server.db.get_watch_by_id(watch_id)
        if watch is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "Library is no longer selected")
        return watch

    def _version_choices(self, watch: dict[str, Any]) -> list[VersionChoice]:
        try:
            return self.server.version_lookup(watch["ecosystem"], watch["package"])
        except (OSError, ValueError, KeyError, TypeError, EOFError) as e:
            log.warning("Version lookup failed for %s / %s: %s", watch["ecosystem"], watch["package"], e)
            raise ApiError(HTTPStatus.BAD_GATEWAY, "Could not read published versions from the registry") from None

    def _versions_preview(self, db: Database) -> dict[str, Any]:
        watch = self._selected_watch(self._int_param(self._query(), "watch_id", 0, 1, 2**63 - 1))
        choices = self._version_choices(watch)
        recorded = db.recorded_versions(watch["ecosystem"], watch["package_key"])
        return {"provider": self.server.service.provider, "max_parts": self.server.service.max_parts, "items": [
            {**choice, "release_id": None, "status": None, **recorded.get(choice["version"], {})} for choice in choices
        ]}

    def _submit_job(self, db: Database, payload: dict[str, Any]) -> dict[str, Any]:
        watch = self._selected_watch(payload.get("watch_id"))
        version, force = payload.get("version"), payload.get("force", False)
        if (not isinstance(force, bool) or not isinstance(version, str) or not 1 <= len(version) <= 256
                or payload.keys() - {"watch_id", "version", "force", "expected_provider", "expected_max_parts"}):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Expected watch_id, an exact version and an optional boolean force")
        if "expected_provider" in payload and payload["expected_provider"] != self.server.service.provider:
            raise ApiError(HTTPStatus.CONFLICT, "Review provider changed. Refresh and check the provider before submitting.")
        expected_parts = payload.get("expected_max_parts", 1)
        if type(expected_parts) is not int or expected_parts != self.server.service.max_parts:
            raise ApiError(HTTPStatus.CONFLICT, "Review request budget changed. Refresh before submitting.")
        choice = next((v for v in self._version_choices(watch) if v["version"] == version), None)
        if choice is None:
            raise ApiError(HTTPStatus.UNPROCESSABLE_ENTITY, "Version is not available for this selected library")
        if choice["previous_version"] is None:
            record = db.recorded_versions(watch["ecosystem"], watch["package_key"]).get(version)
            if record and not force:
                flag = "active" if record["status"] == "processing" else "existing"
                return {"release_id": record["release_id"], flag: True}
            raise ApiError(HTTPStatus.UNPROCESSABLE_ENTITY, "No comparison version is available for this release")
        try:
            return self.server.jobs.submit(watch, version, force)
        except ManualQueueFull as e:
            raise ApiError(HTTPStatus.TOO_MANY_REQUESTS, str(e)) from None
        except ValueError as e:
            raise ApiError(HTTPStatus.CONFLICT, str(e)) from None

    def _query(self) -> dict[str, str]:
        return {k: v[-1] for k, v in parse_qs(urlsplit(self.path).query, keep_blank_values=True).items()}

    @staticmethod
    def _int_param(params: dict[str, str], name: str, default: int, low: int, high: int) -> int:
        raw = params.get(name)
        if raw in (None, ""):
            return default
        try:
            value = int(raw)
        except ValueError:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"'{name}' must be an integer") from None
        if not low <= value <= high:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"'{name}' must be between {low} and {high}")
        return value

    def _summary(self, db: Database) -> dict[str, Any]:
        selected: dict[str, int] = dict.fromkeys(ECOSYSTEMS, 0)
        for watch in db.list_watchlist():
            selected[watch["ecosystem"]] = selected.get(watch["ecosystem"], 0) + 1
        return {
            "generated_at": utc_timestamp(),
            "ecosystems": list(ECOSYSTEMS),
            "labels": ECOSYSTEM_LABELS,
            "statuses": list(STATUSES),
            "counts": db.summary(),
            "polls": db.poll_statuses(),
            "selected": selected,
        }

    def _page_params(self, params: dict[str, str]) -> tuple[str | None, int, int]:
        ecosystem = params.get("ecosystem") or None
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Unknown ecosystem")
        limit = self._int_param(params, "limit", 50, 1, MAX_PAGE_SIZE)
        offset = self._int_param(params, "offset", 0, 0, 10**9)
        return ecosystem, limit, offset

    def _libraries(self, db: Database) -> dict[str, Any]:
        params = self._query()
        ecosystem, limit, offset = self._page_params(params)
        if self.server.watchlist_sync is not None:
            self.server.watchlist_sync.maybe_sync()
        rows, total = db.list_libraries(
            ecosystem=ecosystem, query=params.get("q", "").strip(), limit=limit, offset=offset,
        )
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    def _releases(self, db: Database) -> dict[str, Any]:
        params = self._query()
        ecosystem, limit, offset = self._page_params(params)
        package_key = None
        if "package" in params:
            if not ecosystem or not params["package"].strip():
                raise ApiError(HTTPStatus.BAD_REQUEST, "Exact package lookup requires an ecosystem and package name")
            package_key = normalize(ecosystem, params["package"])
        status = params.get("status") or None
        if status is not None and status not in STATUSES:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Unknown status")
        selected_raw = params.get("selected") or None
        if selected_raw not in (None, "0", "1"):
            raise ApiError(HTTPStatus.BAD_REQUEST, "'selected' must be 0 or 1")
        selected = None if selected_raw is None else selected_raw == "1"
        query = (params.get("q") or "").strip()[:200] or None
        rows, total = db.list_releases(
            ecosystem=ecosystem, package_key=package_key, status=status, selected=selected, query=query,
            limit=limit, offset=offset,
        )
        for row in rows:
            row["package_url"] = package_url(row["ecosystem"], row["package"], row["version"])
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def _release(db: Database, release_id: int) -> dict[str, Any]:
        release = db.get_release(release_id)
        if release is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "Release not found")
        release["package_url"] = package_url(release["ecosystem"], release["package"], release["version"])
        if release.get("previous_version"):
            release["previous_url"] = package_url(
                release["ecosystem"], release["package"], release["previous_version"],
            )
        return release

    def _watchlist(self, db: Database) -> dict[str, Any]:
        if self.server.watchlist_sync is not None:
            self.server.watchlist_sync.maybe_sync()
        return {"items": [watch_to_api(w) for w in db.list_watchlist()]}

    def _add_watch(self, db: Database, data: dict[str, Any]) -> dict[str, Any]:
        ecosystem = data.get("ecosystem")
        if ecosystem not in ECOSYSTEMS:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"'ecosystem' must be one of {', '.join(ECOSYSTEMS)}")
        try:
            name = validate_name(ecosystem, data.get("package"))  # type: ignore[arg-type]
        except (TypeError, ValueError) as e:
            raise ApiError(HTTPStatus.BAD_REQUEST, str(e)) from None
        note = data.get("note")
        if note is not None and not isinstance(note, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "'note' must be a string")
        note = (note or "").strip()[:MAX_NOTE_LENGTH] or None

        existing = db.get_watch(ecosystem, normalize(ecosystem, name))
        if existing is not None:
            raise ApiError(HTTPStatus.CONFLICT, f"{name} is already selected", {"watch": watch_to_api(existing)})

        if self.server.verify_registry:
            label = ECOSYSTEM_LABELS[ecosystem]
            try:
                canonical = self.server.lookup(ecosystem, name)
            except (OSError, ValueError, KeyError) as e:
                log.warning("Registry lookup for %s %s failed: %s", ecosystem, name, e)
                raise ApiError(HTTPStatus.BAD_GATEWAY, f"Could not reach {label} to verify {name}") from None
            if canonical is None:
                raise ApiError(HTTPStatus.UNPROCESSABLE_ENTITY, f"{name} was not found on {label}")
            name = canonical

        try:
            watch = db.add_watch(ecosystem, name, normalize(ecosystem, name), source="ui", note=note)
        except sqlite3.IntegrityError:
            raise ApiError(HTTPStatus.CONFLICT, f"{name} is already selected") from None
        log.info("Dashboard: selected %s %s", ecosystem, name)
        return watch_to_api(watch)


def make_server(
    db: Database | str | Path = DEFAULT_DB_PATH,
    *,
    port: int = DEFAULT_PORT,
    watchlist_path: Path | None = DEFAULT_WATCHLIST_PATH,
    host: str = BIND_HOST,
    verify_registry: bool = True,
    lookup: Callable[[str, str], str | None] = registry_lookup,
    service: AnalysisService | None = None,
    version_lookup: Callable[[str, str], list[VersionChoice]] = get_version_choices,
) -> DashboardServer:
    database = db if isinstance(db, Database) else Database(db)
    sync = WatchlistFileSync(database, watchlist_path) if watchlist_path is not None else None
    if sync is not None:
        sync.maybe_sync()
    return DashboardServer(
        (host, port), database, sync, verify_registry=verify_registry, lookup=lookup,
        service=service, version_lookup=version_lookup,
    )


def start_in_thread(
    db: Database | str | Path = DEFAULT_DB_PATH,
    *,
    port: int = DEFAULT_PORT,
    watchlist_path: Path | None = DEFAULT_WATCHLIST_PATH,
    service: AnalysisService | None = None,
) -> DashboardServer:
    """Start the dashboard on a daemon thread; call ``shutdown()`` + ``server_close()`` to stop."""
    server = make_server(db, port=port, watchlist_path=watchlist_path, service=service)
    threading.Thread(target=server.serve_forever, name="dashboard", daemon=True).start()
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Supply chain monitor results dashboard (localhost only)")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="SQLite results database (default: data/monitor.db)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port on 127.0.0.1 (default: {DEFAULT_PORT})")
    parser.add_argument("--watchlist", type=Path, default=DEFAULT_WATCHLIST_PATH,
                        help="Selected libraries file to sync (default: etc/watchlist.json)")
    parser.add_argument("--debug", action="store_true", help="Log every request")
    add_provider_arguments(parser)
    parser.add_argument("--mail", action="store_true", help="Enable mail in addition to saved notification settings")
    parser.add_argument("--slack", action="store_true", help="Enable Slack in addition to saved notification settings")
    parser.add_argument("--mail-config", type=Path, default=MAIL_CONFIG_PATH, help="Local SMTP configuration file")
    parser.add_argument("--mail-error-interval", type=int, default=DEFAULT_ERROR_INTERVAL, metavar="SECONDS",
                        help="Error digest interval in seconds")
    args = parser.parse_args()

    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        level=logging.DEBUG if args.debug else logging.INFO,
    )
    if args.mail_error_interval < 1:
        parser.error("--mail-error-interval must be at least one second")
    db = Database(args.db)
    try:
        service = AnalysisService(db, provider=args.provider, model=args.model, max_parts=args.copilot_max_parts,
                                  mail=args.mail, slack=args.slack,
                                  mail_config=args.mail_config, error_interval=args.mail_error_interval)
    except (OSError, ValueError, TypeError) as e:
        parser.error(f"Cannot initialize analysis services: {e}")
    try:
        try:
            server = make_server(db, port=args.port, watchlist_path=args.watchlist, service=service)
        except OSError as e:
            parser.error(f"Cannot listen on {BIND_HOST}:{args.port}: {e}")
        log.info("Dashboard running at http://%s:%d/ (Ctrl+C to stop)", BIND_HOST, server.server_address[1])
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            log.info("Stopping dashboard")
        finally:
            server.server_close()
    finally:
        service.close()
        db.close()


if __name__ == "__main__":
    main()
