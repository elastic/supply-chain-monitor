# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
Supply chain monitor for PyPI, npm, and NuGet packages.

Polls PyPI and npm for new releases of the top N packages plus any selected
libraries, and nuget.org for new releases of selected NuGet packages. Each new
release is diffed against its previous version and analyzed with the selected provider
for signs of compromise. Results are stored in SQLite (browse them with the
dashboard); malicious findings are sent to Slack and/or e-mail.

All ecosystems are monitored by default. Use --no-pypi, --no-npm, or
--no-nuget to disable one. Selected libraries come from etc/watchlist.json
and the dashboard.

Usage:
    python monitor.py                          # monitor PyPI, npm, and NuGet
    python monitor.py --top 15000              # top 15000 for each ecosystem
    python monitor.py --interval 120           # poll every 2 min
    python monitor.py --once                    # one-shot scan (no Slack by default)
    python monitor.py --slack                    # continuous, with Slack alerts
    python monitor.py --mail                   # continuous, with e-mail alerts
    python monitor.py --selected-only          # only the selected libraries
    python monitor.py --dashboard              # also serve the web dashboard
    python monitor.py --no-npm                 # PyPI only
    python monitor.py --no-pypi               # npm only
    python monitor.py --no-pypi --npm-top 5000 # npm only, top 5000
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import sqlite3
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
import xmlrpc.client
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import nuget_registry
from analysis_service import AnalysisService
from analyze_diff import add_provider_arguments
from dashboard import DEFAULT_PORT as DASHBOARD_PORT
from dashboard import start_in_thread as start_dashboard
from db import DEFAULT_DB_PATH, Database
from mailer import DEFAULT_ERROR_INTERVAL, MAIL_CONFIG_PATH
from package_diff import extract_archive, find_ilspycmd
from watchlist import (
    DEFAULT_WATCHLIST_PATH,
    Watchlist,
    WatchlistFileSync,
    normalize,
)

LOG_DIR = Path(__file__).parent / "logs"
log = logging.getLogger("monitor")

PYPI_XMLRPC = "https://pypi.org/pypi"
PYPI_JSON = "https://pypi.org/pypi/{package}/json"
TOP_PACKAGES_URL = (
    "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
)
LAST_SERIAL_PATH = Path(__file__).resolve().parent / "last_serial.yaml"

NPM_REPLICATE = "https://replicate.npmjs.com"
NPM_REGISTRY = "https://registry.npmjs.org"
NPM_SEARCH = "https://registry.npmjs.org/-/v1/search"
NPM_MAX_CHANGES_PER_CYCLE = 10000

WATCHLIST_SYNC_SECONDS = 10
PURGE_INTERVAL_SECONDS = 86400

_state_lock = threading.Lock()


@dataclass
class Runtime:
    """Polling-only state; manual requests never inherit the poller's force flag."""

    service: AnalysisService
    reanalyze: bool = False
    stop: threading.Event = field(default_factory=threading.Event)

    def process(
        self, ecosystem: str, package: str, version: str, rank: int | None, *, selected: bool,
        versions: list[str] | None = None,
    ) -> str:
        if ecosystem == "nuget":
            def nuget_previous(pkg: str, ver: str) -> str | None:
                return nuget_registry.get_previous_version(pkg, ver, versions)
            previous: Callable[[str, str], str | None] = nuget_previous
        else:
            previous = get_previous_version if ecosystem == "pypi" else npm_get_previous_version
        try:
            return self.service.run_poll(
                ecosystem, package, version, rank, selected=selected, get_previous=previous, force=self.reanalyze,
            )
        except sqlite3.Error:
            log.exception("[%s] Could not process %s %s in the results database", ecosystem, package, version)
            return "error"

    def record_poll(
        self, ecosystem: str, success: bool, error: str | None = None, position: str | None = None,
    ) -> None:
        try:
            self.service.db.update_poll_status(ecosystem, success=success, error=error, position=position)
        except sqlite3.Error:
            log.exception("Could not record poll status for %s", ecosystem)

    def poll_thread(self, loop, *args, **kwargs) -> None:
        try:
            loop(self, *args, **kwargs)
        finally:
            self.service.db.close()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_state_file(path: Path) -> dict[str, dict[str, str]]:
    """Parse the sectioned YAML state file into {section: {key: value}}."""
    if not path.exists():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    state: dict[str, dict[str, str]] = {}
    current_section: str | None = None
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].rstrip()
        if not stripped:
            continue
        if not stripped[0].isspace() and stripped.endswith(":"):
            current_section = stripped[:-1].strip()
            state.setdefault(current_section, {})
        elif current_section and ":" in stripped:
            key, _, value = stripped.partition(":")
            state[current_section][key.strip()] = value.strip()
    return state


def _save_state_section(path: Path, section: str, values: dict[str, str]) -> None:
    """Update one section of the state file, preserving other sections."""
    with _state_lock:
        state = _load_state_file(path)
        state[section] = values
        lines: list[str] = []
        for sec in state:
            lines.append(f"{sec}:")
            for k, v in state[sec].items():
                lines.append(f"  {k}: {v}")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_last_serial(path: Path = LAST_SERIAL_PATH) -> int | None:
    """Read saved PyPI changelog serial from the state file."""
    state = _load_state_file(path)
    pypi = state.get("pypi", {})
    try:
        return int(pypi["serial"])
    except (KeyError, ValueError):
        return None


def save_last_serial(serial: int, path: Path = LAST_SERIAL_PATH) -> None:
    """Persist PyPI serial so the next run can resume."""
    _save_state_section(path, "pypi", {"serial": str(serial)})


def load_watchlist(top_n: int) -> dict[str, int]:
    """Return {package_name_lower: rank} for the top N packages."""
    log.info("Fetching top %s packages from hugovk dataset...", f"{top_n:,}")
    with urllib.request.urlopen(TOP_PACKAGES_URL) as resp:
        data = json.loads(resp.read())
    watchlist = {}
    for i, row in enumerate(data["rows"][:top_n], 1):
        watchlist[row["project"].lower()] = i
    log.info(
        "Watchlist loaded: %s packages (dataset updated %s)",
        f"{len(watchlist):,}",
        data["last_update"],
    )
    return watchlist


def get_previous_version(package: str, new_version: str) -> str | None:
    """Query PyPI JSON API to find the version released just before `new_version`."""
    url = PYPI_JSON.format(package=package)
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read())
    except Exception:
        log.warning("Failed to fetch version list for %s", package)
        return None

    releases = data.get("releases", {})
    # Filter to versions that have at least one file uploaded
    versions_with_files = [v for v, files in releases.items() if files]
    if new_version not in versions_with_files:
        versions_with_files.append(new_version)

    # Sort by upload time of earliest file in each release.
    # Versions missing from the releases dict (e.g. due to CDN cache lag)
    # get a max-value key so they sort last instead of first.
    def upload_time(v):
        files = releases.get(v, [])
        if not files:
            return "9999-12-31T23:59:59"
        timestamps = [f.get("upload_time_iso_8601", "") for f in files]
        return min(t for t in timestamps if t) if any(timestamps) else "9999-12-31T23:59:59"

    versions_with_files.sort(key=upload_time)

    try:
        idx = versions_with_files.index(new_version)
    except ValueError:
        return None

    if idx == 0:
        return None
    return versions_with_files[idx - 1]


def _last_line(text: str) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return lines[-1] if lines else text


# ---------------------------------------------------------------------------
# npm registry helpers
# ---------------------------------------------------------------------------

def load_npm_state(path: Path = LAST_SERIAL_PATH) -> tuple[int | None, float | None]:
    """Read saved npm sequence and poll epoch from the state file."""
    state = _load_state_file(path)
    npm = state.get("npm", {})
    seq, epoch = None, None
    try:
        seq = int(npm["seq"])
    except (KeyError, ValueError):
        pass
    try:
        epoch = float(npm["epoch"])
    except (KeyError, ValueError):
        pass
    return seq, epoch


def save_npm_state(seq: int, epoch: float, path: Path = LAST_SERIAL_PATH) -> None:
    """Persist npm sequence and poll epoch so the next run can resume."""
    _save_state_section(path, "npm", {"seq": str(seq), "epoch": str(epoch)})


def load_npm_watchlist(top_n: int) -> dict[str, int]:
    """Return {package_name_lower: rank} for top N npm packages by download count.

    Downloads the ``download-counts`` npm package (nice-registry) which
    ships a ``counts.json`` mapping every npm package name to its monthly
    download count — analogous to hugovk/top-pypi-packages for PyPI.
    """
    log.info("Fetching top %s npm packages from download-counts dataset...", f"{top_n:,}")
    tmp = Path(tempfile.mkdtemp(prefix="npm_watchlist_"))
    try:
        meta_url = f"{NPM_REGISTRY}/download-counts/latest"
        with urllib.request.urlopen(meta_url, timeout=30) as resp:
            meta = json.loads(resp.read())
        tarball_url = meta["dist"]["tarball"]
        dataset_version = meta.get("version", "unknown")

        tarball_path = tmp / "download-counts.tgz"
        log.info("Downloading download-counts %s dataset...", dataset_version)
        urllib.request.urlretrieve(tarball_url, tarball_path)

        root = extract_archive(tarball_path, tmp / "ext")
        counts_file = root / "counts.json"
        if not counts_file.exists():
            raise FileNotFoundError(f"counts.json not found in {root}")

        log.info("Parsing counts.json...")
        counts: dict[str, int] = json.loads(counts_file.read_text(encoding="utf-8"))

        sorted_packages = sorted(counts.items(), key=lambda x: x[1], reverse=True)[:top_n]
        watchlist: dict[str, int] = {}
        for rank, (name, _count) in enumerate(sorted_packages, 1):
            watchlist[name.lower()] = rank

        log.info(
            "npm watchlist loaded: %s packages (download-counts %s)",
            f"{len(watchlist):,}", dataset_version,
        )
        return watchlist
    except Exception:
        log.error(
            "Failed to load download-counts dataset, falling back to search API:\n%s",
            traceback.format_exc(),
        )
        return _load_npm_watchlist_search(top_n)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _load_npm_watchlist_search(top_n: int) -> dict[str, int]:
    """Fallback: build watchlist from the npm search API (capped at ~5000)."""
    log.info("Fetching npm packages from registry search API (fallback)...")
    watchlist: dict[str, int] = {}
    page_size = 250
    for offset in range(0, top_n, page_size):
        remaining = min(page_size, top_n - offset)
        params = urllib.parse.urlencode({
            "text": "boost-exact:false",
            "popularity": "1.0",
            "quality": "0.0",
            "maintenance": "0.0",
            "size": str(remaining),
            "from": str(offset),
        })
        url = f"{NPM_SEARCH}?{params}"
        try:
            with urllib.request.urlopen(url, timeout=30) as resp:
                data = json.loads(resp.read())
        except Exception:
            log.warning("npm search API failed at offset %d, stopping", offset)
            break
        objects = data.get("objects", [])
        for i, obj in enumerate(objects, start=offset + 1):
            name = obj["package"]["name"]
            watchlist[name.lower()] = i
        if len(objects) < remaining:
            break
    log.info("npm watchlist loaded: %s packages (search API fallback)", f"{len(watchlist):,}")
    return watchlist


def npm_get_current_seq() -> int:
    """Get the current update_seq from the npm replication endpoint."""
    with urllib.request.urlopen(NPM_REPLICATE, timeout=15) as resp:
        data = json.loads(resp.read())
    return data["update_seq"]


def npm_poll_changes(since: int, limit: int = 500) -> tuple[list[dict], int]:
    """Fetch npm registry changes since a sequence number.

    Returns (results_list, last_seq).
    """
    url = f"{NPM_REPLICATE}/_changes?since={since}&limit={limit}"
    with urllib.request.urlopen(url, timeout=60) as resp:
        data = json.loads(resp.read())
    return data.get("results", []), data.get("last_seq", since)


def npm_get_package_info(package: str) -> dict | None:
    """Fetch full package metadata (packument) from the npm registry."""
    encoded = urllib.parse.quote(package, safe="@")
    url = f"{NPM_REGISTRY}/{encoded}"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return json.loads(resp.read())
    except Exception:
        log.warning("Failed to fetch npm info for %s", package)
        return None


def npm_detect_new_releases(package: str, since_epoch: float) -> list[str]:
    """Return versions of *package* published after *since_epoch*, oldest first."""
    info = npm_get_package_info(package)
    if not info:
        return []
    since_iso = datetime.fromtimestamp(since_epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )
    time_map = info.get("time", {})
    new_versions = []
    for version, ts in time_map.items():
        if version in ("created", "modified"):
            continue
        if not isinstance(ts, str):
            continue
        if ts > since_iso:
            new_versions.append((version, ts))
    new_versions.sort(key=lambda x: x[1])
    return [v for v, _ in new_versions]


def npm_get_previous_version(package: str, new_version: str) -> str | None:
    """Query npm registry for the version published just before *new_version*."""
    info = npm_get_package_info(package)
    if not info:
        return None
    time_map = info.get("time", {})
    version_times = {
        v: t for v, t in time_map.items()
        if v not in ("created", "modified") and isinstance(t, str)
    }
    sorted_versions = sorted(version_times, key=lambda v: version_times[v])
    try:
        idx = sorted_versions.index(new_version)
    except ValueError:
        return None
    return sorted_versions[idx - 1] if idx > 0 else None


# ---------------------------------------------------------------------------
# Core loop — PyPI
# ---------------------------------------------------------------------------

def extract_new_releases(events: list, watchlist: Watchlist | dict[str, int]) -> list[tuple[str, str, int]]:
    """Return deduplicated [(package, version, timestamp)] for 'new release' events in the watchlist."""
    seen = set()
    releases = []
    for name, version, timestamp, action, serial_id in events:
        if action != "new release":
            continue
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        if name.lower() in watchlist:
            releases.append((name, version, timestamp))
    return releases


def poll_loop(
    runtime: Runtime,
    watchlist: Watchlist,
    interval: int,
    *,
    initial_serial: int | None = None,
    state_path: Path | None = None,
):
    state_path = state_path or LAST_SERIAL_PATH
    client = xmlrpc.client.ServerProxy(PYPI_XMLRPC)
    if initial_serial is not None:
        serial = initial_serial
        log.info("[pypi] Starting serial: %s (from --serial) — polling every %ss", f"{serial:,}", interval)
    else:
        loaded = load_last_serial(state_path)
        if loaded is not None:
            serial = loaded
            log.info(
                "[pypi] Starting serial: %s (from %s) — polling every %ss",
                f"{serial:,}",
                state_path.name,
                interval,
            )
        else:
            serial = client.changelog_last_serial()
            log.info(
                "[pypi] Starting serial: %s (PyPI head, no %s) — polling every %ss",
                f"{serial:,}",
                state_path.name,
                interval,
            )
    save_last_serial(serial, state_path)

    stats = {"checked": 0, "benign": 0, "malicious": 0, "error": 0, "skipped": 0}

    try:
        while not runtime.stop.is_set():
            watchlist.refresh()
            try:
                events = client.changelog_since_serial(serial)
            except Exception:
                log.error("[pypi] Failed to fetch changelog:\n%s", traceback.format_exc())
                runtime.record_poll("pypi", False, _last_line(traceback.format_exc()), f"serial {serial}")
                runtime.stop.wait(interval)
                continue

            if not events:
                runtime.record_poll("pypi", True, position=f"serial {serial}")
                runtime.stop.wait(interval)
                continue

            new_serial = max(e[4] for e in events)
            releases = extract_new_releases(events, watchlist)

            if releases:
                log.info(
                    "[pypi] %s new watchlist releases detected (serial %s -> %s)",
                    len(releases), f"{serial:,}", f"{new_serial:,}",
                )

            for package, version, ts in releases:
                rank, selected = watchlist.lookup(package) or (None, False)
                if runtime.stop.is_set():
                    return
                verdict = runtime.process("pypi", package, version, rank, selected=selected)
                stats["checked"] += 1
                stats[verdict] = stats.get(verdict, 0) + 1
                log.info("[pypi] Stats: %s", stats)

            serial = new_serial
            save_last_serial(serial, state_path)
            runtime.record_poll("pypi", True, position=f"serial {serial}")
            runtime.stop.wait(interval)

    except KeyboardInterrupt:
        log.info("[pypi] Stopped. Last serial: %s | Stats: %s", f"{serial:,}", stats)


def run_once(
    runtime: Runtime,
    watchlist: Watchlist,
    lookback_seconds: int = 600,
    *,
    since_serial: int | None = None,
):
    client = xmlrpc.client.ServerProxy(PYPI_XMLRPC)
    current_serial = client.changelog_last_serial()
    if since_serial is not None:
        estimated_start = max(0, since_serial)
        log.info(
            "[pypi] One-shot: checking events from serial %s to %s (from --serial)",
            f"{estimated_start:,}", f"{current_serial:,}",
        )
    else:
        estimated_start = max(0, current_serial - lookback_seconds * 15)
        log.info("[pypi] One-shot: checking events from serial %s to %s (~last %s min)",
                 f"{estimated_start:,}", f"{current_serial:,}", lookback_seconds // 60)

    position = f"serial {current_serial!s}"
    events = client.changelog_since_serial(estimated_start)
    if not events:
        log.info("[pypi] No events found.")
        runtime.record_poll("pypi", True, position=position)
        return

    releases = extract_new_releases(events, watchlist)
    log.info("[pypi] %s new watchlist releases in window", len(releases))

    for package, version, ts in releases:
        rank, selected = watchlist.lookup(package) or (None, False)
        runtime.process("pypi", package, version, rank, selected=selected)
    runtime.record_poll("pypi", True, position=position)


# ---------------------------------------------------------------------------
# Core loop — npm
# ---------------------------------------------------------------------------

def npm_poll_loop(
    runtime: Runtime,
    watchlist: Watchlist,
    interval: int,
    *,
    initial_seq: int | None = None,
    state_path: Path | None = None,
):
    state_path = state_path or LAST_SERIAL_PATH

    if initial_seq is not None:
        seq = initial_seq
        poll_epoch = time.time()
        log.info(
            "[npm] Starting seq: %s (from --npm-seq) — polling every %ss",
            f"{seq:,}", interval,
        )
    else:
        loaded_seq, loaded_epoch = load_npm_state(state_path)
        head_seq = npm_get_current_seq()
        if loaded_seq and head_seq - loaded_seq < NPM_MAX_CHANGES_PER_CYCLE:
            seq = loaded_seq
            poll_epoch = loaded_epoch or time.time()
            log.info(
                "[npm] Starting seq: %s (from %s) — polling every %ss",
                f"{seq:,}", state_path.name, interval,
            )
        else:
            if loaded_seq:
                log.warning(
                    "[npm] Saved seq %s is %s behind head — resetting to head",
                    f"{loaded_seq:,}", f"{head_seq - loaded_seq:,}",
                )
            seq = head_seq
            poll_epoch = time.time()
            log.info(
                "[npm] Starting seq: %s (registry head) — polling every %ss",
                f"{seq:,}", interval,
            )

    save_npm_state(seq, poll_epoch, state_path)
    stats = {"checked": 0, "benign": 0, "malicious": 0, "error": 0, "skipped": 0}

    try:
        while not runtime.stop.is_set():
            cycle_start = time.time()
            watchlist.refresh()

            try:
                changed_packages: set[str] = set()
                current_seq = seq
                total_fetched = 0
                while total_fetched < NPM_MAX_CHANGES_PER_CYCLE:
                    results, new_seq = npm_poll_changes(current_seq)
                    for r in results:
                        pkg_id = r.get("id", "")
                        if not pkg_id.startswith("_design/") and pkg_id.lower() in watchlist:
                            changed_packages.add(pkg_id)
                    total_fetched += len(results)
                    if not results or new_seq == current_seq:
                        break
                    current_seq = new_seq
                seq = current_seq
            except Exception:
                log.error("[npm] Failed to fetch changes:\n%s", traceback.format_exc())
                runtime.record_poll("npm", False, _last_line(traceback.format_exc()), f"seq {seq}")
                runtime.stop.wait(interval)
                continue

            releases: list[tuple[str, str]] = []
            for pkg in changed_packages:
                try:
                    new_versions = npm_detect_new_releases(pkg, poll_epoch)
                    for ver in new_versions:
                        releases.append((pkg, ver))
                except Exception:
                    log.error("[npm] Error checking %s:\n%s", pkg, traceback.format_exc())

            if releases:
                log.info(
                    "[npm] %d new watchlist releases detected (seq -> %s)",
                    len(releases), f"{seq:,}",
                )

            for pkg, version in releases:
                rank, selected = watchlist.lookup(pkg) or (None, False)
                if runtime.stop.is_set():
                    return
                verdict = runtime.process("npm", pkg, version, rank, selected=selected)
                stats["checked"] += 1
                stats[verdict] = stats.get(verdict, 0) + 1
                log.info("[npm] Stats: %s", stats)

            poll_epoch = cycle_start
            save_npm_state(seq, poll_epoch, state_path)
            runtime.record_poll("npm", True, position=f"seq {seq}")
            runtime.stop.wait(interval)

    except KeyboardInterrupt:
        log.info("[npm] Stopped. Last seq: %s | Stats: %s", f"{seq:,}", stats)


def npm_run_once(
    runtime: Runtime,
    watchlist: Watchlist,
    lookback_seconds: int = 600,
):
    """One-shot: check for npm releases published in the last *lookback_seconds*."""
    cutoff_epoch = time.time() - lookback_seconds
    current_seq = npm_get_current_seq()
    estimated_start = max(0, current_seq - lookback_seconds * 50)

    log.info(
        "[npm] One-shot: checking changes from seq %s to %s (~last %d min)",
        f"{estimated_start:,}", f"{current_seq:,}", lookback_seconds // 60,
    )

    changed_packages: set[str] = set()
    seq = estimated_start
    while True:
        results, new_seq = npm_poll_changes(seq)
        for r in results:
            pkg_id = r.get("id", "")
            if not pkg_id.startswith("_design/") and pkg_id.lower() in watchlist:
                changed_packages.add(pkg_id)
        if not results or new_seq == seq:
            break
        seq = new_seq

    log.info("[npm] %d watchlist packages changed in window", len(changed_packages))

    releases: list[tuple[str, str]] = []
    for pkg in changed_packages:
        try:
            new_versions = npm_detect_new_releases(pkg, cutoff_epoch)
            releases.extend((pkg, ver) for ver in new_versions)
        except Exception:
            log.error("[npm] Error checking %s:\n%s", pkg, traceback.format_exc())

    log.info("[npm] %d new watchlist releases to process", len(releases))

    for pkg, version in releases:
        rank, selected = watchlist.lookup(pkg) or (None, False)
        runtime.process("npm", pkg, version, rank, selected=selected)
    runtime.record_poll("npm", True, position=f"seq {seq}")


# ---------------------------------------------------------------------------
# NuGet (selected packages only)
# ---------------------------------------------------------------------------

def nuget_poll_cycle(
    runtime: Runtime,
    watchlist: Watchlist,
    stats: dict[str, int],
    *,
    fetch_versions: Callable[[str], list[str]] = nuget_registry.get_versions,
) -> None:
    """Check every selected NuGet package once and process its new versions."""
    db = runtime.service.db
    watchlist.refresh()
    selected = dict(watchlist.selected)
    releases, errors = nuget_registry.detect_new_versions(db, selected, fetch_versions=fetch_versions)
    if releases:
        log.info("[nuget] %d new releases of selected packages detected", len(releases))

    for package, version, versions in releases:
        if runtime.stop.is_set():
            return
        verdict = runtime.process("nuget", package, version, None, selected=True, versions=versions)
        key = normalize("nuget", package)
        # Skip if the package was unselected meanwhile, so a later
        # re-add starts from a fresh baseline.
        if key in db.selected_packages("nuget"):
            db.add_known_versions("nuget", key, [version])
        stats["checked"] += 1
        stats[verdict] = stats.get(verdict, 0) + 1
        log.info("[nuget] Stats: %s", stats)

    runtime.record_poll(
        "nuget", not errors,
        "; ".join(errors) if errors else None,
        position=f"{len(selected)} selected packages",
    )


def nuget_poll_loop(
    runtime: Runtime,
    watchlist: Watchlist,
    interval: int,
):
    """Poll the version list of every selected NuGet package each *interval* seconds."""
    log.info(
        "[nuget] Watching %d selected packages — polling every %ss",
        len(watchlist.selected), interval,
    )
    stats = {"checked": 0, "benign": 0, "malicious": 0, "error": 0, "skipped": 0}

    try:
        while not runtime.stop.is_set():
            try:
                nuget_poll_cycle(runtime, watchlist, stats)
            except Exception:
                log.exception("[nuget] Poll cycle failed")
                runtime.record_poll("nuget", False, _last_line(traceback.format_exc()))
            runtime.stop.wait(interval)

    except KeyboardInterrupt:
        log.info("[nuget] Stopped. Stats: %s", stats)


def nuget_run_once(
    runtime: Runtime,
    watchlist: Watchlist,
    lookback_seconds: int = 600,
):
    """One-shot: check the NuGet catalog for releases of selected packages in the last *lookback_seconds*."""
    selected = dict(watchlist.selected)
    if not selected:
        log.info("[nuget] No selected NuGet packages — nothing to check")
        return

    log.info(
        "[nuget] One-shot: checking the catalog for %d selected packages (~last %d min)",
        len(selected), lookback_seconds // 60,
    )
    try:
        releases = nuget_registry.catalog_releases(selected, time.time() - lookback_seconds)
    except (OSError, ValueError):
        log.exception("[nuget] Failed to read the NuGet catalog")
        runtime.record_poll("nuget", False, _last_line(traceback.format_exc()))
        return

    log.info("[nuget] %d new releases of selected packages in window", len(releases))
    for package, version in releases:
        runtime.process("nuget", package, version, None, selected=True)
    runtime.record_poll("nuget", True, position=f"{len(selected)} selected packages")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _purge_diffs(db: Database, days: int) -> None:
    try:
        purged = db.purge_old_diffs(days)
    except sqlite3.Error:
        log.exception("Could not purge old diffs")
        return
    if purged:
        log.info("Dropped stored diffs of %d benign/skipped releases older than %d days", purged, days)


def _supervise(threads: list[threading.Thread], file_sync: WatchlistFileSync, db: Database, retain_days: int) -> None:
    """Wait for the poll threads while re-syncing the watchlist file and purging old diffs."""
    last_sync = last_purge = time.monotonic()
    while any(t.is_alive() for t in threads):
        time.sleep(1)
        now = time.monotonic()
        if now - last_sync >= WATCHLIST_SYNC_SECONDS:
            last_sync = now
            try:
                file_sync.maybe_sync()
            except sqlite3.Error:
                log.exception("Could not sync the watchlist file")
        if now - last_purge >= PURGE_INTERVAL_SECONDS:
            last_purge = now
            _purge_diffs(db, retain_days)


def main():
    parser = argparse.ArgumentParser(description="Supply chain monitor (PyPI + npm + NuGet)")
    parser.add_argument("--top", type=int, default=15000, help="Top N packages to watch per ecosystem (default: 15000)")
    parser.add_argument("--interval", type=int, default=300, help="Poll interval in seconds (default: 300)")
    parser.add_argument("--once", action="store_true", help="Single pass over recent events, then exit")
    parser.add_argument("--slack", action="store_true", help="Enable Slack alerts for malicious findings")
    add_provider_arguments(parser)
    parser.add_argument("--debug", action="store_true", help="Enable DEBUG logging (includes agent raw output)")

    selection_group = parser.add_argument_group("Selected libraries and results")
    selection_group.add_argument("--selected-only", action="store_true",
                                 help="Watch only the selected libraries (skip the top-N download rankings)")
    selection_group.add_argument("--watchlist", type=Path, default=DEFAULT_WATCHLIST_PATH, metavar="PATH",
                                 help="Selected libraries file (default: etc/watchlist.json)")
    selection_group.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, metavar="PATH",
                                 help="SQLite results database (default: data/monitor.db)")
    selection_group.add_argument("--retain-diffs-days", type=int, default=30, metavar="N",
                                 help="Drop stored diffs of benign/skipped releases after N days; "
                                      "malicious/unknown/error diffs are kept. 0 keeps all (default: 30)")
    selection_group.add_argument("--reanalyze", action="store_true",
                                 help="Re-analyze releases that already have a verdict in the database")

    mail_group = parser.add_argument_group("E-mail alerts")
    mail_group.add_argument("--mail", action="store_true",
                            help="E-mail malicious findings immediately and error/unknown verdicts as a digest")
    mail_group.add_argument("--mail-config", type=Path, default=MAIL_CONFIG_PATH, metavar="PATH",
                            help="SMTP settings (default: etc/mail.json)")
    mail_group.add_argument("--mail-error-interval", type=int, default=DEFAULT_ERROR_INTERVAL, metavar="SECONDS",
                            help=f"Send the error/unknown digest at most every N seconds (default: {DEFAULT_ERROR_INTERVAL})")

    dashboard_group = parser.add_argument_group("Dashboard")
    dashboard_group.add_argument("--dashboard", action="store_true",
                                 help="Also serve the results dashboard on 127.0.0.1 (not with --once)")
    dashboard_group.add_argument("--dashboard-port", type=int, default=DASHBOARD_PORT, metavar="PORT",
                                 help=f"Dashboard port (default: {DASHBOARD_PORT})")

    pypi_group = parser.add_argument_group("PyPI options")
    pypi_group.add_argument("--no-pypi", action="store_true", help="Disable PyPI monitoring")
    pypi_group.add_argument("--serial", type=int, default=None, metavar="N",
                            help="PyPI changelog start serial (poll mode and --once)")

    npm_group = parser.add_argument_group("npm options")
    npm_group.add_argument("--no-npm", action="store_true", help="Disable npm monitoring")
    npm_group.add_argument("--npm-top", type=int, default=None, metavar="N",
                           help="Top N npm packages to watch (default: same as --top)")
    npm_group.add_argument("--npm-seq", type=int, default=None, metavar="N",
                           help="npm replication sequence to start from")

    nuget_group = parser.add_argument_group("NuGet options")
    nuget_group.add_argument("--no-nuget", action="store_true",
                             help="Disable NuGet monitoring (NuGet covers selected packages only)")

    args = parser.parse_args()

    LOG_DIR.mkdir(exist_ok=True)
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        level=logging.DEBUG if args.debug else logging.INFO,
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(LOG_DIR / f"monitor_{datetime.now().strftime('%Y%m%d')}.log", encoding="utf-8"),
        ],
    )

    enable_pypi = not args.no_pypi
    enable_npm = not args.no_npm
    enable_nuget = not args.no_nuget

    if not (enable_pypi or enable_npm or enable_nuget):
        parser.error("Cannot disable all of --no-pypi, --no-npm and --no-nuget")
    if args.once and args.dashboard:
        parser.error("--dashboard cannot be combined with --once (run dashboard.py to browse results)")
    if args.mail_error_interval < 1:
        parser.error("--mail-error-interval must be at least 1 second")

    with ExitStack() as stack:
        db = Database(args.db)
        stack.callback(db.close)
        try:
            service = AnalysisService(
                db, provider=args.provider, model=args.model, max_parts=args.copilot_max_parts,
                mail=args.mail, slack=args.slack,
                mail_config=args.mail_config, error_interval=args.mail_error_interval,
            )
        except ValueError as exc:
            parser.error(str(exc))
        stack.callback(service.close)
        _monitor(args, parser, Runtime(service, args.reanalyze), stack)


def _monitor(args, parser: argparse.ArgumentParser, runtime: Runtime, stack: ExitStack) -> None:
    db = runtime.service.db
    log.info("Results database: %s", args.db)

    recovered = db.recover_interrupted()
    if recovered:
        log.warning("Marked %d releases interrupted by a previous run as errors", recovered)
    _purge_diffs(db, args.retain_diffs_days)

    file_sync = WatchlistFileSync(db, args.watchlist)
    try:
        counts = file_sync.sync()
    except (ValueError, TypeError) as e:
        parser.error(f"Invalid watchlist file: {e}")
    if args.watchlist.exists():
        log.info("Selected libraries file %s synced: %s", args.watchlist, counts)

    if not args.no_nuget and not find_ilspycmd():
        log.warning(
            "[nuget] ilspycmd not found — changed NuGet assemblies are compared by size only. "
            "Install it with: dotnet tool install -g ilspycmd",
        )

    if args.dashboard:
        try:
            server = start_dashboard(db, port=args.dashboard_port, watchlist_path=args.watchlist, service=runtime.service)
        except OSError as e:
            parser.error(f"Cannot start the dashboard on port {args.dashboard_port}: {e}")
        stack.callback(server.server_close)
        stack.callback(server.shutdown)
        log.info("Dashboard: http://127.0.0.1:%d/", args.dashboard_port)

    def build_watchlist(ecosystem: str, loader: Callable[[int], dict[str, int]] | None, top_n: int) -> Watchlist:
        top = loader(top_n) if loader is not None and not args.selected_only else {}
        watchlist = Watchlist(ecosystem, top, db)
        log.info("Watching %s", watchlist.describe())
        if ecosystem == "nuget" and not watchlist.selected:
            log.warning("[nuget] No NuGet packages selected yet — add them to %s or in the dashboard", args.watchlist)
        return watchlist

    npm_top = args.npm_top or args.top
    if args.once:
        if not args.no_pypi:
            run_once(runtime, build_watchlist("pypi", load_watchlist, args.top), since_serial=args.serial)
        if not args.no_npm:
            npm_run_once(runtime, build_watchlist("npm", load_npm_watchlist, npm_top))
        if not args.no_nuget:
            nuget_run_once(runtime, build_watchlist("nuget", None, 0))
        return

    threads: list[threading.Thread] = []

    def add_poller(loop, watchlist: Watchlist, **kwargs):
        threads.append(threading.Thread(
            target=runtime.poll_thread, args=(loop, watchlist, args.interval), kwargs=kwargs,
            daemon=True, name=f"{watchlist.ecosystem}-poll",
        ))

    if not args.no_pypi:
        add_poller(poll_loop, build_watchlist("pypi", load_watchlist, args.top), initial_serial=args.serial)
    if not args.no_npm:
        add_poller(npm_poll_loop, build_watchlist("npm", load_npm_watchlist, npm_top), initial_seq=args.npm_seq)
    if not args.no_nuget:
        add_poller(nuget_poll_loop, build_watchlist("nuget", None, 0))

    for thread in threads:
        thread.start()
    try:
        _supervise(threads, file_sync, db, args.retain_diffs_days)
    except KeyboardInterrupt:
        log.info("Shutting down (Ctrl+C)...")
    finally:
        runtime.stop.set()


if __name__ == "__main__":
    main()
