# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
Selected-library watchlist shared by the monitor and the dashboard.

Selected libraries come from two places:
  * ``etc/watchlist.json``, which is synced into SQLite with ``source='file'``.
    The file is authoritative for its entries, which are read-only in the UI.
  * The dashboard, which adds and removes ``source='ui'`` entries.

The monitor merges these with the top-N download rankings. The selected set
is re-read from SQLite every poll cycle, so changes apply without a restart.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from db import Database

log = logging.getLogger("monitor.watchlist")

DEFAULT_WATCHLIST_PATH = Path(__file__).resolve().parent / "etc" / "watchlist.json"

ECOSYSTEMS = ("pypi", "npm", "nuget")
ECOSYSTEM_LABELS = {"pypi": "PyPI", "npm": "npm", "nuget": "NuGet"}

_NAME_PATTERNS = {
    "pypi": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"),
    "npm": re.compile(r"^(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$"),
    "nuget": re.compile(r"^\w+(?:[.-]\w+)*$", re.ASCII),
}
_MAX_NAME_LENGTH = {"pypi": 200, "npm": 214, "nuget": 100}

PYPI_JSON_URL = "https://pypi.org/pypi/{package}/json"
NPM_REGISTRY_URL = "https://registry.npmjs.org"
NUGET_FLAT_CONTAINER = "https://api.nuget.org/v3-flatcontainer"

_NUSPEC_ID = re.compile(r"<(?:\w+:)?id>\s*([\w.-]+)\s*</(?:\w+:)?id>")


def normalize(ecosystem: str, name: str) -> str:
    """Return the registry's canonical comparison key for *name*."""
    name = name.strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def validate_name(ecosystem: str, name: str) -> str:
    """Return the stripped name or raise ValueError/TypeError if it can't be a package name."""
    if ecosystem not in ECOSYSTEMS:
        raise ValueError(f"Unknown ecosystem {ecosystem!r} (expected one of {', '.join(ECOSYSTEMS)})")
    if not isinstance(name, str):
        raise TypeError("Package name must be a string")
    name = name.strip()
    if not name:
        raise ValueError("Package name is empty")
    if len(name) > _MAX_NAME_LENGTH[ecosystem]:
        raise ValueError(f"Package name is longer than {_MAX_NAME_LENGTH[ecosystem]} characters")
    if not _NAME_PATTERNS[ecosystem].match(name):
        raise ValueError(f"{name!r} is not a valid {ECOSYSTEM_LABELS[ecosystem]} package name")
    return name


def package_url(ecosystem: str, package: str, version: str | None = None) -> str:
    """Return the public registry web page for a package (and optionally a version)."""
    if ecosystem == "npm":
        base = f"https://www.npmjs.com/package/{urllib.parse.quote(package, safe='@/')}"
        return f"{base}/v/{urllib.parse.quote(version, safe='')}" if version else base
    if ecosystem == "nuget":
        base = f"https://www.nuget.org/packages/{urllib.parse.quote(package, safe='')}"
        return f"{base}/{urllib.parse.quote(version, safe='')}" if version else base
    base = f"https://pypi.org/project/{urllib.parse.quote(package, safe='')}"
    return f"{base}/{urllib.parse.quote(version, safe='')}/" if version else f"{base}/"


def rank_text(ecosystem: str, rank: int | None, selected: bool) -> str:
    """Human-readable 'why is this watched' text for alerts."""
    label = ECOSYSTEM_LABELS.get(ecosystem, ecosystem)
    if rank:
        text = f"#{rank:,} of top {label} packages"
        return f"{text} (selected library)" if selected else text
    return "Selected library (not ranked)"


# ---------------------------------------------------------------------------
# File sync
# ---------------------------------------------------------------------------

def load_file(path: Path) -> dict[str, list[str]]:
    """Parse ``{"pypi": [...], "npm": [...], "nuget": [...]}``. Missing file -> {}."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"{path}: expected a JSON object keyed by ecosystem")
    result: dict[str, list[str]] = {}
    for ecosystem, names in data.items():
        if ecosystem not in ECOSYSTEMS:
            raise ValueError(f"{path}: unknown ecosystem {ecosystem!r} (expected {', '.join(ECOSYSTEMS)})")
        if not isinstance(names, list):
            raise TypeError(f"{path}: {ecosystem!r} must be a list of package names")
        try:
            result[ecosystem] = [validate_name(ecosystem, n) for n in names]
        except (ValueError, TypeError) as e:
            raise type(e)(f"{path}: {e}") from e
    return result


def sync_file(db: Database, path: Path) -> dict[str, int]:
    """Make the database's file-managed entries match *path*."""
    entries = []
    for ecosystem, names in load_file(path).items():
        for name in names:
            entries.append((ecosystem, name, normalize(ecosystem, name)))
    return db.replace_file_watchlist(entries)


class WatchlistFileSync:
    """Re-sync ``etc/watchlist.json`` into the database when it changes on disk."""

    def __init__(self, db: Database, path: Path):
        self.db = db
        self.path = Path(path)
        self._lock = threading.Lock()
        self._last_mtime: float | None = None
        self._synced = False

    def _mtime(self) -> float | None:
        try:
            return os.stat(self.path).st_mtime
        except FileNotFoundError:
            return None

    def sync(self) -> dict[str, int]:
        """Sync unconditionally. Raises ValueError (incl. JSONDecodeError)/TypeError on a bad file."""
        with self._lock:
            mtime = self._mtime()
            counts = sync_file(self.db, self.path)
            self._last_mtime = mtime
            self._synced = True
            return counts

    def maybe_sync(self) -> dict[str, int] | None:
        """Sync if the file changed since the last sync. Logs (not raises) on bad files."""
        mtime = self._mtime()
        if self._synced and mtime == self._last_mtime:
            return None
        try:
            counts = self.sync()
        except (ValueError, TypeError):
            log.exception("Ignoring invalid watchlist file %s", self.path)
            with self._lock:
                self._last_mtime = mtime
                self._synced = True
            return None
        if any(counts.values()):
            log.info("Watchlist file %s synced: %s", self.path.name, counts)
        return counts


# ---------------------------------------------------------------------------
# Runtime lookup
# ---------------------------------------------------------------------------

class Watchlist:
    """Top-N rankings merged with the selected libraries of one ecosystem."""

    def __init__(self, ecosystem: str, top: dict[str, int] | None = None, db: Database | None = None):
        self.ecosystem = ecosystem
        self.top = {normalize(ecosystem, name): rank for name, rank in (top or {}).items()}
        self.db = db
        self.selected: dict[str, str] = {}
        self.refresh()

    def refresh(self) -> None:
        """Reload the selected libraries from the database (keeps the old set on DB errors)."""
        if self.db is None:
            return
        try:
            self.selected = self.db.selected_packages(self.ecosystem)
        except sqlite3.Error:
            log.exception("Could not reload selected %s packages; keeping the previous list", self.ecosystem)

    def lookup(self, name: str) -> tuple[int | None, bool] | None:
        """Return (rank or None, selected?) if *name* is watched, else None."""
        key = normalize(self.ecosystem, name)
        rank = self.top.get(key)
        selected = key in self.selected
        if rank is None and not selected:
            return None
        return rank, selected

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.lookup(name) is not None

    def __len__(self) -> int:
        return len(self.top.keys() | self.selected.keys())

    def describe(self) -> str:
        label = ECOSYSTEM_LABELS.get(self.ecosystem, self.ecosystem)
        return f"{label}: {len(self.top):,} top + {len(self.selected):,} selected ({len(self):,} unique)"


# ---------------------------------------------------------------------------
# Registry existence checks (used when adding from the dashboard)
# ---------------------------------------------------------------------------

def _fetch(url: str, *, accept: str = "application/json", timeout: int = 20) -> bytes | None:
    """GET *url*; return None on 404, raise on other errors."""
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "supply-chain-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def registry_lookup(ecosystem: str, name: str) -> str | None:
    """Return the registry's canonical package name, or None if it doesn't exist.

    Raises on network/registry errors so callers can tell "missing" from "unknown".
    """
    if ecosystem == "pypi":
        body = _fetch(PYPI_JSON_URL.format(package=urllib.parse.quote(name, safe="")))
        if body is None:
            return None
        return str(json.loads(body)["info"]["name"])
    if ecosystem == "npm":
        encoded = urllib.parse.quote(name, safe="@")
        body = _fetch(f"{NPM_REGISTRY_URL}/{encoded}", accept="application/vnd.npm.install-v1+json")
        if body is None:
            return None
        return str(json.loads(body).get("name") or name)
    if ecosystem == "nuget":
        key = urllib.parse.quote(name.lower(), safe="")
        body = _fetch(f"{NUGET_FLAT_CONTAINER}/{key}/index.json")
        if body is None:
            return None
        versions = json.loads(body).get("versions") or []
        if not versions:
            return None
        return _nuget_canonical_id(key, versions[-1]) or name
    raise ValueError(f"Unknown ecosystem {ecosystem!r}")


def _nuget_canonical_id(key: str, version: str) -> str | None:
    """Read the original-case package id from the .nuspec of *version*."""
    ver = urllib.parse.quote(version.lower(), safe="")
    try:
        body = _fetch(f"{NUGET_FLAT_CONTAINER}/{key}/{ver}/{key}.nuspec", accept="application/xml")
    except OSError:
        return None
    if body is None:
        return None
    match = _NUSPEC_ID.search(body.decode("utf-8", errors="replace"))
    return match.group(1) if match else None


def watch_to_api(watch: dict[str, Any]) -> dict[str, Any]:
    return {**watch, "package_url": package_url(watch["ecosystem"], watch["package"])}
