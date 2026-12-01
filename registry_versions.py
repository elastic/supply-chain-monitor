"""Published versions and comparison choices for manually reviewing a watched package."""

from __future__ import annotations

import gzip
import json
import re
import threading
import time
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, TypedDict
from urllib.parse import quote, urlsplit

from nuget_registry import parse_timestamp, version_key
from package_diff import normalize_nuget_version
from watchlist import validate_name

REGISTRATION = "https://api.nuget.org/v3/registration5-gz-semver2/"
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,255}")
_CACHE_SECONDS = 60
_MAX_METADATA_BYTES = 32 * 1024 * 1024


class VersionChoice(TypedDict):
    version: str
    published: str | None
    previous_version: str | None


def _fetch(url: str) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "supply-chain-monitor"})
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.headers.get("Content-Encoding", "").lower() == "gzip":
            with gzip.GzipFile(fileobj=response) as decoded:
                body = decoded.read(_MAX_METADATA_BYTES + 1)
        else:
            body = response.read(_MAX_METADATA_BYTES + 1)
    if len(body) > _MAX_METADATA_BYTES:
        raise ValueError("Version metadata exceeds the size limit")
    data = json.loads(body)
    if not isinstance(data, dict):
        raise TypeError("Expected a registry metadata object")
    return data


def _stamp(value: Any) -> float | None:
    if not isinstance(value, str) or value.startswith("1900-01-01"):
        return None  # Unlisted NuGet packages can carry a sentinel date.
    return parse_timestamp(value)


def _nuget_versions(package: str, fetch: Callable[[str], dict[str, Any]]) -> dict[str, float | None]:
    base = REGISTRATION + quote(package.lower(), safe="") + "/"
    pages = fetch(base + "index.json")["items"]
    if len(pages) > 256:
        raise ValueError("Too many NuGet registration pages to preview safely")
    stamps: dict[str, float | None] = {}
    for page in pages:
        leaves = page.get("items")
        if leaves is None:
            page_url = page["@id"]
            if not isinstance(page_url, str) or not page_url.startswith(base) or urlsplit(page_url).query:
                raise ValueError("Unexpected NuGet registration page URL")
            leaves = fetch(page_url)["items"]
        for leaf in leaves:
            entry = leaf["catalogEntry"]
            if leaf.get("packageContent") and isinstance(entry["version"], str):
                version = normalize_nuget_version(entry["version"]).lower()
                stamps[version] = _stamp(entry.get("published"))
    return stamps


def _choices(ecosystem: str, package: str, fetch: Callable[[str], dict[str, Any]]) -> list[VersionChoice]:
    name = quote(validate_name(ecosystem, package), safe="")
    stamps: dict[str, float | None] = {}
    if ecosystem == "nuget":
        stamps = _nuget_versions(package, fetch)
    elif ecosystem == "pypi":
        for version, files in fetch(f"https://pypi.org/pypi/{name}/json")["releases"].items():
            artifacts = [f for f in files if f.get("url") and f.get("packagetype") in ("bdist_wheel", "sdist")]
            if artifacts:
                dates = [_stamp(f.get("upload_time_iso_8601")) for f in artifacts]
                stamps[version] = min((d for d in dates if d is not None), default=None)
    else:  # validate_name already checked that this is a supported ecosystem.
        data = fetch(f"https://registry.npmjs.org/{name}")
        dates = data["time"]
        for version, meta in data["versions"].items():
            if meta.get("dist", {}).get("tarball"):
                stamps[version] = _stamp(dates.get(version))

    if any(not _VERSION.fullmatch(v) for v in stamps):
        raise ValueError("Invalid version in registry metadata")
    dated = sorted((t, v) for v, t in stamps.items() if t is not None)
    by_date = [v for _, v in dated]
    comparison_order = sorted(stamps, key=lambda v: (version_key(v), v)) if ecosystem == "nuget" else by_date
    previous = dict(zip(comparison_order[1:], comparison_order))
    display_order = list(reversed(by_date)) + sorted(v for v, t in stamps.items() if t is None)
    choices: list[VersionChoice] = []
    for version in display_order:
        stamp = stamps[version]
        published = datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp is not None else None  # noqa: UP017 -- Python 3.9
        choices.append({"version": version, "published": published, "previous_version": previous.get(version)})
    return choices


_cache: dict[tuple[str, str], tuple[float, list[VersionChoice]]] = {}
_lock = threading.Lock()


def get_version_choices(ecosystem: str, package: str) -> list[VersionChoice]:
    """Return downloadable registry versions newest publication first; undated entries sort last."""
    key = ecosystem, package
    with _lock:
        cached = _cache.get(key)
        if cached and time.monotonic() - cached[0] < _CACHE_SECONDS:
            return cached[1]
    choices = _choices(ecosystem, package, _fetch)
    with _lock:
        if len(_cache) >= 32 and key not in _cache:
            del _cache[min(_cache, key=lambda k: _cache[k][0])]
        _cache[key] = time.monotonic(), choices
    return choices
