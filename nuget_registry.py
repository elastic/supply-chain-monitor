# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
nuget.org registry helpers for the monitor (standard library only).

NuGet has no cheap global "what changed" feed comparable to PyPI's changelog
serial, so continuous monitoring covers *selected* NuGet packages only:

* Poll mode: each cycle reads the flat-container version list of every
  selected package (``/v3-flatcontainer/{id}/index.json``, a few KB) and
  compares it with the versions already seen in SQLite. The first sighting
  of a package records a baseline and analyzes nothing.
* One-shot mode (``--once``): walks the recent pages of the NuGet catalog
  (``/v3/catalog0``) and picks package-details entries for selected packages.
"""

from __future__ import annotations

import calendar
import json
import logging
import re
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from package_diff import NUGET_FLAT_CONTAINER, normalize_nuget_version

if TYPE_CHECKING:
    from db import Database

log = logging.getLogger("monitor.nuget")

NUGET_CATALOG_INDEX = "https://api.nuget.org/v3/catalog0/index.json"
USER_AGENT = "supply-chain-monitor"

# Catalog entries for versions created more than this long before the window
# are metadata edits (listing, deprecation, ...) of old versions, not releases.
CATALOG_EDIT_SLACK_SECONDS = 86400

_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$",
)


def http_json(url: str, *, timeout: int = 30) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def parse_timestamp(value: str) -> float | None:
    """Parse an ISO-8601 UTC timestamp with any number of fractional digits to epoch seconds."""
    match = _TIMESTAMP.match(value.strip()) if isinstance(value, str) else None
    if not match:
        return None
    base, fraction, zone = match.groups()
    epoch = float(calendar.timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S")))
    if fraction:
        epoch += float(fraction)
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        epoch -= sign * (hours * 3600 + minutes * 60)
    return epoch


def version_key(version: str) -> tuple[Any, ...]:
    """Sort key implementing NuGet/SemVer 2.0 precedence.

    Up to four numeric parts, a pre-release sorts below its release, numeric
    pre-release identifiers sort below alphanumeric ones (compared
    case-insensitively), and build metadata is ignored.
    """
    core = version.strip().split("+", 1)[0]
    release, _, prerelease = core.partition("-")
    numbers: list[int] = []
    for part in release.split("."):
        numbers.append(int(part) if part.isdigit() else -1)
    while len(numbers) < 4:
        numbers.append(0)
    if not prerelease:
        return (tuple(numbers), 1, ())
    identifiers = tuple(
        (0, int(ident), "") if ident.isdigit() else (1, 0, ident.lower())
        for ident in prerelease.split(".")
    )
    return (tuple(numbers), 0, identifiers)


def get_versions(package: str) -> list[str]:
    """Return all versions of *package* (normalized, lower-case) from the flat container."""
    key = urllib.parse.quote(package.lower(), safe="")
    data = http_json(f"{NUGET_FLAT_CONTAINER}/{key}/index.json")
    return [str(v) for v in data.get("versions", [])]


def get_previous_version(package: str, new_version: str, versions: list[str] | None = None) -> str | None:
    """Return the version that precedes *new_version* in SemVer order, or None."""
    if versions is None:
        try:
            versions = get_versions(package)
        except OSError:
            log.warning("[nuget] Failed to fetch version list for %s", package)
            return None
    by_key = {normalize_nuget_version(v).lower(): v for v in versions}
    new_key = normalize_nuget_version(new_version).lower()
    by_key.setdefault(new_key, new_version)
    ordered = sorted(by_key, key=version_key)
    index = ordered.index(new_key)
    return by_key[ordered[index - 1]] if index > 0 else None


def detect_new_versions(
    db: Database,
    selected: dict[str, str],
    *,
    fetch_versions: Callable[[str], list[str]] = get_versions,
) -> tuple[list[tuple[str, str, list[str]]], list[str]]:
    """Compare registry version lists of *selected* ({key: name}) with known versions.

    Returns ``(releases, errors)`` where releases are ``(package, version,
    all_versions)`` sorted oldest-first per package. Packages seen for the
    first time get a baseline of their current versions and yield nothing.
    New versions are *not* marked known here; call
    ``db.add_known_versions`` once each one has been processed.
    """
    releases: list[tuple[str, str, list[str]]] = []
    errors: list[str] = []
    for key, name in sorted(selected.items()):
        try:
            versions = fetch_versions(name)
        except (OSError, ValueError) as e:
            log.warning("[nuget] Failed to fetch versions of %s: %s", name, e)
            errors.append(f"{name}: {type(e).__name__}: {e}")
            continue
        known = db.known_versions("nuget", key)
        if not known:
            db.add_known_versions("nuget", key, versions)
            log.info("[nuget] Baseline for %s: %d existing versions (none analyzed)", name, len(versions))
            continue
        new = sorted((v for v in versions if v not in known), key=version_key)
        releases.extend((name, v, versions) for v in new)
    return releases, errors


def catalog_releases(
    selected: dict[str, str],
    since_epoch: float,
    *,
    fetch: Callable[[str], Any] = http_json,
) -> list[tuple[str, str]]:
    """Return ``(package, version)`` of selected packages committed to the catalog since *since_epoch*.

    Downloads the catalog index (several MB) only when something is selected.
    """
    if not selected:
        return []
    index = fetch(NUGET_CATALOG_INDEX)
    pages = []
    for page in index.get("items", []):
        stamp = parse_timestamp(page.get("commitTimeStamp", ""))
        if stamp is not None and stamp >= since_epoch:
            pages.append((stamp, page["@id"]))
    pages.sort()

    found: dict[tuple[str, str], tuple[float, str]] = {}
    for _, page_url in pages:
        for item in fetch(page_url).get("items", []):
            if item.get("@type") != "nuget:PackageDetails":
                continue
            key = str(item.get("nuget:id", "")).lower()
            if key not in selected:
                continue
            stamp = parse_timestamp(item.get("commitTimeStamp", ""))
            if stamp is None or stamp < since_epoch:
                continue
            leaf = fetch(item["@id"])
            created = parse_timestamp(leaf.get("created", "")) if isinstance(leaf, dict) else None
            if created is not None and created < since_epoch - CATALOG_EDIT_SLACK_SECONDS:
                log.debug("[nuget] Ignoring catalog edit of old version %s %s", key, item.get("nuget:version"))
                continue
            version = normalize_nuget_version(str(item.get("nuget:version", ""))).lower()
            if version:
                found[(key, version)] = (stamp, selected[key])
    ordered = sorted(found.items(), key=lambda kv: kv[1][0])
    return [(name, version) for (_key, version), (_stamp, name) in ordered]
