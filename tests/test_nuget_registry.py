from __future__ import annotations

import time
import unittest

from nuget_registry import (
    NUGET_CATALOG_INDEX,
    catalog_releases,
    detect_new_versions,
    get_previous_version,
    parse_timestamp,
    version_key,
)
from tests.helpers import TempDatabaseTestCase


class VersionTests(unittest.TestCase):
    def test_semver_precedence(self):
        # Ordering example from the SemVer 2.0 spec, plus NuGet's 4-part versions.
        expected = [
            "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
            "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.0.1", "1.0.1", "1.10.0", "2.0.0",
        ]
        shuffled = list(reversed(expected))
        self.assertEqual(sorted(shuffled, key=version_key), expected)
        self.assertEqual(version_key("1.0.0+build.5"), version_key("1.0.0"))
        self.assertEqual(version_key("1.0.0-RC.1"), version_key("1.0.0-rc.1"))

    def test_previous_version(self):
        versions = ["1.0.0", "1.1.0-beta", "1.1.0", "2.0.0"]
        self.assertEqual(get_previous_version("x", "1.1.0", versions), "1.1.0-beta")
        self.assertEqual(get_previous_version("x", "1.1.0-beta", versions), "1.0.0")
        self.assertIsNone(get_previous_version("x", "1.0.0", versions))
        # The new version may be missing from a stale list or use a non-normalized form.
        self.assertEqual(get_previous_version("x", "3.0", versions), "2.0.0")
        self.assertEqual(get_previous_version("x", "2.0.0.0", versions), "1.1.0")

    def test_parse_timestamp(self):
        self.assertEqual(parse_timestamp("1970-01-01T00:00:10Z"), 10.0)
        self.assertAlmostEqual(parse_timestamp("1970-01-01T00:00:10.4725903Z"), 10.4725903)
        self.assertEqual(parse_timestamp("1970-01-01T01:00:00+01:00"), 0.0)
        self.assertEqual(parse_timestamp("1970-01-01T00:00:00"), 0.0)
        self.assertIsNone(parse_timestamp("yesterday"))
        self.assertIsNone(parse_timestamp(None))  # type: ignore[arg-type]


class DetectNewVersionsTests(TempDatabaseTestCase):
    def test_baseline_then_new_versions_oldest_first(self):
        registry = {"Serilog": ["1.0.0", "2.0.0"]}
        selected = {"serilog": "Serilog"}

        releases, errors = detect_new_versions(self.db, selected, fetch_versions=registry.__getitem__)
        self.assertEqual((releases, errors), ([], []))
        self.assertEqual(self.db.known_versions("nuget", "serilog"), {"1.0.0", "2.0.0"})

        registry["Serilog"] = ["1.0.0", "2.0.0", "2.1.0", "2.1.0-rc.1"]
        releases, _ = detect_new_versions(self.db, selected, fetch_versions=registry.__getitem__)
        self.assertEqual([(p, v) for p, v, _ in releases], [("Serilog", "2.1.0-rc.1"), ("Serilog", "2.1.0")])
        self.assertEqual(releases[0][2], registry["Serilog"])
        # Not marked known until the caller has processed them.
        self.assertEqual(len(self.db.known_versions("nuget", "serilog")), 2)

    def test_fetch_errors_are_reported_per_package(self):
        def fetch(name):
            if name == "Broken":
                raise OSError("timed out")
            return ["1.0.0"]

        with self.assertLogs("monitor.nuget", "WARNING"):
            releases, errors = detect_new_versions(self.db, {"broken": "Broken", "ok": "Ok"}, fetch_versions=fetch)
        self.assertEqual(releases, [])
        self.assertEqual(errors, ["Broken: OSError: timed out"])
        self.assertEqual(self.db.known_versions("nuget", "ok"), {"1.0.0"})


class CatalogTests(unittest.TestCase):
    SINCE = 1_000_000.0

    @staticmethod
    def ts(epoch: float) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%S.123Z", time.gmtime(epoch))

    def test_selected_releases_from_recent_pages(self):
        ts = self.ts
        since = self.SINCE
        data = {
            NUGET_CATALOG_INDEX: {"items": [
                {"@id": "old-page", "commitTimeStamp": ts(since - 100)},
                {"@id": "page-2", "commitTimeStamp": ts(since + 50)},
                {"@id": "page-1", "commitTimeStamp": ts(since + 20)},
            ]},
            # Items within a page are not sorted.
            "page-2": {"items": [
                {"@id": "leaf-c", "@type": "nuget:PackageDetails", "nuget:id": "Serilog",
                 "nuget:version": "4.1.0", "commitTimeStamp": ts(since + 40)},
                {"@id": "leaf-edit", "@type": "nuget:PackageDetails", "nuget:id": "Serilog",
                 "nuget:version": "1.0.0", "commitTimeStamp": ts(since + 45)},
                {"@id": "leaf-del", "@type": "nuget:PackageDelete", "nuget:id": "Serilog",
                 "nuget:version": "4.0.0", "commitTimeStamp": ts(since + 46)},
                {"@id": "leaf-other", "@type": "nuget:PackageDetails", "nuget:id": "Unwatched",
                 "nuget:version": "1.0.0", "commitTimeStamp": ts(since + 47)},
            ]},
            "page-1": {"items": [
                {"@id": "leaf-a", "@type": "nuget:PackageDetails", "nuget:id": "SERILOG",
                 "nuget:version": "4.0.1.0", "commitTimeStamp": ts(since + 10)},
                {"@id": "leaf-before", "@type": "nuget:PackageDetails", "nuget:id": "Serilog",
                 "nuget:version": "3.9.0", "commitTimeStamp": ts(since - 5)},
            ]},
            "leaf-a": {"created": ts(since + 10)},
            "leaf-c": {"created": ts(since + 40)},
            "leaf-edit": {"created": ts(since - 400 * 86400)},
        }
        fetched: list[str] = []

        def fetch(url):
            fetched.append(url)
            return data[url]

        releases = catalog_releases({"serilog": "Serilog"}, since, fetch=fetch)
        self.assertEqual(releases, [("Serilog", "4.0.1"), ("Serilog", "4.1.0")])
        self.assertNotIn("old-page", fetched)
        self.assertNotIn("leaf-other", fetched)

    def test_nothing_selected_skips_the_catalog(self):
        def fetch(url):
            raise AssertionError(f"unexpected fetch of {url}")

        self.assertEqual(catalog_releases({}, self.SINCE, fetch=fetch), [])
