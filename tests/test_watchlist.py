from __future__ import annotations

import json
import os
import sqlite3
import unittest
from unittest import mock

import watchlist
from tests.helpers import TempDatabaseTestCase
from watchlist import (
    Watchlist,
    WatchlistFileSync,
    load_file,
    normalize,
    package_url,
    validate_name,
)


class NameTests(unittest.TestCase):
    def test_normalize_per_ecosystem(self):
        self.assertEqual(normalize("pypi", " Foo_Bar.baz--qux "), "foo-bar-baz-qux")
        self.assertEqual(normalize("npm", "@Types/Node"), "@types/node")
        self.assertEqual(normalize("nuget", "Newtonsoft.Json"), "newtonsoft.json")

    def test_validate_accepts_real_names(self):
        for eco, name in [
            ("pypi", "zope.interface"), ("pypi", "a"), ("npm", "@types/node"),
            ("npm", "lodash.merge"), ("nuget", "Microsoft.Extensions.Logging"), ("nuget", "Serilog-Sinks_1"),
        ]:
            self.assertEqual(validate_name(eco, f"  {name} "), name)

    def test_validate_rejects_invalid_names(self):
        for eco, name in [
            ("pypi", "../etc"), ("pypi", "-lead"), ("pypi", "a b"), ("pypi", ""),
            ("npm", "@scope/"), ("npm", "a/b"), ("nuget", "Foo..Bar"), ("nuget", "<img>"),
            ("nuget", "x" * 101),
        ]:
            with self.subTest(eco=eco, name=name), self.assertRaises(ValueError):
                validate_name(eco, name)
        with self.assertRaises(TypeError):
            validate_name("pypi", 42)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            validate_name("maven", "x")

    def test_package_url_quotes_untrusted_names(self):
        url = package_url("npm", "<img src=x>", "1.0")
        self.assertTrue(url.startswith("https://www.npmjs.com/package/"))
        self.assertNotIn("<", url)
        self.assertEqual(package_url("npm", "@types/node"), "https://www.npmjs.com/package/@types/node")
        self.assertEqual(package_url("nuget", "Serilog", "4.0.1"), "https://www.nuget.org/packages/Serilog/4.0.1")
        self.assertEqual(package_url("pypi", "requests"), "https://pypi.org/project/requests/")


class FileTests(TempDatabaseTestCase):
    def write(self, data) -> None:
        self.path.write_text(json.dumps(data), encoding="utf-8")

    def setUp(self) -> None:
        super().setUp()
        self.path = self.tmp / "watchlist.json"

    def test_load_file_validation(self):
        self.assertEqual(load_file(self.path), {})
        self.write({"pypi": ["requests"], "nuget": ["Serilog"]})
        self.assertEqual(load_file(self.path), {"pypi": ["requests"], "nuget": ["Serilog"]})
        for bad, error in [
            ([], TypeError), ({"maven": []}, ValueError), ({"pypi": "requests"}, TypeError),
            ({"pypi": ["bad name"]}, ValueError),
        ]:
            self.write(bad)
            with self.subTest(bad=bad), self.assertRaises(error):
                load_file(self.path)

    def test_maybe_sync_follows_file_changes_and_ignores_broken_files(self):
        self.write({"pypi": ["Requests"]})
        sync = WatchlistFileSync(self.db, self.path)
        self.assertEqual(sync.maybe_sync(), {"added": 1, "updated": 0, "removed": 0})
        self.assertIsNone(sync.maybe_sync())  # unchanged mtime -> no work

        self.write({"nuget": ["Serilog"]})
        os.utime(self.path, (1, 1))
        sync.maybe_sync()
        self.assertEqual(self.db.selected_packages("pypi"), {})
        self.assertEqual(self.db.selected_packages("nuget"), {"serilog": "Serilog"})

        self.path.write_text("{broken", encoding="utf-8")
        os.utime(self.path, (2, 2))
        with self.assertLogs("monitor.watchlist", "ERROR"):
            self.assertIsNone(sync.maybe_sync())
        self.assertEqual(self.db.selected_packages("nuget"), {"serilog": "Serilog"})


class WatchlistTests(TempDatabaseTestCase):
    def test_lookup_merges_top_and_selected_and_refreshes(self):
        wl = Watchlist("pypi", {"Typing_Extensions": 3, "requests": 5}, self.db)
        self.assertEqual(wl.lookup("typing-extensions"), (3, False))
        self.assertIsNone(wl.lookup("internal-lib"))

        self.db.add_watch("pypi", "internal_lib", "internal-lib", source="ui")
        self.db.add_watch("pypi", "requests", "requests", source="ui")
        self.assertNotIn("internal-lib", wl)
        wl.refresh()
        self.assertEqual(wl.lookup("Internal.Lib"), (None, True))
        self.assertEqual(wl.lookup("requests"), (5, True))
        self.assertEqual(len(wl), 3)
        self.assertIn("3 unique", wl.describe())

    def test_refresh_keeps_previous_selection_on_db_error(self):
        self.db.add_watch("npm", "x", "x", source="ui")
        wl = Watchlist("npm", {}, self.db)
        with mock.patch.object(self.db, "selected_packages", side_effect=sqlite3.OperationalError("locked")), \
                self.assertLogs("monitor.watchlist", "ERROR"):
            wl.refresh()
        self.assertIn("x", wl)


class RegistryLookupTests(unittest.TestCase):
    def test_canonical_names(self):
        responses = {
            "https://pypi.org/pypi/typing_extensions/json": json.dumps({"info": {"name": "typing_extensions"}}).encode(),
            "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json": b'{"versions": ["12.0.1", "13.0.3"]}',
            "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec":
                b'<?xml version="1.0"?><package xmlns="x"><metadata><id>Newtonsoft.Json</id></metadata></package>',
        }

        def fake_fetch(url, **_kwargs):
            return responses.get(url)

        with mock.patch.object(watchlist, "_fetch", side_effect=fake_fetch):
            self.assertEqual(watchlist.registry_lookup("pypi", "typing_extensions"), "typing_extensions")
            self.assertEqual(watchlist.registry_lookup("nuget", "NEWTONSOFT.JSON"), "Newtonsoft.Json")
            self.assertIsNone(watchlist.registry_lookup("nuget", "does-not-exist"))
            self.assertIsNone(watchlist.registry_lookup("npm", "does-not-exist"))
