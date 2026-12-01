from __future__ import annotations

import gzip
import io
import unittest
from unittest import mock

from registry_versions import _choices, _fetch


class VersionChoiceTests(unittest.TestCase):
    def test_pypi_uses_first_downloadable_upload_not_last_wheel_or_largest_version(self):
        def artifact(date):
            return {"upload_time_iso_8601": date, "url": "https://example.test/x", "packagetype": "bdist_wheel"}

        data = {"releases": {"2.0": [artifact("2020-03-01T10:00:00Z"), artifact("2020-01-01T10:00:00Z")],
                             "1.5rc1": [artifact("2020-02-01T10:00:00Z")], "4": [],
                             "3": [artifact(None)]}}
        items = _choices("pypi", "test", lambda _: data)
        self.assertEqual([(i["version"], i["previous_version"]) for i in items],
                         [("1.5rc1", "2.0"), ("2.0", None), ("3", None)])
        self.assertIsNone(items[-1]["published"])

    def test_npm_uses_publication_not_latest_tag_and_requires_tarball(self):
        data = {"dist-tags": {"latest": "3.0.0"}, "time": {
            "3.0.0": "2021-01-01T00:00:00Z", "2.1.0": "2022-01-01T00:00:00Z", "4.0.0": "2024-01-01T00:00:00Z",
        }, "versions": {"3.0.0": {"dist": {"tarball": "a"}}, "2.1.0": {"dist": {"tarball": "b"}}, "4.0.0": {}}}

        def fetch(url):
            self.assertTrue(url.endswith("%40scope%2Fpkg"))
            return data

        items = _choices("npm", "@scope/pkg", fetch)
        self.assertEqual([(i["version"], i["previous_version"]) for i in items], [("2.1.0", "3.0.0"), ("3.0.0", None)])

    def test_nuget_follows_registration_pages_and_compares_by_precedence(self):
        def leaf(version, date):
            return {"catalogEntry": {"version": version, "published": date}, "packageContent": "https://example.test"}

        def fetch(url):
            if url.endswith("/index.json"):
                return {"items": [{"@id": url.replace("/index.json", "/page/1/5.json")}]}
            return {"items": [leaf("1.0.0", "1900-01-01T00:00:00Z"), leaf("5.0.0", "2020-04-04T00:00:00Z"),
                              leaf("2.0.0-beta", "2020-05-01T00:00:00Z")]}

        items = _choices("nuget", "Test", fetch)
        self.assertEqual([(i["version"], i["previous_version"]) for i in items],
                         [("2.0.0-beta", "1.0.0"), ("5.0.0", "2.0.0-beta"), ("1.0.0", None)])
        self.assertIsNone(items[-1]["published"])

    def test_reads_gzip_registration_metadata_and_limits_decoded_bytes(self):
        def response(*_args, **_kwargs):
            stream = io.BytesIO(gzip.compress(b'{"items": []}'))
            stream.headers = {"Content-Encoding": "gzip"}
            return stream

        with mock.patch("registry_versions.urllib.request.urlopen", side_effect=response):
            self.assertEqual(_fetch("https://example.test/"), {"items": []})
            with mock.patch("registry_versions._MAX_METADATA_BYTES", 4), self.assertRaisesRegex(ValueError, "size limit"):
                _fetch("https://example.test/")
