"""Offline publication contract tests. No registry or GitHub writes."""
import json
import unittest
from unittest.mock import patch

import promote as p


class PublicationTests(unittest.TestCase):
    def test_only_explicit_manifest_absence_authorizes_push(self):
        missing = json.dumps({"errors": [{"code": "MANIFEST_UNKNOWN"}]})
        p.require_absent_response(404, missing)
        for status, body in [(200, missing), (403, missing), (404, "{}"),
                             (404, '{"errors":[{"code":"DENIED"}]}')]:
            with self.assertRaises(p.Blocked):
                p.require_absent_response(status, body)

    def test_source_available_before_runtime(self):
        def time(n):
            return f"2026-01-01T00:00:0{n}Z"

        sha = "a" * 64
        src = p.PREFIX + "-source.zip"
        details = dict(RELEASE_ID=7, SOURCE_RECEIPT_AT=time(4),
                       SOURCE_RELEASE_PUBLISHED_AT=time(3),
                       SOURCE_ASSETS={src: (1, 123, sha)},
                       SOURCE_ASSET_TIMES={src: (time(1), time(2))},
                       RUNTIME_ASSET_ID=2, RUNTIME_SHA=sha, RUNTIME_SIZE=123,
                       RUNTIME_CREATED_AT=time(5), RUNTIME_UPDATED_AT=time(6))
        assets = [dict(name=name, id=i, size=123, digest="sha256:" + sha,
                       state="uploaded", browser_download_url=p.DL + name,
                       created_at=time(start), updated_at=time(start + 1))
                  for i, name, start in [(1, src, 1), (2, p.RUNTIME, 5)]]
        r = dict(id=7, tag_name=p.TAG, name="Vocational-school " + p.TAG, draft=False,
                 prerelease=True, published_at=time(3), assets=assets)
        with patch.multiple(p, create=True, **details):
            self.assertEqual(set(p.validate_release(r)), {src, p.RUNTIME})
            for changed in (dict(prerelease=False), dict(tag_name="v0.0.0"),
                            dict(assets=assets[:1]), dict(assets=assets + assets[:1])):
                self.assertRaises(p.Blocked, p.validate_release, r | changed)
            for when in (time(2), time(3), time(5), time(6)):
                with patch.object(p, "SOURCE_RECEIPT_AT", when):
                    self.assertRaises(p.Blocked, p.validate_release, r)
            assets[0]["digest"] = "sha256:" + "0" * 64
            self.assertRaises(p.Blocked, p.validate_release, r)


if __name__ == "__main__":
    unittest.main()
