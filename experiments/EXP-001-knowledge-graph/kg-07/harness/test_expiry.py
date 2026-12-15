"""Retention tests are confined to fresh temporary directories."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import capture
import common


class Expiry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        private = self.root / "runs/local/kg-07"
        self.enterContext(patch.object(common, "ROOT", self.root))
        self.enterContext(patch.object(capture, "PRIVATE", private))
        self.enterContext(
            patch.object(
                common, "git", side_effect=lambda cmd, sep, *args: "\n".join(args)
            )
        )
        self.name = "live-1234567890ab"
        self.folder = private / self.name
        self.pair = private / "paired-1234567890ab"
        self.deadline = "2027-01-14T02:00:00Z"
        self.clock = self.enterContext(
            patch.object(capture, "now", return_value=self.deadline)
        )
        common.save(
            self.folder / "opened.json",
            dict(started="2026-12-15T02:00:00Z", retain_until=self.deadline),
        )
        common.save(self.folder / "human-review.json", {})
        common.save(self.pair / "plan.json", dict(live=self.name))
        common.save(self.pair / "episode-manifests.jsonl", {})
        self.other = private / "paired-111111111111" / "plan.json"
        common.save(self.other, dict(live="live-111111111111"))
        self.nonweb = private / "control-1234567890ab" / "trial.out"
        common.save(self.nonweb, {})

    def test_preview_and_deadline(self):
        self.clock.return_value = "2027-01-14T01:59:59Z"
        preview = capture.expiry_preview(self.name)
        self.assertEqual(
            (preview["files"], preview["directories"], preview["due"]), (4, 2, False)
        )
        with self.assertRaisesRegex(ValueError, "not elapsed"):
            capture.purge(self.name)
        self.assertTrue((self.pair / "episode-manifests.jsonl").exists())
        self.clock.return_value = self.deadline
        self.assertEqual(capture.purge(self.name), dict(expired_files=4, directories=2))
        self.assertFalse(self.folder.exists() or self.pair.exists())
        self.assertTrue(self.other.exists() and self.nonweb.exists())

    def test_no_partial_delete_on_unexpected_entry(self):
        common.save(self.folder / "user-notes.txt", {})
        with self.assertRaisesRegex(ValueError, "unexpected"):
            capture.purge(self.name)
        self.assertTrue(
            (self.pair / "plan.json").exists()
            and (self.folder / "opened.json").exists()
        )

    def test_scope_and_ignore(self):
        for name in ("../" + self.name, self.pair.name, "archive-1234567890ab"):
            with self.assertRaisesRegex(ValueError, "invalid run"):
                capture.expiry_preview(name)
        with patch.object(common, "git", return_value=""), self.assertRaisesRegex(
            ValueError, "unignored"
        ):
            capture.purge(self.name)
        self.assertTrue(self.pair.exists() and self.folder.exists())

    def test_reject_shifted_expiry(self):
        (self.folder / "opened.json").write_bytes(
            common.encode(
                dict(
                    started="2026-12-15T02:00:00Z", retain_until="2027-01-14T01:59:59Z"
                )
            )
        )
        with self.assertRaisesRegex(ValueError, "retention drift"):
            capture.purge(self.name)
        self.assertTrue(self.pair.exists() and self.folder.exists())
