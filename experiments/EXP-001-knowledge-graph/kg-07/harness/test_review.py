"""Exercise the review sidecar only against fictitious local inputs."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import review
from common import digest, save


class HumanReceipt(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.summary = {
            "end": "2026-12-15T02:00:00Z",
            "retention": "2027-01-14T01:00:00Z",
        }
        self.binding = dict(
            proposal="f" * 64, parent_manifest="e" * 64, sheet_sha256="d" * 64
        )
        self.enterContext(
            patch.object(
                review, "context", return_value=(self.summary, {}, self.binding)
            )
        )
        self.clock = self.enterContext(
            patch.object(review, "now", return_value="2026-12-16T00:00:00Z")
        )

    def checked(self):
        return review.checked_receipt(self.folder, self.summary, self.binding)

    def test_pending_does_not_create_a_decision(self):
        self.assertIsNone(self.checked())
        with self.assertRaisesRegex(ValueError, "no human decision"):
            review.check(self.folder, write=True)
        with self.assertRaisesRegex(ValueError, "explicit"):
            review.record(self.folder, "ACCEPTED")
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_append_only_and_no_admission(self):
        review.record(self.folder, "REJECT_INSUFFICIENT")
        before = self.checked()
        with self.assertRaises(FileExistsError):
            review.record(self.folder, "REQUEST_MORE")
        self.assertEqual(self.checked(), before)
        for decision in review.DECISIONS:
            row = review.receipt(self.binding, self.summary, decision, review.now())
            public = review.redacted(self.binding["parent_manifest"], row)
            self.assertNotIn("proposal", public)
            self.assertNotIn("sheet_sha256", public)
            self.assertEqual(public["admitted"], 0)
            self.assertFalse(public["retrospective_update"])
            self.assertIsNone(public["precision"])
            self.assertTrue(public["p1_revalidation_required"])

    def test_drift_with_recomputed_checksum(self):
        row = review.receipt(self.binding, self.summary, "REQUEST_MORE", review.now())
        del row["id"]
        for i, change in enumerate(
            [
                dict(admitted=True),
                dict(retrospective_update=True),
                dict(sheet_sha256="a" * 64),
                dict(proposal="b" * 64),
                dict(parent_manifest="c" * 64),
                dict(extra="do not publish"),
                dict(reviewer_role="agent"),
                dict(disposition="APPROVED"),
            ]
        ):
            folder = self.folder / str(i)
            body = row | change
            save(folder / "human-review.json", body | dict(id=digest(body)))
            with self.subTest(change=change), self.assertRaises(ValueError):
                review.checked_receipt(folder, self.summary, self.binding)

    def test_review_window(self):
        for when in ("2026-12-15T01:59:59Z", "2026-12-17T00:00:00Z"):
            with self.assertRaisesRegex(ValueError, "outside"):
                review.receipt(self.binding, self.summary, "REQUEST_MORE", when)
        self.clock.return_value = self.summary["retention"]
        with self.assertRaisesRegex(ValueError, "outside"):
            review.record(self.folder, "REQUEST_MORE")

    def test_redacted_supplement_binding(self):
        parent = dict(candidate_set="c" * 64, requirements="d" * 64)
        link = save(
            self.folder / "run.json", parent | dict(receipts={"queue": "q" * 64})
        )
        item = review.receipt(
            self.binding | dict(parent_manifest=link),
            self.summary,
            "REQUEST_MORE",
            review.now(),
        )
        public = review.redacted(link, item)
        manifest = parent | dict(
            status="REVIEW_RECORDED",
            inputs=dict(parent_manifest=link, queue="q" * 64),
            receipts=dict(owner_review=item["id"]),
            run="review-" + item["id"][:12],
        )
        review.check_public(self.folder, manifest, public)
        for changed in (
            dict(extra="private"),
            dict(precision=1),
            dict(admitted=1),
            dict(retrospective_update=True),
            dict(parent_manifest="a" * 64),
        ):
            with self.assertRaisesRegex(ValueError, "unbound"):
                review.check_public(self.folder, manifest, public | changed)
