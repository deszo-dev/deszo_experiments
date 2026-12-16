"""Run entirely offline with Python 3.11+, standard library only."""

import sys
import unittest
from copy import deepcopy
from bundle import check_groups, project, qualify, validate_one, summary
from records import DIR, add, get, make_doc, sha, code, dump

MARKER = "CONTROL_TEST_ONLY"


def deny(event, args):
    if event.startswith(("socket.", "subprocess.")):
        raise PermissionError("offline")


def fixture():
    data = get(DIR / "example.json")
    src = dict(origin="fixture", attribution="WKA-01A", rights="test-only")
    version = dict(ref="example.json", sha256=sha((DIR / "example.json").read_bytes()))
    item = make_doc(
        src,
        version,
        "fixture/1",
        [
            ("heading", data["title"], dict(path="/h1")),
            ("paragraph", data["paragraph"], dict(path="/p")),
        ],
        "продавец",
        data["title"],
        "ооотестоваяфабрика",
        "dev",
        "B",
        ["test only"],
    )
    for row in data["questions"]:
        if "answer" in row:
            add(
                item,
                row["ask"],
                [0, 1],
                value=row["answer"],
                focus=row["answer"],
                modality=row["mode"],
            )
        else:
            add(
                item,
                row["ask"],
                [0, 1],
                reason=row["reason"],
                outcome="insufficient",
                missing="нет опоры",
            )
    public = project(item["doc"], [t for t, g in item["jobs"]])
    private = {k: item[k] for k in ("doc", "split", "family", "format")}
    private.update(
        gold=[g for _, g in item["jobs"]],
        review={"method": "fixture", "source_id": "demo"},
    )
    return deepcopy(public), private


class Audit(unittest.TestCase):
    def setUp(self):
        self.inp, self.ref = fixture()

    def reject(self):
        with self.assertRaises(ValueError):
            validate_one(self.inp, self.ref, MARKER)

    def test_replay(self):
        validate_one(self.inp, self.ref, MARKER)
        self.assertEqual(8, summary([self.ref])["dev"]["insufficient_new"])
        self.assertEqual(qualify(summary([self.ref]))["all"], "PILOT ONLY")
        self.assertEqual(qualify(summary([]))["all"], "BLOCKED")

    def test_version(self):
        self.inp["tasks"][0]["documents"][0]["version_id"] = "wrong"
        self.reject()

    def test_sha(self):
        self.inp["document"]["representation"]["sha256"] = "0" * 64
        self.reject()

    def test_utf8(self):
        self.ref["gold"][0]["evidence"][0]["range"][0] += 1
        self.reject()

    def test_shift_valid_boundary(self):
        self.ref["gold"][0]["evidence"][0]["range"][0] += 2
        self.reject()

    def test_missing_header(self):
        # Recalculate the representation ID to exercise context validation, independent of integrity.
        d = self.ref["doc"]
        d["blocks"][1].update(kind="cell", header="missing", row_header="b0", unit="b0")
        r = d["representation"]
        r["id"] = code(r["producer"] + r["sha256"] + sha(dump(d["blocks"])))
        for t in self.inp["tasks"]:
            t["documents"][0]["representation_id"] = r["id"]
        self.inp = project(d, self.inp["tasks"])
        with self.assertRaisesRegex(ValueError, "lost header"):
            validate_one(self.inp, self.ref, MARKER)

    def test_overlap(self):
        with self.assertRaisesRegex(ValueError, "group overlap"):
            check_groups([self.ref, dict(self.ref, split="closed")])

    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError, "source duplicate"):
            check_groups([self.ref, self.ref])

    def test_source_loss(self):
        self.inp["tasks"][0]["documents"].clear()
        self.reject()

    def test_label(self):
        self.inp["tasks"][0]["answer"] = "Т-12"
        self.reject()

    def test_canary(self):
        self.inp["tasks"][0]["subject"] = MARKER
        with self.assertRaisesRegex(ValueError, "answer marker"):
            validate_one(self.inp, self.ref, MARKER)

    def test_interpretation(self):
        self.ref["gold"][0]["assertion"]["value"] = "Т-99"
        self.reject()

    def test_false_negative(self):
        self.ref["gold"][1]["outcome"] = "refuted"
        self.reject()


if __name__ == "__main__":
    sys.addaudithook(deny)
    unittest.main()
