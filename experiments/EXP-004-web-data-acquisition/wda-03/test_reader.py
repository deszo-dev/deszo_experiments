"""Small regression tests for the offline open/score path, D split only."""

import copy
import unittest
from common import load
from handoff import normalize, reverse
from reader import context, locate, validate
from score import distance, iou, counts, score, passed


class TestReader(unittest.TestCase):
    def setUp(self):
        self.m = load("manifest.json")
        self.gold = load("gold/dev.json")
        self.r = load("results/0-html-lxml.json.gz")[1][1]["record"]

    def test_utf8_reverse(self):
        s = "Юг\xa0 \t А‑7  0"
        n = normalize(s)
        self.assertEqual(n["text"], "Юг А-7 0")
        for i in range(len(n["text"]) + 1):
            b = len(n["text"][:i].encode())
            original = s.encode()[: reverse(n, b)].decode()
            self.assertEqual(normalize(original)["text"], n["text"][:i])

    def test_iou_boundary(self):
        self.assertEqual(iou([0, 0, 10, 10], [0, 0, 10, 8]), 0.8)
        self.assertEqual(iou([0, 0, 10, 10], [10, 10, 11, 11]), 0)
        self.assertLess(iou([0, 0, 10, 10], [0, 0, 10, 7.99]), 0.8)

    def test_score(self):
        self.assertEqual(distance("Конус-9", "Конус-О"), 1)
        self.assertEqual(distance("", "Шт."), 3)
        self.assertEqual(distance("Стол", "Стул"), 1)
        self.assertEqual(counts([1, 1, 2], [1, 2, 3], lambda a, b: a == b), [2, 1, 1])
        self.assertFalse(passed(dict(n=16, ok=14, h_f1=1, l_f1=None, cer=0), "all"))
        self.assertTrue(
            passed(dict(n=16, ok=15, h_f1=0.95, l_f1=None, cer=0.05), "all")
        )
        self.assertFalse(
            passed(dict(n=16, ok=16, h_f1=0.95, l_f1=1, cer=0.011), "plain")
        )

    def test_zero_blank_and_repeated_quote(self):
        self.assertTrue(validate(self.m["D1-html"], self.r))
        last = context(self.r, 2, 2)
        self.assertEqual(
            [b["text"] for b in last if b["kind"] == "cell"][-2:], ["0", ""]
        )
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            locate(self.r, "Справка")
        self.assertEqual(score(self.r, self.gold["D1-html"])["ok"], 2)

    def test_geometry_or_context_lost(self):
        g = self.gold["D1-digital"]
        for prop, value in [
            ("page", 2),
            ("box", [0, 0, 1, 1]),
            ("headers", []),
            ("text", "0"),
        ]:
            doc = load("results/0-digital-plain.json.gz")[1][1]["record"]
            target = next(b for b in doc["blocks"] if b["kind"] == "cell")
            target[prop] = value
            self.assertEqual(score(doc, g)["ok"], 1, prop)
        copydoc = copy.deepcopy(self.r)
        next(b for b in copydoc["blocks"] if b["kind"] == "cell")["path"] += "/a[1]"
        self.assertEqual(score(copydoc, self.gold["D1-html"])["ok"], 1)

    def test_version_and_variant(self):
        data = load("checks/active.json.gz")
        first, changed, repeat, variant = [o["record"] for _, o in data["identity"]]
        self.assertEqual(first, repeat)
        self.assertEqual(first["document_id"], changed["document_id"])
        self.assertNotEqual(first["version_id"], changed["version_id"])
        self.assertEqual(first["version_id"], variant["version_id"])
        self.assertNotEqual(
            first["representation"]["id"], variant["representation"]["id"]
        )


if __name__ == "__main__":
    unittest.main()
