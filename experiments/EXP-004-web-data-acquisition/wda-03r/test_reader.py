"""Independent examples supplementing controls.py and test_bridge.py."""

from copy import deepcopy
import unittest

from controls import address, A, C, O
from judge import assess
from local import encode, identity, load, name
from reader import context, fetch, query, respond
from reopen import audit


class RowTests(unittest.TestCase):
    def test_bad_json_and_limits(self):
        self.assertFalse(respond(O, b"[")["ok"])
        k = address(O, "O1-html", "lxml")
        for req, reason in (
            (dict(op="list", table=1, limit=-1), "row_limit"),
            (dict(op="row", byte_limit=5, address=k + "#row-1-2"), "byte_limit"),
            (dict(op="unknown"), "operation"),
        ):
            result = respond(O, encode({"address": k, **req}))
            self.assertEqual(result["error"], reason)
            self.assertEqual(result["cost"]["result_bytes"], 0)

    def test_unavailable_and_minimum(self):
        doc = address(A, "dom", "rust")
        self.assertFalse(
            query(
                A, dict(op="list", table=1, address=doc, minimum="representation_only")
            )["rows"]
        )
        with self.assertRaisesRegex(ValueError, "not_available"):
            query(A, dict(op="tables", address=doc + "x"))

    def test_all_note_bindings(self):
        labels = load("closed/gold.json")
        for kind, engine in (
            ("html", "lxml"),
            ("html", "rust"),
            ("digital", "plain"),
            ("scan", "all"),
            ("mixed", "select"),
        ):
            doc = "C02-" + kind
            key = address(C, doc, engine)
            r, _, _ = fetch(C, key)
            g = labels[doc]
            for t, y in g["rows"]:
                view = query(C, dict(op="row", address=key + f"#row-{t}-{y}"))
                self.assertIsNone(assess(g, t, y, view))
                audit(g, r, view)
                other = deepcopy(r)
                neighbour = next(
                    b
                    for b in other["blocks"]
                    if b.get("pos") == [t, 3 if y == 2 else 2, 1]
                )
                neighbour["text"] = "changed neighbour"
                self.assertEqual(context(r, t, y), context(other, t, y))
                if y == 2:
                    cell = next(b for b in view["blocks"] if b.get("notes"))
                    cell["notes"].clear()
                    alt = deepcopy(r)
                    alt["blocks"][int(cell["id"][1:]) - 1] = cell
                    alt["representation"]["id"] = identity(alt)
                    view["address"] = name(alt) + f"#row-{t}-{y}"
                    self.assertEqual(assess(g, t, y, view), "notes_relation")
                    with self.assertRaisesRegex(ValueError, "reopen_notes"):
                        audit(g, alt, view)

    def test_every_position_empty_and_zero(self):
        for kind, engine in (("html", "lxml"), ("digital", "plain")):
            key = address(C, "C01-" + kind, engine)
            row = query(C, dict(op="row", address=key + "#row-1-4"))
            labels = {tuple(x["pos"]): x for x in row["blocks"]}
            blank, zero = labels[1, 4, 2], labels[1, 4, 3]
            self.assertEqual(blank["range"][0], blank["range"][1])
            self.assertEqual(zero["text"], "0")
            self.assertEqual(zero["range"][1] - zero["range"][0], 1)

    def test_ambiguous_text_requires_an_address(self):
        for kind, engine in (
            ("html", "rust"),
            ("digital", "plain"),
            ("mixed", "select"),
            ("scan", "all"),
        ):
            k = address(C, "C01-" + kind, engine)
            r, _, _ = fetch(C, k)
            same = [x for x in r["blocks"] if x["text"] == "Справка"]
            self.assertEqual(len(same), 2)
            self.assertNotEqual(same[0]["id"], same[1]["id"])
            with self.assertRaisesRegex(ValueError, "missing_block"):
                query(C, dict(op="block", address=k + "#Справка"))
            for b in same:
                self.assertEqual(
                    query(C, dict(op="block", address=k + "#" + b["id"]))["block"], b
                )

    def test_equal_digits_swapped(self):
        k = address(C, "C01-html", "rust")
        view = query(C, dict(op="row", address=k + "#row-1-3"))
        a, b = [x for x in view["blocks"] if x["text"] == "11"]
        self.assertNotEqual(a["headers"], b["headers"])
        a["headers"], b["headers"] = b["headers"], a["headers"]
        self.assertEqual(
            assess(load("closed/gold.json")["C01-html"], 1, 3, view), "headers_relation"
        )

    def test_missing_repeated_cell(self):
        k = address(C, "C08-digital", "plain")
        labels = load("closed/gold.json")["C08-digital"]
        view = query(C, dict(op="row", address=k + "#row-2-3"))
        self.assertIsNone(assess(labels, 2, 3, view))
        view["blocks"] = [b for b in view["blocks"] if b["pos"] != [2, 2, 2]]
        self.assertEqual(assess(labels, 2, 3, view), "incomplete_context")


if __name__ == "__main__":
    unittest.main()
