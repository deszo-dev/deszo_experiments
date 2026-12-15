import json
import unittest
from reproduce import case, fixtures, historical, trial, BASE, old
from locator import compare, sha, normal, index


def get(args):
    return compare(*args)["P1"]


def example():
    src, data, _ = next(fixtures())[1]
    rows = json.loads((BASE / "example.json").read_bytes())["answers"]
    return get((src, data, {r["key"]: r for r in rows}))


class Locator(unittest.TestCase):
    def check(self, args, reason="located"):
        r = get(args)
        self.assertEqual((r["reason"], r["reference_hit"]), (reason, reason == "located"))
        if r["bytes"]:
            start, end = r["bytes"]
            data, q = args[1], args[2]["P1"]["quote"]
            self.assertTrue(0 <= start < end <= len(data))
            data[:start].decode()
            data[end:].decode()
            raw = data[start:end]
            self.assertEqual(normal(raw.decode()), normal(q))
            self.assertEqual(sha(raw), r["fragment_sha256"])
            self.assertEqual(sha(q.encode()), r["quote_sha256"])
            self.assertEqual(raw == q.encode(), r["match"] == "exact")
            if r["match"] == "normalized":
                self.assertTrue(r["changes"])
        return r

    def test_baseline_and_snapshot(self):
        self.assertEqual(historical(), json.loads((BASE / "before.json").read_bytes()))
        self.assertEqual(trial(compare), json.loads((BASE / "after.json").read_bytes()))

    def test_regression(self):
        reasons = ["located", "located", "located", "not_in_unit", "outside_anchor", "ambiguous"]
        for (name, args), outcome, expected in zip(fixtures(), reasons, [[14, 48], [14, 49], [14, 46],
                                                                         None, [46, 85], None], strict=True):
            with self.subTest(name):
                self.assertEqual(self.check(args, outcome)["bytes"], expected)

    def test_example(self):
        self.assertEqual(example()["bytes"], [14, 48])
        self.assertTrue(example()["reference_hit"])

    def test_two_wraps_and_unicode(self):
        s = "металло- \t\r\n\tобра-\n ботка"
        r = self.check(case(s, s, "металлообработка", prefix="🏭 ё № ", suffix="!"))
        self.assertEqual([e["op"] for e in r["changes"]], ["join", "join"])
        self.assertNotEqual(r["quote_sha256"], r["fragment_sha256"])

    def test_old_normalization(self):
        for s in ["\t а  \t б ", "а- \nб", "де-\r\nло", "One two", "a-\tb", "ABC-12", ""]:
            self.assertEqual(index(s).text, old.normal(s))

    def test_context_edge_and_larger_quote(self):
        r = self.check(case("В цехе\t  работает станок", "цехе", "В цехе работает станок", suffix=" а"))
        self.assertEqual(r["bytes"][0], 14)
        self.assertEqual(r["bytes"][1], 14 + len("В цехе\t  работает станок".encode()))

    def test_empty(self):
        for q in ("", "  \t ", None):
            self.check(case("текст", "текст", q), "empty")

    def test_ambiguous(self):
        self.check(case("обра-\nботка и обработка", "обработка", "обработка"), "ambiguous")

    def test_bad_metadata(self):
        for key, value in (("page", 2), ("printed", "6"), ("url", "other"), ("status", "uncertain")):
            args = case("тест", "тест", "тест")
            args[2]["P1"][key] = value
            self.check(args, "wrong_" + key if key in ("page", "printed") else key)

    def test_version_and_hash(self):
        args = case("тест", "тест", "тест")
        self.check((args[0], args[1]+b"!", args[2]), "version")
        args[0]["anchors"]["P1"]["sha256"] = "0"*64
        self.check(args, "anchor_hash")

    def test_invalid_bounds(self):
        for xy in ([-1, 20], [14, 999], [15, 22]):
            args = case("тест", "тест", "тест")
            args[0]["anchors"]["P1"]["bytes"] = xy
            self.check(args, "bounds" if xy[0] != 15 else "invalid_reference_or_utf8")

    def test_cells(self):
        for sep in ("\f", "\x1f", " "):
            args = case("12" + sep + "мм", "12", "12 мм", prefix="")
            if sep == " ":
                args[0]["blocks"] = [dict(bytes=[0, 2]), dict(bytes=[3, 7])]
            self.check(args, "not_in_unit")

    def test_sensitive(self):
        self.check(case("M-42", "M-42", "M42"), "not_in_unit")
        self.check(case("М-\n42", "М-\n42", "М42"), "review_hyphen")
        self.check(case("10-\nмм", "10-\nмм", "10мм"), "review_hyphen")
        self.check(case("М-42", "М-42", "М-42"))

    def test_role(self):
        args = case("завод продаёт станок", "станок", "продаёт станок")
        args[0]["anchors"]["P1"]["role"] = "sells"
        args[2]["P1"]["role"] = "uses"
        self.check(args, "wrong_role")


if __name__ == "__main__":
    print(json.dumps(example(), ensure_ascii=False))
    unittest.main()
