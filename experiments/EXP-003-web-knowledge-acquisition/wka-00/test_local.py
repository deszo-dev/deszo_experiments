import unittest
from common import ROOT, sha, read, prompt
from checks import verify_local, journal, replay, compare, answer, normal


class Controls(unittest.TestCase):
    def setUp(self):
        self.data = (ROOT / "L.txt").read_bytes()
        q = "эксплуатирует станок М-42".encode()
        start = self.data.index(q)
        self.truth = dict(bytes=[start, start + len(q)], version=sha(self.data),
                          sha256=sha(q), quote=q.decode(), role="uses")
        self.log = [{"phase": "start"}, {"phase": "begin", "id": "w"},
                    {"phase": "end", "id": "w"}, {"phase": "completed"}]

    def check(self, result, **change):
        self.assertEqual(verify_local(self.data, {**self.truth, **change}, self.log, self.truth), result)

    def test_good(self):
        self.check("ok")

    def test_changed_quote(self):
        self.check("quote", quote="эксплуатирует станок М-17")

    def test_wrong_offset(self):
        self.check("locator", bytes=[0, 2])

    def test_hash(self):
        self.check("hash", sha256="0" * 64)

    def test_version_even_if_quote_survives(self):
        self.data += b"!"
        self.check("version", version=sha(self.data))

    def test_role_despite_verbatim_sale(self):
        q = "продаёт станок М-17".encode()
        a = self.data.index(q)
        self.truth.update(bytes=[a, a + len(q)], quote=q.decode(), sha256=sha(q), role="sells")
        self.check("role", role="uses")

    def test_interrupted(self):
        self.log.pop()
        self.check("log")

    def test_missing_web_end(self):
        del self.log[2]
        self.check("log")

    def test_query_and_answer_are_not_evidence(self):
        self.log[2]["web"] = dict(query="example", action=dict(pattern="example"))
        rows = {"H1": dict(status="supported", quote="example")}
        self.assertEqual(replay(self.log, rows)["answers"]["H1"]["hits"], [])
        self.log[2]["web"]["results"] = [{"text": "example"}]
        self.assertEqual(replay(self.log, rows)["answers"]["H1"]["status"], "review_origin_version_context")

    def test_duplicate_start(self):
        self.assertFalse(journal(self.log[:2] + self.log[1:]))

    def test_split_whitespace(self):
        self.assertEqual(normal("све-\nдения \n о\tстанке"), "сведения о станке")
        self.assertNotEqual(normal("М-42"), "М42")

    def test_schema_and_missing_rows(self):
        with self.assertRaises(ValueError):
            answer('{"answers":[]}', "H")
        with self.assertRaises(ValueError):
            answer('{"answers":[],"answers":[]}', "N")

    def test_prompt_parity(self):
        m = {r["id"]: prompt(r["task"]) for r in read(ROOT / "matrix.json")}
        for group in [["T3", "T6H", "T7", "T6SH"], ["T4", "T6P", "T6SP"], ["T1", "T2i", "T2l", "T2c"]]:
            self.assertEqual(len(set(m[k] for k in group)), 1)
        self.assertNotIn("https://", m["T1"])

    def test_reference_does_not_mask_locator_error(self):
        data = b"an\nexample"
        src = dict(text_sha256=sha(data), url="https://example.invalid",
                   anchors={"P1": dict(bytes=[0, len(data)], context=[0, len(data)], sha256=sha(data),
                                       part="2", printed="1")})
        a = {"P1": dict(status="supported", quote="an example", page=1, url=src["url"])}
        result = compare(src, data, a)["P1"]
        self.assertEqual(result["match"], "normalized")
        self.assertFalse(result["reference_hit"])


if __name__ == "__main__":
    unittest.main()
