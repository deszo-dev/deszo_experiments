"""Rehash hostile answers: checksums alone must never establish semantic validity."""

from pathlib import Path
from copy import deepcopy
from tempfile import TemporaryDirectory
from unittest import TestCase
import json
from fixtures.generate import encode, sha, ROOT
from harness import kg05b_data, kg05_review as audit


class ProofTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.gold, _, cls.proofs = kg05b_data.prepare(10000, True)
        cls.answers = json.loads(
            (ROOT / "runs/exp001-kg05b-2d5289b9fc47/answers.json").read_bytes()
        )
        audit.verify_answers(b"", cls.gold, cls.answers, cls.proofs)

    def reject(self, status, mutation, dispatch=None):
        v = deepcopy(
            next(
                a
                for a in self.answers.values()
                if a["status"] == status and (not dispatch or a["dispatch"] == dispatch)
            )
        )
        mutation(v)
        v["id"] = sha(encode({k: x for k, x in v.items() if k != "id"}))
        with self.assertRaises(ValueError):
            audit.verify_answers(b"", self.gold, {v["requirement"]: v}, self.proofs)

    def test_conflict_must_have_a_real_denial(self):
        self.reject("CONFLICT", lambda a: a["proof"].__setitem__(1, a["proof"][0]))

    def test_false_suppression(self):
        self.reject(
            "MISSING",
            lambda a: a.update(need_search=False, parts=[], dispatch="NONE"),
            "SEND_A",
        )

    def test_rules_and_policy(self):
        self.reject("SATISFIED", lambda a: a.update(rules=[], policy="P0"))
        self.reject("SATISFIED", lambda a: a.update(rules=[]))

    def test_stale_and_fake_attempt(self):
        self.reject("STALE", lambda a: a["gap"].update(reason="NO_MATCH"))
        self.reject(
            "MISSING", lambda a: a["parts"][0].update(attempt="wrong"), "HOLD_A"
        )
        self.reject("STALE", lambda a: a.update(reason="NO_MATCH"))

    def test_semantic_object_and_polarity_even_if_link_digest_matches(self):
        v = deepcopy(
            next(a for a in self.answers.values() if a["status"] == "CONFLICT")
        )
        w = v["proof"][1]
        w.update(polarity="positive", quantifier="exact")
        index = dict(self.proofs)
        index[w["observation"]] = (v["subject"], sha(encode(w)))
        v["id"] = sha(encode({k: x for k, x in v.items() if k != "id"}))
        with self.assertRaisesRegex(ValueError, "polarity"):
            audit.verify_answers(b"", self.gold, {v["requirement"]: v}, index)


class PortableChecksums(TestCase):
    def test_order_changed_contents_and_duplicates(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            for name in ("answers.json", "B1-TB.jsonl"):
                (p / name).write_bytes(b"x")
            lines = audit.checksums(p).splitlines(keepends=True)
            self.assertTrue(lines[0].endswith("B1-TB.jsonl\n"))
            f = p / "SHA256SUMS"
            for order in [lines, lines[::-1]]:
                f.write_text("".join(order), encoding="ascii")
                audit.validate_checksums(p)
            for bad in (
                lines + [lines[1]],
                lines[:-1],
                lines + [lines[0].replace("B1-TB.jsonl", "extra")],
            ):
                f.write_text("".join(bad), encoding="ascii")
                with self.assertRaises(ValueError):
                    audit.validate_checksums(p)
            f.write_text("".join(lines), encoding="ascii")
            (p / "answers.json").write_bytes(b"y")
            with self.assertRaises(ValueError):
                audit.validate_checksums(p)
