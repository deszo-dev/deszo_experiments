"""Public synthetic regressions. No private files or extra dependencies."""

import json
from pathlib import Path
import random
import tempfile
import unittest
from attacks import VIEWS, projection
from dispatch import conflicts, material, partition, verify, verify_calls
from metrics import check_doc, classify
from prepare import HERE, authored, control, dump, get, make_doc, opaque, sha
from reader import validate
from regression import fixture, attack, v2_pairs
from release import create, validate as audit
from review import compare
from select_text import select


def demo():
    return get(HERE / "example.json")


def sample():
    ex = demo()
    d = make_doc(
        dict(origin="fixture"),
        dict(sha256="0" * 64),
        "demo",
        [(b["kind"], b["text"], {}) for b in ex["blocks"]],
        "организация публикации",
        ex["subject"],
        "учебная",
        "dev",
        "I",
        [],
    )
    d.update(id=ex["version"], series="I")
    for i, t in enumerate(ex["tasks"]):
        j = authored(
            d,
            [i + 1],
            t["requirement"],
            "insufficient" if i else "supported",
            "Вакансия не устанавливает эксплуатацию" if i else "три",
            "actual",
            "demo",
        )
        j["id"] = t["id"]
        d["jobs"].append(j)
    return d


def calls():
    d = sample()
    return material(d, d["jobs"], demo()["blocks"], b"presentation", b"canary")


class Regression(unittest.TestCase):
    def test_original_and_bad_rebuild(self):
        for pairs in [fixture(), v2_pairs(True)]:
            self.assertEqual(
                attack(list(pairs)),
                dict(
                    parent=[100, 0, 100], hypothesis=[0, 0, 100], both=[100, 100, 100]
                ),
            )

    def test_v2(self):
        pairs = list(v2_pairs())
        self.assertEqual(
            attack(pairs),
            dict(parent=[50, 0, 100], hypothesis=[0, 0, 100], both=[50, 23, 100]),
        )
        for p, q, y, x in pairs:
            generated = float(q["requirement"].split(" равен ")[1].split()[0])
            self.assertEqual(generated == float(x), y == "supported")
            self.assertNotEqual(abs(generated - float(x)), 1)

    def test_duplicate_cell(self):
        doc = make_doc(
            {"origin": "table"},
            {"sha256": "0" * 64},
            "fixture",
            [("cell", "1", {})] * 14,
            "r",
            "s",
            "f",
            "dev",
            "F",
            [],
        )
        with self.assertRaisesRegex(ValueError, "ambiguity"):
            control(
                doc,
                dict(evidence=[{"block": "b6"}], assertion={"value": "1"}),
                "refuted",
                "row",
                random.Random(0),
            )

    def test_opaque_and_independent(self):
        self.assertNotEqual(opaque(b"id", "x"), opaque(b"order", "x"))
        self.assertEqual(opaque(b"id", "x"), opaque(b"id", "x"))

    def test_never_joint(self):
        a, b = sample()["jobs"]
        b.update(parent=a["id"], series="K")
        self.assertEqual(len(partition([a, b])[0]), 2)
        with self.assertRaisesRegex(ValueError, "incompatible"):
            material(sample(), [a, b], demo()["blocks"], b"x", b"marker")

    def test_shared_values(self):
        a, b = sample()["jobs"]
        b["requirement"] = "Используют ли три линии?"
        self.assertEqual(conflicts(a, b), "answer in requirement")
        b["requirement"] = "Используют ли линии?"
        b["evidence"] = a["evidence"]
        self.assertEqual(conflicts(a, b), "shared passage")

    def test_vacancy(self):
        d = sample()
        check_doc(d)
        j = d["jobs"][1]
        self.assertEqual(classify(d, j, {0, 1}), (False, None))
        self.assertIn("presence", compare(j, dict(outcome="supported", refs=[0, 2])))

    def test_semantic_errors(self):
        j = sample()["jobs"][0]
        v = dict(
            subject_ok=False,
            role_ok=False,
            relation_ok=False,
            scope_ok=False,
            polarity="negative",
            unit="кг",
            time="2026",
            value="четыре",
            modality="plan",
            outcome="supported",
            refs=[0, 1],
        )
        self.assertEqual(
            set(compare(j, v)),
            set(
                "subject role relation scope polarity unit time value modality".split()
            ),
        )

    def test_facts_do_not_imply_current_use(self):
        for text, question in [
            ("В каталоге есть насос.", "Применяет ли продавец насос?"),
            ("Внедрение запланировано.", "Принята ли система в эксплуатацию?"),
            ("В 2018 году цех работал.", "Работает ли он сейчас?"),
            ("Группа выпустила три изделия.", "Каков выпуск одного юрлица?"),
        ]:
            d = make_doc(
                {"origin": "demo"},
                {"sha256": "1" * 64},
                "demo",
                [("heading", "Тест", {}), ("paragraph", text, {})],
                "роль",
                "Тест",
                "тест",
                "dev",
                "I",
                [],
            )
            d["series"] = "I"
            j = authored(
                d,
                [1],
                question,
                "insufficient",
                "Факта в материале нет",
                "actual",
                "demo",
            )
            self.assertEqual(j["evidence"][-1]["quote"], text)
            self.assertIsNone(j["assertion"])
            self.assertIn("outcome", compare(j, dict(outcome="refuted", refs=[0, 1])))

    def test_utf8(self):
        for field in ("range", "quote", "sha256", "context"):
            d = sample()
            ev = d["jobs"][0]["evidence"][-1]
            ev[field] = [1, 3] if field in ("range", "context") else "x"
            with self.assertRaises(ValueError):
                check_doc(d)

    def test_hidden_fields(self):
        for key in (
            "url",
            "source",
            "history",
            "files",
            "diagnostics",
            "gold",
            "marker",
            "order",
        ):
            d = demo()
            d[key] = "leak"
            with self.assertRaises(ValueError):
                validate(dump(d))
        for key in ("range", "answer", "split", "expected", "page"):
            d = demo()
            d["blocks"][0][key] = 1
            with self.assertRaises(ValueError):
                validate(dump(d))

    def test_secrets(self):
        for secret in (
            "https://test",
            "file:",
            "closed",
            "insufficient",
            "evaluator",
            "canary",
        ):
            d = demo()
            d["blocks"][1]["text"] = secret
            with self.assertRaises(ValueError):
                verify(dump(d), d, b"canary")

    def test_serialized_order(self):
        d = demo()
        ex = demo()
        d["tasks"].reverse()
        with self.assertRaises(ValueError):
            verify(dump(d), ex, b"canary")
        with self.assertRaises(ValueError):
            validate(dump(d) + b" ")

    def test_same_work(self):
        schedule, blobs = calls()
        verify_calls(schedule, blobs)
        for key in ("subject", "tasks", "blocks"):
            name = schedule["calls"]["A"][0]
            packet = json.loads(blobs[name])
            if key == "subject":
                packet[key] += "x"
            elif key == "tasks":
                packet[key][0]["requirement"] = "Иной вопрос?"
            else:
                packet[key][1]["text"] += "x"
            with self.assertRaises(ValueError):
                verify_calls(schedule, {**blobs, name: dump(packet)})

    def test_blind_views(self):
        packet = demo()
        for view in VIEWS:
            seen = dump(projection(packet, packet["tasks"][0]["id"], view)).decode()
            self.assertNotIn("работали три линии", seen)

    def test_selector(self):
        d = demo()
        idx = select(d["blocks"], d["tasks"][:1])
        self.assertEqual(idx, [0, 1])
        d["blocks"][1]["kind"] = "cell"
        self.assertEqual(select(d["blocks"], d["tasks"]), [0, 1, 2])

    def test_release_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "example"
            payload = {"input/request.json": dump(demo())}
            create(folder, payload, {})
            audit(folder, payload, {})
            with self.assertRaises(FileExistsError):
                create(folder, payload, {})
            extra = folder / "key.json"
            extra.write_bytes(b"no")
            with self.assertRaises(ValueError):
                audit(folder, payload, {})
            extra.unlink()
            (folder / "input/request.json").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                audit(folder, payload, {})
            self.assertNotEqual(sha(b"changed"), sha(payload["input/request.json"]))


if __name__ == "__main__":
    unittest.main()
