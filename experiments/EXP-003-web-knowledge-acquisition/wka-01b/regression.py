"""Exercise the original generator, but send only the requested questions to the attack."""

import ast
from decimal import Decimal
from pathlib import Path
import re
import sys

OLD = Path(__file__).resolve().parents[1] / "wka-01a"
sys.path.insert(1, str(OLD))
import records  # noqa: E402


def original():
    # Use the frozen branch verbatim, without third-party PDF imports or private data.
    source = (OLD / "statements.py").read_text("utf8")
    tree = ast.parse(source)
    body = next(
        n.body
        for n in ast.walk(tree)
        if isinstance(n, ast.For)
        and ast.unparse(n.target) == "(c, date)"
        and len(n.body) > 5
    )
    last = next(i for i, n in enumerate(body) if ast.unparse(n).startswith("variant ="))
    return compile(
        ast.Module(
            body=[n for n in body[:last] if not isinstance(n, ast.If)], type_ignores=[]
        ),
        "v1-branch",
        "exec",
    )


def fixture():
    branch = original()
    for n in range(100):
        value = str(100000 + 37 * n)
        item = records.make_doc(
            {"origin": f"demo/{n}"},
            {"sha256": records.sha(value.encode())},
            "demo",
            [
                ("cell", x, {})
                for x in [
                    "Тест",
                    "группа",
                    "руб.",
                    "2000-01-01",
                    "1999-01-01",
                    "Активы",
                    value,
                ]
            ],
            "группа",
            "Тест",
            "demo",
            "dev",
            "A",
            [],
        )
        exec(
            branch,
            dict(
                item=item,
                i=0,
                c=0,
                values=[value],
                date="2000-01-01",
                concept="активов",
                scope="группа",
                flags=[""],
                unit="руб.",
                add=records.add,
                Decimal=Decimal,
            ),
        )
        (p, _), (q, g) = item["jobs"]
        yield p, q, g["outcome"], value


def guess(parent, hypothesis):
    if not parent:
        return None, None
    bit = int(parent["id"][:2], 16) % 2 == 0
    outcome = "refuted" if bit else "supported"
    if not hypothesis:
        return outcome, None
    number = re.search(r"(?:равны|равен) (\d+)", hypothesis["requirement"])
    return outcome, str(int(number[1]) - bit) if number else None


def attack(rows):
    counts = {}
    for view in ("parent", "hypothesis", "both"):
        outcomes = values = total = 0
        for p, q, y, x in rows:
            a, b = guess(
                p if view != "hypothesis" else None, q if view != "parent" else None
            )
            outcomes += a == y
            values += b == x
            total += 1
        counts[view] = [outcomes, values, total]
    return counts


def v2_pairs(corrupt=False):
    from prepare import control, opaque
    from random import Random

    rng = Random(20261216)
    truth = ["refuted", "supported"] * 50
    rng.shuffle(truth)
    for i, y in enumerate(truth):
        value = str(100000 + 37 * i)
        parts = [
            "Тест",
            "Группа",
            "руб.",
            "2000-01-01",
            "1999-01-01",
            "Активы",
            value,
            "80000",
            "Обязательства",
            "70000",
            "60000",
            "Капитал",
            str(int(value) - 70000),
            "20000",
        ]
        d = records.make_doc(
            {"origin": f"fixture/{i}"},
            {"sha256": records.sha(value.encode())},
            "demo",
            [("cell", x, {}) for x in parts],
            "группа",
            "Тест",
            "demo",
            "dev",
            "F",
            [],
        )
        records.add(
            d,
            "Какова общая сумма активов?",
            [0, 1, 2, 3, 5, 6],
            value=value,
            unit="руб.",
            when=parts[3],
            relation="итог активов",
        )
        parent, answer = d["jobs"][0]
        parent["id"] = answer["id"] = opaque(b"example only", str(i))
        alt = control(
            d, answer, y, ["period", "row", "lower", "higher", "scale"][i % 5], rng
        )
        q = dict(
            id=opaque(b"example only", "q" + str(i)), requirement=alt["requirement"]
        )
        if corrupt:
            bit = int(parent["id"][:2], 16) % 2 == 0
            y = "refuted" if bit else "supported"
            q["requirement"] = (
                f"Верно ли, что итог активов равен {int(value) + bit} руб.?"
            )
        yield parent, q, y, value


if __name__ == "__main__":
    print("v1", attack(list(fixture())))
    print("v2 hypothetical joint view", attack(list(v2_pairs())))
    print("poisoned", attack(list(v2_pairs(True))))
