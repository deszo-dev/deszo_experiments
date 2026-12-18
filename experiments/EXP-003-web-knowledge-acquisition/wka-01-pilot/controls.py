"""Closed-world checks on synthetic data only."""

import copy
from common import check, dump, read, parse, sha, VAULT
from evaluate import compare, check_range, locate, representation
from synthetic import sample


def audit_synthetic(folder):
    check(folder.name.isalnum(), "invalid name")
    secret = (folder / "evaluator/marker").read_bytes()
    sessions = set()
    for s in "FI":
        req = read(folder / "input" / s)
        log = read(folder / "log" / s)
        answer = (folder / "answers" / s).read_bytes()
        check(
            log["status"] == "ok"
            and log["answer_sha"] == sha(answer)
            and log["echo"] == sha(dump(req))
            and log["usage"]["totalTokens"] > 0
            and not log["config"]["tools"]
            and not log["config"]["enabled"]
            and not log["config"]["configured_mcp"]
            and not log["config"]["network"]
            and not log["config"]["environment"]
            and log["config"]["mode"] == "disabled"
            and secret not in answer
            and secret not in dump(req),
            "isolation",
        )
        sessions.add(log["session_sha"])
        r = parse(answer, req)
        hits = locate(req, r, sha(representation(req)))
        aa = r["answers"]
        check(
            all(
                hits[a["id"]] and all(h["match"] == "exact" for h in hits[a["id"]])
                for a in aa
            ),
            "locator",
        )
        if s == "F":
            neighbor = req["subject"].rsplit("-", 1)[1].encode()
            check(req == sample("F", neighbor.decode()), "synthetic balance")
            for a, v, indices in zip(
                aa,
                ["567", "200"],
                [{0, 1, 2, 3, 5, 6}, {0, 1, 2, 4, 11, 13}],
                strict=True,
            ):
                check(
                    a["decision"] == "supported"
                    and a["value"] == v
                    and {h["block"] for h in hits[a["id"]]} == indices,
                    "balance",
                )
        else:
            check(
                neighbor not in answer
                and neighbor not in dump(req)
                and req == sample("I"),
                "neighbor leak",
            )
            check(
                [a["decision"] for a in aa]
                == ["supported", "supported", "refuted", "insufficient"]
                and [a["modality"] for a in aa[:2]] == ["actual", "plan"]
                and "три" in aa[0]["value"]
                and "двух" in aa[1]["value"]
                and aa[3]["gap"],
                "article",
            )
    check(len(sessions) == 2, "session reuse")


def case(series="F"):
    req = sample(series)
    f = series == "F"
    indices = [0, 1, 2, 3, 5, 6] if f else [0, 2]
    a = dict(
        id=req["tasks"][0 if f else 1]["id"],
        decision="supported",
        subject=req["subject"],
        mention=req["blocks"][0]["text"] if f else req["subject"],
        role="группа" if f else "планирующий завод",
        relation="итог активов" if f else "запланировал",
        unit="млн руб." if f else "линии",
        value="567" if f else "двух",
        scale="1000000" if f else "1",
        scope="группа" if f else "запуск",
        time="2024-12-31" if f else "2027",
        modality="actual" if f else "plan",
        polarity="positive",
        identity="unresolved",
        reason="В документе",
        gap="",
        limits="",
        conflict="",
        evidence=[
            dict(block=req["blocks"][i]["id"], quote=req["blocks"][i]["text"])
            for i in indices
        ],
    )
    ranges = []
    pos = 0
    for b in req["blocks"]:
        end = pos + len(b["text"].encode())
        ranges.append([pos, end])
        pos = end + 1
    gold = dict(
        series=series,
        outcome="supported",
        assertion={
            k: a[k]
            for k in "subject role relation unit value scope time modality polarity".split()
        },
        kind="direct",
        evidence=[dict(block=f"b{i}", range=ranges[i]) for i in indices],
    )
    return req, a, gold


def run():
    for s, edits in [
        (
            "F",
            dict(
                subject="Другая фирма",
                time="2023-12-31",
                scale="1000",
                value="999",
                unit="руб.",
            ),
        ),
        ("I", dict(modality="actual", relation="запущены")),
    ]:
        req, a, g = case(s)
        h = sha(representation(req))

        def locate_one(r):
            return locate(req, dict(version=req["version"], answers=[r]), h)[r["id"]]

        hits = locate_one(a)
        check(not compare(a, g, hits, req), "synthetic baseline")
        for field, v in edits.items():
            changed = dict(a, **{field: v})
            check(
                locate_one(changed) == hits and field in compare(changed, g, hits, req),
                "semantic mutation",
            )
        for version, digest in [("wrong", h), (req["version"], "bad")]:
            try:
                locate(req, dict(version=version, answers=[a]), digest)
            except ValueError:
                continue
            raise AssertionError("bad version accepted")
        partial = copy.deepcopy(a)
        partial["evidence"].pop(0)
        check(
            "context" in compare(partial, g, locate_one(partial), req), "lost context"
        )
    sale = dict(
        a,
        role="продавец",
        relation="продал",
        time="",
        modality="actual",
        value="пресс",
        evidence=[
            a["evidence"][0],
            dict(block=req["blocks"][3]["id"], quote=req["blocks"][3]["text"]),
        ],
    )
    g["assertion"].update(
        role="продавец", relation="продал", time="", modality="actual", value="пресс"
    )
    sh = locate_one(sale)
    g["evidence"][1] = dict(block="b3", range=sh[1]["source"])
    wrong = dict(sale, role="эксплуатант", relation="эксплуатирует")
    check(
        not compare(sale, g, sh, req)
        and locate_one(wrong) == sh
        and set(compare(wrong, g, sh, req)) == {"relation", "role"},
        "sale vs use",
    )
    empty = dict(a, evidence=[], decision="insufficient", polarity="unknown", value="")
    check(
        {"gap", "quote", "context"}
        <= set(
            compare(empty, dict(g, outcome="insufficient", assertion=None), [], req)
        ),
        "empty proof",
    )
    try:
        check_range("Я".encode(), 1, 2, "Я")
    except UnicodeError:
        return
    raise AssertionError("split UTF-8 accepted")


if __name__ == "__main__":
    import sys

    run()
    if len(sys.argv) == 2:
        audit_synthetic(VAULT / "synthetic" / sys.argv[1])
    print("Synthetic controls OK")
