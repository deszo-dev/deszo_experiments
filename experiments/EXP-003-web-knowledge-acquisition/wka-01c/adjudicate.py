"""Apply signed-off dev decisions without altering the initial agreement."""

from copy import deepcopy
from common import ROOT, HERE, get, check, proof, excerpt
from metrics import check_doc
from pairs import primary_focus


def resolve(original, reviews):
    from jsonschema import Draft202012Validator

    validator = Draft202012Validator(get(HERE / "evaluator.schema.json"))
    rules = get(ROOT / "decisions-dev.json")
    expected = {r["key"] for r in reviews.values() if r["errors"]}
    check(expected == rules.keys(), "unresolved or unreported decision")
    docs = deepcopy(original)
    decisions = {}
    for d in docs:
        check(d["split"] == "dev", "sealed")
        doc = d["doc"]
        for j in d["jobs"]:
            row = reviews[j["id"]]
            decision = rules.get(row["key"], dict(why="Согласовано до разбора"))
            check(len(decision["why"]) >= 15, "missing decision rationale")
            decisions[j["id"]] = decision
            if "modality" in decision:
                j["assertion"]["modality"] = decision["modality"]
            if "reason" in decision:
                j["method"] = decision["reason"]
                if j["method"] == "absent":
                    j["absence"] = dict(
                        version=doc["version_id"],
                        representation=doc["representation"]["sha256"],
                        scope="whole",
                        checked=len(doc["blocks"]),
                        field=j["requirement"],
                        reason=j["missing"],
                        search="Всю версию проверили по событию, роли и подписи",
                    )
            if "alternative" in decision:
                ix = decision["alternative"]
                check(
                    ix == row["blind"]["refs"] and 0 in ix and len(set(ix)) == len(ix),
                    "alternative drift",
                )
                value = j["assertion"]["value"]
                check(
                    value.casefold() in excerpt(doc, ix[-1]).casefold(),
                    "alternative focus",
                )
                j["alternatives"] = [
                    dict(
                        refs=ix,
                        focus=ix[-1],
                        links=[
                            proof(doc, i, value if i == ix[-1] else None) for i in ix
                        ],
                    )
                ]
            if j["assertion"] and d["series"] != "F":
                check(
                    j["assertion"]["value"].casefold()
                    in excerpt(doc, primary_focus(j)).casefold(),
                    "missing reviewed focus",
                )
            validator.validate(j)
        check_doc(d)
    return docs, decisions
