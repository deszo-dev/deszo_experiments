"""Analyst output for the six pinned prompts, independent of the review file."""

from common import TASKS, digest, require, KG, read, sha

FILTER = dict(
    population="AllCompanies",
    okved_kind="Effective",
    okved_prefix="25",
    revenue_year=2025,
    min_revenue_krub=100000,
    region=None,
)


def goal(obj, predicate="uses_software", scope="production_department", minimum=1):
    return dict(
        predicate=predicate,
        target=obj,
        scope=scope,
        minimum=minimum,
        age_days=90,
        coverage="exists",
        modality="asserted_actual",
        polarity="positive",
    )


def analyst():
    require(
        sha((KG / "tasks.json").read_bytes())
        == "7f15efc7f9b5d91f5d9a191b67441b3ce648f81dc99d7a7c04cd87859f7d7672",
        "new analyst output required for changed prompts",
    )
    return [
        [goal("class:ERP")],
        [goal("software:1c-erp")],
        [
            goal("class:enterprise_software"),
            goal("class:metalworking_equipment", "uses_machine"),
        ],
        [
            goal("class:MES"),
            goal("activity:own_production", "has_production"),
            goal("class:cnc", "uses_machine"),
            goal("class:five_axis_milling_machine", "uses_machine"),
        ],
        [goal("software:1c-erp", minimum=2)],
        [goal("class:ERP"), goal("class:ERP", scope="sales_department")],
    ]


def compare():
    output = analyst()
    ref = read(KG / "reference.json")
    checks = []
    for i, (prompt, items, expected) in enumerate(
        zip(TASKS["tasks"], output, ref["tasks"], strict=True), 1
    ):
        checks.append(
            dict(
                task=i,
                prompt_sha256=digest(prompt),
                filter_match=FILTER == ref["filter"],
                requirements_match=items == expected,
                goals=len(items),
                accepted=items == expected and FILTER == ref["filter"],
                differences=[] if items == expected else [items, expected],
            )
        )
    return checks


def requirements(selected, candidate_hash, program):
    checks = compare()
    result = []
    for i, (prompt, goals) in enumerate(zip(TASKS["tasks"], analyst(), strict=True)):
        if not checks[i]["accepted"]:
            continue
        rid = digest([i + 1, prompt, goals, candidate_hash, program])
        for company in selected:
            for g in goals:
                obj = g["target"]
                row = dict(
                    schema="FactRequirement/1",
                    research_id=rid,
                    version=1,
                    task=i + 1,
                    subject="ru:inn:" + company["inn"],
                    predicate=g["predicate"],
                    predicate_version=1,
                    object_condition=dict(
                        kind="class" if obj.startswith("class:") else "exact", value=obj
                    ),
                    modality=g["modality"],
                    polarity=g["polarity"],
                    qualifiers=dict(scope=g["scope"]),
                    as_of="2026-12-15T00:00:00Z",
                    max_age_days=g["age_days"],
                    policy="P1/0.1.0",
                    evidence="direct_verified",
                    min_independent_sources=g["minimum"],
                    coverage=g["coverage"],
                    acl="kg07:private",
                    source_plan=["web:official:v1"],
                    budget=dict(search=1, fetch=2),
                    ambiguity=(
                        "limited_to_five_axis_milling"
                        if obj == "class:five_axis_milling_machine"
                        else None
                    ),
                )
                result.append(dict(id=digest(row), **row))
    return result
