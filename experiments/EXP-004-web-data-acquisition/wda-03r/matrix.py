"""Decision table. B uses hashes as targets; the other series count rows."""

from local import OLD, check, load, lines
from judge import group


def costs(jobs):
    result = {
        k: sum(j[k] for j in jobs)
        for k in (
            "wall_us",
            "cpu_us",
            "io_read",
            "io_write",
            "input_bytes",
            "raw_bytes",
            "record_bytes",
        )
    }
    for k in ("job_peak", "temp_peak"):
        result[k] = max(j[k] for j in jobs)
    for phase in ("cold", "warm"):
        result[phase + "_us"] = sum(j["wall_us"] for j in jobs if j["phase"] == phase)
    return result


def matrix(a, summary):
    fields = [
        "series",
        "kind",
        "engine",
        "run",
        "decision",
        "unit",
        "before",
        "after",
        "probes",
        "origins",
        "miss",
        *[
            k
            for k in summary[0]
            if k not in {"series", "kind", "engine", "run", "decision"}
        ],
    ]
    controls = load("checks/controls.json")
    before = load("checks/before.json")
    checks = [
        dict(
            series="R2",
            kind="html",
            engine="rust+lxml",
            decision="PASS",
            unit="integration row",
            before=before["R2"]["error"],
            after=controls["R2_rust"]["level"] + " / " + controls["R2_lxml"]["level"],
            probes="table, update, missing header, higher level, revocation, isolation",
        ),
        dict(
            series="R3",
            kind="html+digital",
            engine="rust+lxml+plain",
            decision="PASS",
            unit="B1 rows",
            before=", ".join(before["R3"]["outcomes"]),
            after="10/10, 10/10",
            probes="B1, O1, O1-change, local notes, spans",
        ),
    ]
    for n in (1, 2):
        selected = [v for v in a if v["selected"] and v["run"] == n]
        data = group(selected)
        data["layouts"] = len({v["id"].split("-")[0] for v in selected})
        engines = load("profiles.json")["selection"]
        jobs = [
            v
            for v in lines(OLD / "operations.jsonl")
            if v["run"] == n
            and engines[v["series"]] == v["engine"]
            and v["phase"] == "warm"
        ]
        check(len(jobs) == 32, "A jobs")
        checks.append(
            dict(
                series="A",
                kind="historical",
                engine="rust+plain+all+select",
                run=n,
                decision="PASS"
                if all(
                    row["legacy_original_and_oracle"] == row["oracle_verified"]
                    for doc in a
                    for row in doc["rows"]
                )
                else "FAIL",
                unit="row",
                before=sum(x["old_ok"] for x in selected),
                after=data["ok"],
                miss="B8 OCR twice",
                probes="old and new labels agree",
                **data,
                **costs(jobs),
            )
        )
        b = load("bridge/summary.json")
        attempts = lines(f"results/B{n}/attempts.jsonl")
        checks.append(
            dict(
                series="B",
                kind="historical crawl",
                engine="rust+lxml+plain",
                run=n,
                decision="PASS" if len(b["useful"]) == 4 else "FAIL",
                unit="useful hash",
                origins=sum(b["origins"].values()),
                probes=len(attempts),
                ok=len(b["useful"]),
                n=4,
                miss="mask.pdf refused, 22 unavailable upstream",
                candidates=b["per_pass"]["table"],
                source=b["per_pass"]["source_verified"],
                **costs(attempts),
            )
        )
    checks.extend(
        dict(row, unit="row", miss="text_cell" if row["ok"] < row["n"] else "none")
        for row in summary
    )
    return [{key: row.get(key) for key in fields} for row in checks]
