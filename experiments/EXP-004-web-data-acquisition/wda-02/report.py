"""Pure projections of the measured receipts. No requests, no package dependencies."""
from collections import Counter
import csv
import io
import json
from fixtures import HERE, digest

OUT = HERE/"results"
REPORT = HERE.parent/"reports"
COST = ("elapsed_us", "cpu_us", "gets", "traffic", "paid")


def loads(path):
    return [json.loads(s) for s in path.read_bytes().splitlines()]


def jsonlines(rows):
    return b"".join((json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"))+"\n").encode()
                    for row in rows)


def fileinfo(key, folder, kind):
    return dict(ref="results/objects/"+key, sha256=key, bytes=(folder/key).stat().st_size, kind=kind)


def handoff(r, folder):
    events = {e["operation_id"]: e for e in r["gate"]}
    reads = {x["step"]: x for x in r["reads"]}
    pages = {p["url"]: p for p in r["pages"]}
    for p in r["pages"]:
        key = p["original"]
        if not key:
            continue
        op = p["step"]
        event = events[op]
        chain = [op]
        while events[chain[0]]["via"]:
            chain.insert(0, events[chain[0]]["via"])
        final = event["endpoint"]
        parent = pages.get(p["parent"])
        source = None
        if parent:
            source = dict(url=events[parent["step"]]["endpoint"], discovered_at=parent["url"],
                          version_id=parent["original"], representation=parent["dom"] or parent["original"],
                          operation_id=parent["step"])
        resources = []
        if p["dom"]:
            for e in r["gate"]:
                if (e["kind"] == "resource" and e["decision"] == "allow"
                        and event["done_us"] <= e["sent_us"] <= p["us"]):
                    resources.append(dict(fileinfo(e["sha256"], folder, "script"), url=e["endpoint"],
                                          operation_id=e["operation_id"], edge="subresource"))
        read = reads[op]
        kind = ("html" if event["mime"] == "text/html" else
                "html_mislabeled_pdf" if read["outcome"] == "invalid_pdf" else "pdf")
        original = fileinfo(key, folder, kind)
        yield dict(origin="WDA-02", graph=r["graph"], run=r["run"], adapter=r["adapter"], operation_id=op,
                   document_id=digest(final.encode())[:20], source_url=p["url"], final_url=final,
                   retrieved_at=r["retrieved_at"], received_us=event["done_us"],
                   rights="synthetic_test_only", reuse=True, version_id=key, ref=original["ref"],
                   original=original, mime=event["mime"], kind=kind, parent=source,
                   depth=p["depth"], edge="start" if not parent else
                   ("attachment" if event["mime"] == "application/pdf" else "link"),
                   http_chain=[dict(operation_id=i, url=events[i]["endpoint"], status=events[i]["status"],
                                    edge="redirect" if events[i]["via"] else "request",
                                    policy=events[i]["policy"]) for i in chain],
                   resources=resources, dom=fileinfo(p["dom"], folder, "dom") if p["dom"] else None,
                   ready=p["ready"], status=read["outcome"], requirement=read["need"], reopened=True)


def accepted(r):
    return {x["version"]: x["need"] for x in r["reads"] if x["need"]}


def diff(a, b):
    av, bv = accepted(a), accepted(b)
    gains, losses = sorted(bv.keys()-av.keys()), sorted(av.keys()-bv.keys())
    additions = sorted(set(bv.values())-set(av.values()))
    ac, bc = dict(a, paid=0), dict(b, paid=0)
    costs = {k: (bc[k]-ac[k])/len(gains) if gains else None for k in COST}
    return dict(new=gains, lost=losses, covered=additions, per_new=costs)


def cost(r):
    reads = r["reads"]
    return dict({k: r[k] for k in COST if k != "paid"}, paid=0, documents=r["documents"],
                setup_us=r["setup_us"], lab_cpu_us=r["lab_cpu_us"], audit_us=r["audit_us"],
                sample_rss=r["sample_rss"], sample_disk=r["sample_disk"], scratch_end=r["scratch_end"],
                bytes_saved=r["bytes_saved"], stop=r["stop"], useful=len(accepted(r)), reopened=len(reads),
                duplicates=len(reads)-len({x["version"] for x in reads}),
                duplicate_targets=sum(bool(x["need"]) for x in reads)-len(accepted(r)),
                waits_us=sum(e.get("wait_us", 0) for e in r["gate"]),
                dom=sum(bool(p["dom"]) for p in r["pages"]),
                resources=sum(e["kind"] == "resource" and e["decision"] == "allow" for e in r["gate"]),
                robots=sum(e["kind"] == "robots" for e in r["gate"]),
                denied=sum(e["decision"] == "deny" for e in r["gate"]),
                skips=sum(e["action"] != "queue" for e in r["edges"]))


def projections(runs, folder):
    registry = {r["run"]: r for r in runs}
    controls = [r for r in runs if r["adapter"] == "A0"]
    comps = [r for r in runs if r["adapter"] != "A0"]
    assert len(comps) == len(controls)
    csv_rows, pairs = [], []
    for r in comps:
        pair = r["pair"]
        ref = registry[pair+"-A0"]
        assert ref["graph"] == r["graph"]
        delta = diff(ref, r)
        other = None
        if r["depth"] > (2 if r["graph"].startswith("D3-") else 1):
            other = registry[pair[:-1]+str(r["depth"]-1)+"-"+r["adapter"]]
        reasons = Counter(e["reason"] for e in r["gate"] if e["decision"] == "deny")
        reasons.update(e["action"] for e in r["edges"] if e["action"] != "queue")
        reasons.update(x["outcome"] for x in r["reads"] if not x["need"])
        sources = {e["parent"] for e in r["edges"] if e["action"] == "queue"}
        empty = [p["url"] for p in r["pages"] if p["url"] not in sources and
                 p["original"] not in accepted(r)]
        pairs.append(dict(pair=pair, baseline=ref["run"], run=r["run"], delta=delta,
                          previous=other["run"] if other else None,
                          vs_previous=diff(other, r) if other else None, reasons=reasons, empty=empty))
        row = dict(pair=pair, graph=r["graph"], adapter=r["adapter"], order=pair.split("-")[-2],
                   depth=r["depth"], gain=len(delta["new"]), lost=len(delta["lost"]),
                   new_needs=len(delta["covered"]), needs=" | ".join(delta["covered"]),
                   gain_vs_previous=len(diff(other, r)["new"]) if other else None,
                   lost_vs_previous=len(diff(other, r)["lost"]) if other else None, empty_leaves=len(empty))
        for prefix, trial in (("a0_", ref), ("", r)):
            row.update({prefix+k: v for k, v in cost(trial).items()})
        for k in COST:
            row["delta_"+k+"_per_new"] = delta["per_new"][k]
            row["delta_"+k+"_vs_previous"] = (r.get(k, 0)-other.get(k, 0)) if other else None
        row["reasons"] = " | ".join(f"{k}={n}" for k, n in sorted(reasons.items()))
        csv_rows.append(row)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=csv_rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(csv_rows)
    return {REPORT/"WDA-02.csv": buf.getvalue().encode(), OUT/"pairs.jsonl": jsonlines(pairs),
            OUT/"wda-03.jsonl": jsonlines(x for r in runs for x in handoff(r, folder))}


if __name__ == "__main__":
    from audit import no_network
    import sys
    sys.addaudithook(no_network)
    for path, data in projections(loads(OUT/"measure.jsonl"), OUT/"objects").items():
        path.write_bytes(data)
