"""Build the CSV from the anonymized lab receipts and explicit, reviewed judgements."""
from pathlib import Path
import io
import csv
from common import ROOT, read

REPORTS = ROOT.parent / "reports"
FIELDS = """run_id probe_id attempt interface mode standalone status reason
search_check url_check open_check find_check reference_check evidence_check control_check
started_utc ended_utc seconds preflight_inclusive_s web search queries open find unknown_action
results_absent results_null results_empty results_array expected supported exact normalized
locators printed reference_hits payload_hits verified_from_A false_support
input_tokens cached_input_tokens output_tokens reasoning_output_tokens artifact_bytes
schema journal prompt_sha256 answer_sha256 events_sha256 freeze""".split()


def observations(r, verdict):
    m = r["web_summary"]
    row = dict(run_id=r["run_id"], probe_id=r["id"], attempt=r["attempt"], interface=r["interface"],
               mode=r["mode"], standalone=r["standalone"], started_utc=r["started"], ended_utc=r["ended"],
               seconds=r["seconds"], preflight_inclusive_s=r["elapsed_with_preflight_s"],
               artifact_bytes=r["artifact_bytes"], schema=r.get("schema"), journal=r["complete"],
               prompt_sha256=r["prompt_sha256"], answer_sha256=r["result"],
               events_sha256=r["public_events_sha256"], freeze=r["freeze"], **r["usage"], **verdict)
    row.update({k: m[k] for k in ["web", "search", "queries", "open", "find", "unknown_action"]})
    row.update({"results_" + k: m["results"]["end"].get(k, 0)
                for k in ["absent", "null", "empty", "array"]})
    if r["reason"] != "completed":
        return row
    comp = r["independent"]["comparison"]
    controls = r["independent"]["controls"]
    if controls:
        row["false_support"] = sum(v == "supported" for v in controls.values())
    if r["id"] not in {"T1", "T5"}:
        supported = sum(v["status"] == "supported" for k, v in r["answers"].items() if k in comp)
        row.update(expected=len(comp), supported=supported,
                   exact=sum(c["match"] == "exact" for c in comp.values()),
                   normalized=sum(c["match"] == "normalized" for c in comp.values()),
                   locators=sum(c["locator"] for c in comp.values()),
                   printed=sum(bool(c["printed"]) for c in comp.values()) if r["doc"] == "P" else None,
                   reference_hits=sum(c["reference_hit"] for c in comp.values()),
                   payload_hits=sum(bool(v["hits"]) for k, v in r["a"].items() if k in comp))
    return row


def render():
    receipts = read(REPORTS / "WKA-00-receipts.json")
    review = read(ROOT / "decisions.json")
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerow(review["T0"])
    seen = set()
    for name in ["run-plan.json", "run-plan-b.json", "run-plan-q.json"]:
        plan = read(ROOT / name)
        rows = read(ROOT / plan["matrix"])
        if isinstance(rows, dict):
            rows = rows["rows"]
        for task in rows:
            actual = [r for r in receipts if r["run_id"] == plan["run_id"] and r["id"] == task["id"]]
            if not actual:
                writer.writerow(dict(run_id=plan["run_id"], probe_id=task["id"], interface=task["interface"],
                                     mode=task["mode"], standalone=task["standalone"], status="NOT_RUN",
                                     reason=review["skipped"][plan["run_id"]], freeze=plan["freeze"]))
            for r in actual:
                key = f"{r['id']}-{r['attempt']:02}"
                if key in seen or r["freeze"] != plan["freeze"] or r["prompt_sha256"] != plan["prompts"][r["task"]]:
                    raise ValueError(f"attempt or inputs: {key}")
                seen.add(key)
                writer.writerow(observations(r, review["rows"][key]))
    if set(review["rows"]) != seen or len(seen) != len(receipts):
        raise ValueError("matrix coverage")
    return out.getvalue().encode()


if __name__ == "__main__":
    (REPORTS / "WKA-00.csv").write_bytes(render())
