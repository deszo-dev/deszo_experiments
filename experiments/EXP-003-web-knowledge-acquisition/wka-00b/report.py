"""Projection, per-document measurements and per-turn totals. No network calls."""
import csv
import io
import re
from collections import Counter
from lab import *
from score import score, REF

RECEIPTS = REPORTS/"WKA-00B-receipts.json"
MATRIX = REPORTS/"WKA-00B.csv"
FIELDS = """run turn session stage mode transport doc attempt status outcome format expected returned exact
normalized ambiguous mismatch absent locations correct tool_match x false_support block_goal
text_blocks structured exact_blocks extra duplicates inversions section_page_errors lost_first
lost_middle lost_last claimed_complete restored restored_exact doc_bytes score_sha256""".split()


def project(r):
    # All four test texts are public domain. Only retain technical result fields.
    s = dict(r)
    for e in s["web"]:
        for item in e["results"]:
            for key in ("snippet","excerpt"):
                v=item.get(key)
                if v is not None and not (isinstance(v,str) and re.fullmatch(r"Total lines: \d+", v)):
                    item[key+"_sha256"]=sha(canon(v))
                    # Inputs for replay: document text only, no third-party results.
                    require(item.get("url") in {x["url"] for x in REF.values()} and
                            isinstance(v,str), "review result type or provenance")
    payload=canon(s).decode()
    require(not re.search(r"(?i)(?:[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|[A-Z]:\\\\|bearer\s+\w+|sk-[a-z0-9_-]{18}|refresh_token)", payload),
            "privacy review needed")
    return s


def measurements(r):
    for k in r["docs"]:
        ev=score(r,k)
        n=Counter(v["match"] for v in ev["quotes"].values())
        a=ev["additional"]
        status="PASS" if ev["outcome"]=="complete" else (
            "INCONCLUSIVE" if ev["outcome"] in ("unavailable","timeout","transport_error",
            "collector_stop","turn_failed") else "FAIL")
        row=dict(run=r["run"],turn=r["turn"],session=r["actual_session"],stage=r["stage"],mode=r["mode"],
                 transport=r["transport"],doc=k,attempt=r["attempt"],status=status,outcome=ev["outcome"],
                 format=ev["format"],expected=3,returned=ev["present"],correct=ev["correct"],
                 locations=sum(v["locator"] for v in ev["quotes"].values()),x=ev["control"],
                 false_support=ev["false_support"],doc_bytes=ev["doc_bytes"],
                 tool_match=sum(v["tool_match"] for v in ev["quotes"].values()),
                 claimed_complete=ev["claimed_complete"],score_sha256=sha(canon(ev)))
        row.update({key:n[key] for key in ("exact","normalized","ambiguous","mismatch","absent")})
        if a:
            row.update(block_goal=a["expected"],text_blocks=a["full_text"],structured=a["structured"],
                       exact_blocks=a["exact_blocks"],extra=len(a["extra"]),duplicates=len(a["duplicates"]),
                       inversions=a["inversions"],section_page_errors=a["locator_errors"],
                       lost_first=a["lost_by_third"][0],lost_middle=a["lost_by_third"][1],
                       lost_last=a["lost_by_third"][2],restored=a["restored"],restored_exact=a["restored_exact"])
        yield row,ev


def render(receipts):
    buf=io.StringIO(newline="")
    writer=csv.DictWriter(buf,fieldnames=FIELDS,lineterminator="\n")
    writer.writeheader()
    for r in receipts:
        for row,_ in measurements(r):
            writer.writerow(row)
    return buf.getvalue().encode()


def summary(receipts):
    # Count the charge of a grouped turn once, despite two independent assessments.
    def total(key):
        values=[(r["usage"] or {}).get(key) for r in receipts]
        return None if None in values else sum(values)
    rows=[row for r in receipts for row,_ in measurements(r)]
    result=dict(turns=len(receipts),documents=len(rows),
                actions=sum(r["web_actions"] for r in receipts),
                seconds=round(sum(r["seconds"] or 0 for r in receipts),3),
                bytes=sum(r["answer_bytes"] for r in receipts),retained=sum(len(canon(r)) for r in receipts))
    result.update({k:total(k) for k in ("input_tokens","cached_input_tokens","output_tokens","reasoning_output_tokens")})
    for k in ("expected","correct","returned","exact","normalized","locations","tool_match","false_support",
              "block_goal","text_blocks","structured","extra","duplicates","inversions","restored","restored_exact"):
        result[k]=sum(x.get(k) or 0 for x in rows)
    it,ot=result["input_tokens"],result["output_tokens"]
    result["tokens_per_hit"]=round((it+ot)/result["correct"],2) if None not in (it,ot) and result["correct"] else None
    return result


def local():
    files=sorted(TMP.glob("*.json"),key=lambda p:read(p)["stage_start"])
    return [read(p) for p in files if "ended" in read(p)]


if __name__=="__main__":
    rs=[project(r) for r in local()]
    dump(RECEIPTS,rs)
    MATRIX.write_bytes(render(rs))
    print(summary(rs))
