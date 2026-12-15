"""Offline audit. All comparisons are repeated, including UTF-8 offsets and content hashes."""
import sys
import unittest
import json
import jsonschema
from collections import Counter
from lab import *
from run import JOBS, REVERSE, inputs, task, schema, delta, TIMEOUT, SITE, client
from report import RECEIPTS, MATRIX, render, measurements, summary, project
from score import SCHEMAS, material
from test_locator import example


def offline(event,args):
    if event in ("socket.connect","socket.getaddrinfo","subprocess.Popen"):
        raise RuntimeError("offline only")


def local_tests():
    sys.addaudithook(offline)
    for v in SCHEMAS.values():
        jsonschema.Draft202012Validator.check_schema(v)
    suite=unittest.defaultTestLoader.discover(str(D))
    require(unittest.TextTestRunner().run(suite).wasSuccessful(),"tests")
    print("B0",example()["bytes"],example()["fragment_sha256"])


def verify(rs):
    plan=read(D/"run-plan.json")
    require(plan["inputs"]==inputs(),"frozen files")
    expected={j["name"]:j for j in JOBS+REVERSE}
    seen=set()
    previous={}
    for r in rs:
        job=expected[r["name"]]
        key=r["turn"]
        require(r["freeze"]==plan["freeze"] and r["run"]==plan["run_id"] and r["cli"]==plan["cli"],"revision")
        require(r["actual_session"]==r["session"]+f"-{r['attempt']:02}", "session")
        require(all(r[k]==v for k,v in job.items()),"wrong job")
        require(r["timeout_s"]==TIMEOUT and key not in seen and key==r["name"]+f"-{r['attempt']:02}","turn ID")
        seen.add(key)
        require(sha(task(job).encode())==r["prompt_sha256"] and
                sha(schema(job).read_bytes())==r["schema_sha256"],"inputs")
        require(project(r)==r,key+" projection")
        cfg=r.get("config",{})
        if r["outcome"]=="completed":
            require(cfg["local_host"] and cfg["mode"]=="live" and cfg["auth"]=="chatgpt"
                    and cfg["domain"]["allowed_domains"]==[SITE] and not cfg["standalone"]
                    and cfg["model"]==client.MODEL and cfg["effort"]==client.EFFORT and cfg["provider"]=="openai"
                    and not any(cfg[k] for k in ("enabled","unlisted","configured_mcp","unexpected_mcp","tools")),"config")
        if r["answer"] is not None:
            raw=r["answer"].encode()
            require(sha(raw)==r["answer_sha256"] and len(raw)==r["answer_bytes"],"answer")
        sid=r["actual_session"]
        require(delta(r["raw_usage"],previous.get(sid,{}))==r["usage"],"usage")
        previous[sid]=r["raw_usage"]
        starts=[w["id"] for w in r["web"] if w["phase"]=="begin"]
        ends=[w["id"] for w in r["web"] if w["phase"]=="end"]
        require(r["web_actions"]==len(set(starts)-{None}),"web IDs")
        if r["journal_complete"]:
            require(Counter(starts)==Counter(ends) and len(set(starts))==len(starts),"events")
        for row,ev in measurements(r):
            src,data,blocks=material(row["doc"])
            require(src["text_sha256"]==r["sources"][row["doc"]],"source")
            for tag,v in ev["quotes"].items():
                if v["reference_hit"]:
                    a,b=v["bytes"]
                    x,y=src["anchors"][tag]["bytes"]
                    require(0<=a<=x<y<=b<=len(data) and sha(data[a:b])==v["fragment_sha256"],"fragment")
                    require(v["match"]!="exact" or v["fragment_sha256"]==v["quote_sha256"],"exact")
    require(set(j["name"] for j in JOBS)<={r["name"] for r in rs},"missing turn")
    require(render(rs)==MATRIX.read_bytes(),"CSV")
    for line in (REPORTS/"WKA-00B.sha256").read_text("utf8").splitlines():
        digest,name=line.split("  ",1)
        path=(D.parent/name).resolve()
        require(path.is_relative_to(D.parent) and sha(path.read_bytes())==digest,name)
    print("WKA-00B OK",summary(rs))


if __name__=="__main__":
    local_tests()
    if "--local" not in sys.argv:
        verify(read(RECEIPTS))
