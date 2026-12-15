"""WKA-00B runner. Only the explicit CLI entry point sends turns."""
import argparse
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from time import monotonic
from urllib.parse import urlsplit
from lab import D, TMP, LOCAL, read, dump, canon, sha, require, utc

sys.path.append(str(D.parent / "wka-00"))
import client
from metrics import usage

SITE = "www.federalreserve.gov"
JOBS = read(D / "jobs.json")
REVERSE = [dict(j, name=j["name"].replace("B2-", "B2R-"),
                session=j["session"].replace("B2-", "B2R-"), docs=j["docs"][::-1])
           for j in [JOBS[15], JOBS[14], JOBS[16]]]
MANIFEST = read(D / "manifest.json")
PROMPTS = read(D / "prompts.json")
TIMEOUT = 1800


def task(job):
    parts = [PROMPTS["common"], PROMPTS[job["mode"]]]
    if job["mode"] != "S":
        parts.append(PROMPTS["blocks"])
    for doc in job["docs"]:
        parts += ["Document id " + doc + "\n" + MANIFEST[doc]["url"],
                  PROMPTS["short" if doc[1]=="S" else "long"]]
    return "\n\n".join(parts)


def schema(job):
    return D / (job["mode"]+".schema.json")


def inputs():
    chosen = [p for p in D.rglob("*") if p.is_file() and p.suffix in (".json", ".py", ".txt", ".md")
              and p.name not in {"README.md", "run-plan.json", "review.json"}]
    chosen.extend(D.parent / "wka-00" / n for n in ("client.py","metrics.py","common.py","checks.py"))
    return {p.relative_to(D.parent).as_posix():sha(p.read_bytes()) for p in sorted(chosen)}


def settings():
    opts = client.config("live","H",False)
    opts["tools.web_search.allowed_domains"] = [SITE]
    return opts


def inspect(rpc, cwd, tid=None):
    cfg = client.inspect(rpc, cwd, tid)
    require(cfg["auth"] == "chatgpt" and cfg["provider"] == "openai", "auth")
    require(cfg["model"] == client.MODEL and cfg["effort"] == client.EFFORT, "model")
    require(cfg["mode"] == "live" and cfg["domain"]["allowed_domains"] == [SITE], "web")
    require(cfg["local_host"] and not cfg["standalone"], "host")
    require(not any(cfg[k] for k in ("enabled","unlisted","configured_mcp","unexpected_mcp","tools")), "tools")
    return cfg


def preflight(cwd, opts):
    with client.process(["app-server","--stdio",*client.flags(opts)], cwd) as p:
        return inspect(client.RPC(p), cwd)


def delta(snapshot, previous):
    if snapshot is None or previous is None:
        return None
    out = {}
    for key, val in snapshot.items():
        last = previous.get(key, 0)
        out[key] = val-last if val is not None and last is not None and val >= last else None
    return out


def error_label(msg):
    t = str(msg).lower()
    for k in ("rate limit","usage_limit","connection","invalid schema","context_length",
              "timeout","not supported","reconnect","unauthorized","stream","refusal"):
        if k in t:
            return k
    return "unspecified"


class Capture:
    def __init__(self, job, plan, attempt, retry):
        self.job = job
        self.key = job["name"] + f"-{attempt:02}"
        self.file = TMP/(self.key+".json")
        self.out = dict(**job,run=plan["run_id"],freeze=plan["freeze"],turn=self.key,attempt=attempt,
                        retry=retry,actual_session=job["session"]+f"-{attempt:02}",cli=plan["cli"],
                        timeout_s=TIMEOUT, web=[], errors=[], events={}, types={}, usage=None,
                        raw_usage=None, stage_start=utc(), started=None, outcome="interrupted",
                        prompt_sha256=sha(task(job).encode()),schema_sha256=sha(schema(job).read_bytes()),
                        sources={k:MANIFEST[k]["text_sha256"] for k in job["docs"]})
        self.messages = []
        self.ids = {}
        self.start = monotonic()
        self.done = False
        self.timer = None
        self.turn_start = None
        self.proc = None
        self.timed_out = False
        self.seen = set()
        self.closed = set()
        dump(self.file,self.out)

    def begin(self, proc):
        self.proc = proc
        self.out["started"] = utc()
        self.turn_start = monotonic()
        self.timer = threading.Timer(TIMEOUT,self.stop)
        self.timer.daemon = True
        self.timer.start()

    def stop(self):
        self.timed_out = True
        if self.proc.poll() is None:
            self.proc.terminate()

    def item(self, w, begin):
        typ = w["type"]
        self.out["types"][typ] = self.out["types"].get(typ,0)+1
        if typ in ("agentMessage","agent_message"):
            if not begin and w.get("text"):
                self.messages.append(w["text"])
        elif typ in ("webSearch","web_search"):
            raw = w.get("id")
            wid = self.ids.setdefault(raw,"w"+str(len(self.ids)+1)) if raw else None
            if begin:
                if wid in self.seen or not wid:
                    self.out["errors"].append("action_id")
                self.seen.add(wid)
            else:
                if wid not in self.seen or wid in self.closed:
                    self.out["errors"].append("action_sequence")
                self.closed.add(wid)
            a = w.get("action") or {}
            link = a.get("url")
            entry = dict(id=wid,phase="begin" if begin else "end",action=a.get("type"),
                         url=link,pattern=a.get("pattern"),fields=sorted(w),
                         queries=len(a.get("queries") or []) or int(bool(a.get("query"))),
                         query_hash=sha(canon([a.get("query"),a.get("queries")])),
                         state="absent" if "results" not in w else "null" if w["results"] is None
                         else "array" if w["results"] else "empty",results=[])
            self.out["web"].append(entry)
            urls=[link]
            for res in w.get("results") or []:
                if isinstance(res,dict):
                    urls.append(res.get("url"))
                    entry["results"].append(dict(url=res.get("url"),fields=sorted(res),
                        sha256=sha(canon(res)),snippet=res.get("snippet"),type=res.get("type"),
                        excerpt=res.get("text") or res.get("content")))
            if any(isinstance(u,str) and u.startswith(("http:","https:"))
                   and urlsplit(u).hostname != SITE for u in urls):
                raise RuntimeError("foreign_site")
        elif typ=="error":
            self.out["errors"].append(error_label(w))
        elif typ not in ("reasoning","userMessage","user_message","plan","contextCompaction","todo_list"):
            raise RuntimeError("unexpected_tool")

    def event(self, msg):
        app = "method" in msg
        name = msg["method"] if app else msg["type"]
        self.out["events"][name] = self.out["events"].get(name,0)+1
        v = msg.get("params",{}) if app else msg
        if name in ("item.started","item.completed","item/started","item/completed"):
            self.item(v["item"], name.endswith("started"))
        elif name in ("turn.completed","turn.failed","turn/completed"):
            self.done=True
            if not app:
                self.out["raw_usage"]=usage(v["usage"]) if v.get("usage") else None
            ok = v["turn"]["status"]=="completed" if app else name=="turn.completed"
            self.out["outcome"]="completed" if ok else "turn_failed"
            if not ok:
                self.out["errors"].append(error_label(v))
        elif name=="thread/tokenUsage/updated":
            self.out["raw_usage"]=usage(v["tokenUsage"]["total"])
        elif name=="error":
            self.out["errors"].append(error_label(v))
        elif name=="model/rerouted":
            raise RuntimeError("model_change")

    def finish(self, previous):
        if self.timer:
            self.timer.cancel()
        if self.timed_out:
            self.out["outcome"]="timeout"
        final=self.messages[-1] if self.messages and self.done else None
        ev=self.out["events"]
        sequence=not ({"action_id","action_sequence"} & set(self.out["errors"]))
        self.out.update(ended=utc(),seconds=round(monotonic()-self.turn_start,3) if self.turn_start else None,
                        wall_s=round(monotonic()-self.start,3),web_actions=len(self.seen-{None}),
                        journal_complete=self.done and self.seen==self.closed and sequence and
                            ev.get("turn.started",ev.get("turn/started"))==1,
                        usage=delta(self.out["raw_usage"],previous),answer=final,
                        answer_sha256=sha(final.encode()) if final else None,
                        answer_bytes=len(final.encode()) if final else 0)
        dump(self.file,self.out)
        print(self.key, self.out["outcome"],self.out["seconds"],self.out["web_actions"],
              self.out["usage"],self.out["answer_bytes"],self.out["errors"],flush=True)


def execute(c, opts, cwd):
    c.out["config"]=preflight(cwd,opts)
    shape="shape.json"
    (Path(cwd)/shape).write_bytes(schema(c.job).read_bytes())
    cmd=["exec","--skip-git-repo-check","--ephemeral","--ignore-user-config","--sandbox","read-only",
         "--json","--output-schema",shape,*client.flags(opts,True),"-"]
    with client.process(cmd,cwd) as proc:
        c.begin(proc)
        proc.stdin.write(task(c.job))
        proc.stdin.close()
        for line in proc.stdout:
            c.event(json.loads(line))
        c.out["exit"]=proc.wait()
        if not c.done or c.out["exit"]:
            c.out["outcome"]="transport_error"


def app_start(rpc,cwd):
    inspect(rpc,cwd)
    result=rpc.call("thread/start",dict(model=client.MODEL,modelProvider="openai",cwd=cwd,
                     ephemeral=True,approvalPolicy="never",sandbox="read-only"))
    require(result["model"]==client.MODEL and result["modelProvider"]=="openai" and
            result["sandbox"]["type"]=="readOnly" and result["approvalPolicy"]=="never","app settings")
    return result["thread"]["id"]


def turn(c,rpc,tid,cwd):
    c.out["config"]=inspect(rpc,cwd,tid)
    rpc.event=c.event
    c.begin(rpc.proc)
    rpc.call("turn/start",dict(threadId=tid,model=client.MODEL,effort=client.EFFORT,
             input=[dict(type="text",text=task(c.job))],outputSchema=read(schema(c.job))))
    while not c.done:
        rpc.receive()
    rpc.event=lambda _:None


def run_session(group, plan, retry):
    from contextlib import nullcontext
    opts=settings()
    is_app=group[0]["transport"]=="app"
    old = sorted(TMP.glob(group[0]["name"]+"-*.json"))
    if old and not retry:
        kept = [read(p) for job in group for p in TMP.glob(job["name"]+"-*.json")]
        require(len({r["name"] for r in kept if r["outcome"]=="completed"})==len(group),
                "unfinished session, review before technical retry")
        print(group[0]["session"],"already complete",flush=True)
        return
    if retry:
        require(old and not all(any(read(p)["outcome"]=="completed" for p in
                TMP.glob(job["name"]+"-*.json")) for job in group), "invalid retry")
    previous={}
    with tempfile.TemporaryDirectory(prefix="wka-b-") as cwd:
        with (client.process(["app-server","--stdio",*client.flags(opts)],cwd) if is_app else nullcontext()) as proc:
            if is_app:
                rpc=client.RPC(proc,experimental=True)
                tid=app_start(rpc,cwd)
            for job in group:
                require(not (LOCAL/"STOP").exists(),"stop")
                c=Capture(job,plan,len(old)+1,retry)
                try:
                    if is_app:
                        turn(c,rpc,tid,cwd)
                    else:
                        execute(c,opts,cwd)
                except (RuntimeError,EOFError,OSError,ValueError,KeyError) as e:
                    c.out["outcome"]="transport_error" if isinstance(e,(EOFError,OSError)) else "collector_stop"
                    c.out["errors"].append(str(e) if isinstance(e,RuntimeError) else type(e).__name__)
                    raise
                finally:
                    c.finish(previous)
                previous=c.out["raw_usage"]
                require(c.out["outcome"]=="completed","inspect failure before resuming")


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("sessions",nargs="*")
    ap.add_argument("--retry",help="Technical cause for retrying one failed session")
    ap.add_argument("--preflight",action="store_true")
    ap.add_argument("--reverse",action="store_true",help="Only after suspected cross-document carryover")
    args=ap.parse_args()
    if args.preflight:
        with tempfile.TemporaryDirectory(prefix="wka-b-check-") as cwd:
            print(preflight(cwd,settings()))
        sys.exit(0)
    require(not args.retry or len(args.sessions)==1,"one session per retry")
    plan=read(D/"run-plan.json")
    require(inputs()==plan["inputs"],"frozen inputs")
    require(subprocess.check_output([client.BIN,"--version"],text=True).strip()==plan["cli"],"version")
    selected=REVERSE if args.reverse else JOBS
    require(set(args.sessions)<=set(j["session"] for j in selected),"unknown session")
    TMP.mkdir(parents=True,exist_ok=True)
    for key, jobs in itertools.groupby(selected,key=lambda j:j["session"]):
        if not args.sessions or key in args.sessions:
            run_session(list(jobs),plan,args.retry)
