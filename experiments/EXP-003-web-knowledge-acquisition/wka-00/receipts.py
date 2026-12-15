"""Export only reviewed technical metadata. Original texts stay out of Git."""
from pathlib import Path
from urllib.parse import urlsplit
import re
from common import LOCAL, ROOT, canonical, read, save, sha
from metrics import count, elapsed, fingerprint, usage
from checks import answer, journal

REPORTS = ROOT.parent / "reports"
SOURCES = read(ROOT / "sources.json")
URLS = {v["url"] for v in SOURCES.values()}


def public_url(url):
    if not url:
        return None
    clean = url.split("#")[0].split("?")[0]
    return clean if clean in URLS else "sha256:" + sha(clean.encode())


def public_query(q):
    if not q:
        return q
    if q.startswith("https://") and " " not in q:
        return public_url(q)
    if re.search(r"@|[a-f0-9]{15,}|[\d]{5,}|[/\\]", q, flags=re.I):
        return "sha256:" + sha(q.encode())
    return q


def result_info(value):
    if not isinstance(value, dict):
        return fingerprint(value)
    info = dict(keys=sorted(value), type=value.get("type"), url=public_url(value.get("url")))
    if value.get("title") == "Internal Error":
        info["title"] = "Internal Error"
    for key in ("title", "snippet", "text", "content"):
        if key in value and isinstance(value[key], str):
            s = value[key]
            info[key + "_sha256"] = sha(s.encode())
            info[key + "_bytes"] = len(s.encode())
            if key == "snippet" and re.fullmatch(r"(Total lines|Number of pages): \d+", s):
                info["snippet"] = s
    return info


def sanitized(events):
    calls = {}
    public = []
    for e in events:
        if "web" not in e:
            public.append(e)
            continue
        w = e["web"]
        row = dict(id=e["id"], type=w["type"], keys=sorted(w))
        for field in ("startedAtMs", "completedAtMs"):
            if field in w:
                row[field] = w[field]
        if "call_id" in w:
            row["call_id"] = calls.setdefault(w["call_id"], "c" + str(len(calls) + 1))
        if "query" in w:
            row["query"] = public_query(w["query"])
        if "action" in w:
            a = w["action"]
            action = {"type": a.get("type")} if a else None
            for key in ("query", "pattern", "queries", "url"):
                if a and a.get(key) is not None:
                    action[key] = ([public_query(x) for x in a[key]] if key == "queries" else
                                   public_url(a[key]) if key == "url" else public_query(a[key]))
            row["action"] = action
        if "results" in w:
            original = w["results"]
            row["results"] = ([result_info(x) for x in original] if isinstance(original, list)
                              else None if original is None else fingerprint(original))
        public.append({"phase": e["phase"], "id": e["id"], "web": row})
    return public


def make(d):
    r = read(d / "run.json")
    if "ended" not in r:
        raise ValueError("still running")
    events = read(d / "events.json")
    public = sanitized(events)
    measures = count(public)
    if any(count(events)[key] != measures[key] for key in ("web", "search", "open", "find", "queries")):
        raise ValueError("redaction changed counts")
    diag = ["code_mode_host_disabled" if x.startswith("Code Mode is unavailable")
            else "sha256:" + sha(x.encode()) for x in r["errors"]]
    out = {k: r[k] for k in ("run_id", "id", "attempt", "freeze", "interface", "mode", "standalone",
                              "task", "doc", "preflight", "started", "ended", "reason", "types", "items",
                              "cli", "model", "effort", "prompt_sha256", "elapsed_with_preflight_s", "result")}
    cfg = r.get("thread_config", r.get("config"))
    out.update(errors=diag, usage=usage(r.get("usage")), seconds=elapsed(r), config=cfg,
               session=r.get("session"), turn_ended=r.get("turn_ended"),
               web_summary=measures, events=public, complete=journal(events),
               original_events_sha256=sha(canonical(events)), public_events_sha256=sha(canonical(public)),
               artifact_bytes=sum((d/f).stat().st_size for f in ("answer.json", "events.json", "metadata.json")
                                  if (d/f).exists()))
    if r.get("metadata"):
        out["metadata"] = r["metadata"]
        if (d / "metadata.json").exists():
            out["metadata"]["records"] = [
                dict(id=v["id"], fields=sorted(v["record"]),
                     links=[public_url(s.get("url")) for s in v["record"].get("links", [])],
                     viewed=public_url(v["record"].get("viewedUrl")))
                for v in read(d / "metadata.json")]
    if "rate_windows" in r:
        out["window_minutes"] = sorted({v["windowDurationMins"] for w in r["rate_windows"]
                                        for v in w.values() if v.get("windowDurationMins") is not None})
    if r["reason"] == "completed":
        rows = answer((d / "answer.json").read_text("utf8"), r["task"])
        evidence = read(d / "a.json")
        if out["original_events_sha256"] != evidence["journal_sha256"] or r["result"] != evidence["answer_sha256"]:
            raise ValueError("stale offline replay")
        out.update(a=evidence["answers"], independent=read(d / "reference.json"), schema=True,
                   answers={k:dict(status=s["status"], url=public_url(s["url"]), point=s["point"],
                                   page=s["page"], printed=s["printed"],
                                   section_sha256=sha(s["section"].encode()) if s["section"] else None,
                                   claim_sha256=sha(s["claim"].encode()) if s["claim"] else None,
                                   reason_present=bool(s["reason"]))
                            for k, s in rows.items()})
    return out


if __name__ == "__main__":
    receipts = [make(d) for d in sorted((LOCAL / "runs").iterdir(),
                                        key=lambda d: read(d / "run.json")["preflight"])]
    save(REPORTS / "WKA-00-receipts.json", receipts)
