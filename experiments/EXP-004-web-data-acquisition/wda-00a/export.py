"""Publish safe projections only. Never export the account, text or session log."""

import re
from urllib.parse import urlsplit

from checktext import independent_check
from lab import (
    CASES,
    LOCAL,
    ROOT,
    C,
    answer,
    clean,
    dump,
    fp,
    js,
    lines,
    now,
    sha,
    within,
    write,
)
from observations import (
    FIRST,
    ORIGINS,
    allowed,
    marker,
    source,
    variants,
)
from test_lab import local

RECEIPTS = ROOT / "receipts.jsonl"
URLS = ROOT / "urls.jsonl"
DOCS = LOCAL / "downloads.jsonl"
KNOWN = {c: CASES[c]["url"] for c in ("C1", "C2", "C3")}


def link(url, case):
    u = clean(url)
    if not u:
        return None
    # Opaque ids allow intersections without disclosing third-party URLs or tokens.
    h = urlsplit(u).hostname
    return dict(
        id=source(u),
        host_id=sha(h)[:16],
        eligible=allowed(case, u)
        if case in ("A1", "A2", "A3", "A4", "A5", "B1", "C1", "C2", "C3", "D1")
        else False,
        intermediary=h == "vertexaisearch.cloud.google.com",
        in_scope=within(u, "debian.org") if case == "B1" else None,
    )


def terms(q):
    if q is None or q in [x.get("query") for x in CASES.values()]:
        return q
    if isinstance(q, str) and re.fullmatch(r'[\w .,:()\-+"«»]{1,190}', q) and not re.search(r"\d{7}", q):
        return q
    return "sha256:" + sha(dump(q))


def text_summary(text):
    return dict(
        **fp(text),
        counter=bool(re.fullmatch(r"(Total lines|Number of pages): \d+", text)),
        truncated_marker=bool(re.search(r"(?i)\[truncated\]|output truncated", text)),
    )


def summarize(op, case):
    o = {
        k: op[k]
        for k in ("action", "name", "state", "done", "payload", "step", "keys", "parameter_keys", "error")
        if k in op
    }
    o.update(
        target=link(op.get("target"), case),
        queries=[terms(q) for q in op["queries"]],
        domain=terms(op.get("domain")),
        results=[],
    )
    if op.get("pattern") is not None:
        o["pattern"] = fp(op["pattern"])
    if op.get("name") == "search_web" and op.get("error"):
        o["failure"] = "tool_error_no_raw_message"
    if "text" in op and op["text"]:
        o["body"] = text_summary(op["text"])
    for entry in op["results"]:
        item = {k: entry[k] for k in ("keys", "kind", "title", "error") if k in entry}
        item["link"] = link(entry.get("url"), case)
        if "text" in entry:
            item["snippet"] = text_summary(entry["text"])
        o["results"].append(item)
    return o


def hook_match(r, op):
    h = marker(r, op)
    if not h:
        return dict(paired=False)
    a = {e.get("url") for e in op["results"] if e.get("url")}
    b = {v for u in h["urls"] if (v := clean(u.rstrip(".,;:!?'*")))}
    comparable = h.get("payload") is not None and op.get("payload") is not None
    return dict(
        paired=True,
        step=h["step"],
        state=h["state"],
        payload=h["payload"],
        error=h["error"],
        truncated_marker=h["truncated"],
        url_ids=sorted(source(u) for u in b),
        same_payload=h["payload"] == op["payload"] if comparable else None,
        same_urls=a == b if comparable else None,
    )


def task_rows(r, checks, docs):
    run, case, sys = r["run_id"], r["case_id"], r["system"]
    common = dict(run_id=run, case_id=case, system=sys)
    pid = sys == "S4"
    if not pid:
        keys = (
            "started",
            "ended",
            "requested",
            "freeze",
            "status",
            "reason",
            "rep",
            "elapsed",
            "cpu_s",
            "peak_rss",
            "stream_bytes",
            "usage",
            "tokens",
            "quota",
            "exit",
            "terminal",
            "errors",
            "init",
            "prompt_sha256",
            "diagnostics",
            "repeated",
            "guard",
        )
        row = {k: r.get(k) for k in keys}
        row["disk_bytes"] = (LOCAL / "runs" / (run + ".json")).stat().st_size
        row.update(network_bytes=None, price=None, unknown_reason="provider_not_metered")
        yield dict(kind="task", **common, **row)
    if r["status"] == "skipped":
        return
    for k, op in r["calls"].items():
        observation = summarize(op, case)
        if sys in ("S3", "S5"):
            observation["hook"] = hook_match(r, op)
        yield dict(kind="operation", **common, operation_id=k, begin=r["begins"].get(k), **observation)
    if not pid:
        a, valid = answer(r["answer"])
        links = [x for u in a["urls"] if (x := link(u, case))]
        yield dict(
            kind="model",
            **common,
            operation_id="model",
            valid=valid,
            structured=r["structured"],
            status=a["status"],
            payload=fp(r["answer"]),
            links=links,
            quote=fp(a["quote"]),
            context=fp(a["context"]),
            locator=a["locator"] if re.fullmatch(r"[\d.]{0,8}", a["locator"]) else None,
        )
    if case in KNOWN:
        yield dict(**common, **checks[run + "." + sys])
        if not pid:
            u = KNOWN[case]
            record = docs.get(u)
            yield dict(
                **common, source_id=source(u), **independent_check(case, a, record, LOCAL / "copies")
            )


def jsonl(path, records):
    write(path, "".join(dump(x) + "\n" for x in records))


def late_links():
    # Exploratory handoff only, never fed to independent qualification or scoring.
    wanted = {"A2": r"800-145\.pdf$", "A5": r"trm202.*\.pdf$"}
    refs = {}
    for r in variants():
        c = r["case_id"]
        if c not in wanted or r["system"] not in ("S1", "S2"):
            continue
        for key, op in r["calls"].items():
            if op["action"] != "search" or not op["done"]:
                continue
            for n, x in enumerate(op["results"], 1):
                u = x.get("url")
                if n <= C["K"] or not u or not allowed(c, u) or not re.search(wanted[c], u, re.I):
                    continue
                row = refs.setdefault(
                    u,
                    dict(
                        source_id=source(u), url=u, role="observed_outside_K_no_search_credit", origins=[]
                    ),
                )
                row["origins"].append(dict(run_id=r["run_id"], case_id=c, operation_id=key, position=n))
    return [refs[u] for u in sorted(refs)]


def export():
    origins = js(ORIGINS)
    first = js(FIRST)
    dl = lines(DOCS)
    docs = {r["url"]: r for r in dl if r["kind"] == "document"}
    review = js(ROOT / "context-review.json")
    for d in docs.values():
        if any(v.get("relevant") for v in d["verdicts"].values()):
            d["context_review"] = review[d["sha256"]]
    assert min(x["started"] for x in docs.values()) >= first["at"]
    url_rows = []
    items = [
        dict(
            kind="environment",
            before=js(LOCAL / "before.json"),
            after=js(LOCAL / "after.json"),
            check_tool_at=first["at"],
            revision=C["revision"],
        )
    ]
    items.extend(
        [
            dict(
                kind="access",
                system="S6",
                state="not_run",
                reason="no_sdk_access",
                sdk_checked="0.1.24",
                runtime=False,
                model=None,
                price=None,
            ),
            dict(
                kind="access",
                system="S7",
                state="not_run",
                reason="no_clean_browser_consent",
                chrome="159.0.8154.58",
                search_engine=None,
                profile_used=False,
                price=None,
            ),
        ]
    )
    ctl = LOCAL / "controls.json"
    if not ctl.exists():
        write(ctl, dump(dict(time=now(), controls=local())))
    for x in js(ctl)["controls"]:
        items.append(dict(kind="local_control", at=js(ctl)["time"], **x))
    for r in variants():
        items.extend(task_rows(r, first["checks"], docs))
    for u, uses in sorted(origins.items()):
        sid = source(u)
        eligible = any(t["allowed"] for t in uses)
        role = (
            "intermediary"
            if urlsplit(u).hostname == "vertexaisearch.cloud.google.com"
            else "out_of_scope_or_unsafe"
        )
        items.append(
            dict(
                kind="selection",
                source_id=sid,
                origins=uses,
                eligible=eligible,
                reason=None if eligible else role,
            )
        )
        if eligible:
            rec = docs[u]
            if not rec["sha256"] or rec["http"] != 200:
                continue
            url_rows.append(
                dict(
                    source_id=sid,
                    url=u,
                    origins=uses,
                    final=rec["final"],
                    status=rec["status"],
                    context_sufficient=rec.get("context_review", {}).get("sufficient"),
                    version=rec["sha256"],
                    bytes=rec["bytes"],
                    retrieved_at=next(g["ended"] for g in dl if g.get("operation_id") == rec["trace"][-1]),
                    usage="candidate_only_recheck_access",
                    http=rec["http"],
                    mime=rec["mime"],
                )
            )
    items.extend(dl)
    items.append(js(LOCAL / "batch.json"))
    jsonl(RECEIPTS, items)
    jsonl(URLS, url_rows)
    jsonl(ROOT / "late-links.jsonl", late_links())
    print("Receipts", len(items), "hosts/paths reviewed", len(url_rows))


if __name__ == "__main__":
    export()
