"""Rebuild the public case matrix and aggregate counters solely from receipts."""

import csv
import io
import json
from collections import defaultdict

from lab import CASES, REPORTS, ROOT, lines, write

OUTPUT = REPORTS / "WDA-00A.csv"
SUMMARY = ROOT / "metrics.json"


def group_sums(rows):
    return dict(
        tasks=len(rows),
        completed=sum(x["state"] == "ok" for x in rows),
        **{
            k: sum(row[k] or 0 for row in rows)
            for k in (
                "calls",
                "done",
                "errors",
                "search_attempts",
                "attempt_queries",
                "attempt_verbatim",
                "search",
                "queries",
                "verbatim",
                "extra",
                "open",
                "find",
                "other",
                "calls_links",
                "calls_snippets",
                "calls_text",
                "links_model",
                "model_seen",
                "model_added",
                "omitted",
                "outside",
                "redirections_out",
                "redirect_unknown",
                "hook_paired",
                "hook_payload",
                "hook_equal",
                "hook_both",
                "op_absent",
                "op_null",
                "op_empty",
                "op_present",
                "counter_only",
                "any_usable",
                "closed",
                "event_quote",
                "event_locator",
                "event_context",
                "handoff",
                "copy_quote",
                "copy_locator",
                "copy_context",
                "expected_quotes",
                "unconfirmed",
            )
        },
    )


class Matrix:
    def __init__(self, records):
        self.by = defaultdict(list)
        for r in records:
            self.by[r["kind"]].append(r)
        self.docs = {r["source_id"]: r for r in self.by["document"]}
        self.get = {r["operation_id"]: r for t in ("robots", "fetch") for r in self.by[t]}
        self.linksets = {}
        self.tools = {}
        self.cases = []
        self.picks = defaultdict(list)
        self.domains = {}
        self.audit = {}
        for v in self.by["selection"]:
            for origin in v["origins"]:
                self.picks[origin["run_id"], origin["system"]].append((v["source_id"], origin))
        for r in self.by["operation"]:
            for a in r["results"]:
                if a.get("link"):
                    self.domains[a["link"]["id"]] = a["link"]["host_id"]
        for r in self.by["model"]:
            for a in r["links"]:
                self.domains[a["id"]] = a["host_id"]
        for task in self.by["task"]:
            self.cases.append(self.row(task, task["system"]))
            if task["system"] == "S3":
                self.cases.append(self.row(task, "S4"))
        for x in self.by["local_control"]:
            self.cases.append(dict(system="local", case_id=x["case_id"], state=x["status"]))
        for access in self.by["access"]:
            self.cases.append(dict(system=access["system"], state=access["state"], reason=access["reason"]))

    def find(self, kind, run, system):
        return [r for r in self.by[kind] if r["run_id"] == run and r["system"] == system]

    def row(self, task, system):
        run, c, rep = task["run_id"], task["case_id"], task["rep"]
        base = dict(
            run_id=run,
            case_id=c,
            system=system,
            rep=rep,
            state=task["status"],
            reason=task["reason"],
            shared_with="S3" if system == "S4" else None,
        )
        if task["status"] == "skipped":
            return base
        model = self.find("model", run, task["system"])[0]
        ops = self.find("operation", run, system)
        attempts = [op for op in ops if op["action"] == "search"]
        tried = [q for op in attempts for q in op["queries"]]
        search = [op for op in attempts if op["done"]]
        qs = [q for op in search for q in op["queries"]]
        items = [
            e["link"]
            for op in search
            if not op.get("error")
            for e in op["results"]
            if not e.get("error") and e.get("link")
        ]
        observed = {x["id"] for x in items}
        ml = {x["id"] for x in model["links"]}
        chosen = self.picks[run, system]
        search_picks = {u for u, origin in chosen if origin["operation_id"] not in ("input", "model")}
        docs = {u: self.docs[u] for u, origin in chosen if origin["allowed"] and u in self.docs}
        accessible = {
            u
            for u, d in docs.items()
            if d["http"] == 200 and d["sha256"] and d["mime"] in ("text/html", "application/pdf")
        }
        relevant = {u for u, d in docs.items() if d["verdicts"].get(c, {}).get("relevant")}
        good = {
            u: d["sha256"]
            for u, d in docs.items()
            if u in relevant and d["view"] and d["status"] == "ok" and d["context_review"]["sufficient"]
        }
        event_good = {v for u, v in good.items() if u in search_picks}
        ids = (run, system)
        self.linksets[ids] = observed
        self.audit[ids] = dict(
            selected={u for u, o in chosen},
            tool=search_picks,
            accessible=accessible,
            relevant=relevant,
            good=set(good.values()),
            direct=event_good,
            tool_accessible=search_picks & accessible,
            tool_relevant=search_picks & relevant,
            eligible=search_picks & set(docs),
            trace={k for d in docs.values() for k in d["trace"]},
            docs=set(docs),
        )
        h = [op["hook"] for op in ops if "hook" in op and op["hook"]["paired"]]
        ck = self.find("check_tool", run, system)
        ref = self.find("check_copy", run, task["system"])
        extras = {}
        for k in ("quote", "locator", "context"):
            extras["event_" + k] = int(ck[0][k]) if ck else None
            extras["copy_" + k] = int(ref[0][k]) if ref else None
        b = c == "B1"
        window = c.startswith("C")
        actual = [o for o in ops if o["done"]]
        snippets = [
            any(
                e.get("snippet", {}).get("bytes")
                and not e["snippet"]["counter"]
                and not e.get("error")
                and "snippet" in e["keys"]
                for e in o["results"]
            )
            for o in actual
        ]
        errors = sum(bool(o.get("error") or any(x.get("error") for x in o["results"])) for o in ops)
        count_only = sum(
            bool(o["results"]) and all(x.get("snippet", {}).get("counter") for x in o["results"])
            for o in actual
        )
        return dict(
            **base,
            calls=len(ops),
            done=len(actual),
            errors=errors,
            search_attempts=len(attempts),
            attempt_queries=len(tried),
            attempt_verbatim=int(tried == [CASES[c].get("query")]),
            search=len(search),
            queries=len(qs),
            verbatim=int(qs == [CASES[c].get("query")]),
            extra=max(0, len(qs) - 1),
            open=sum(o["action"] == "open" for o in ops),
            find=sum(o["action"] == "find" for o in ops),
            other=sum(o["action"] == "other" for o in ops),
            domain_arg=",".join(str(o.get("domain") or "") for o in attempts) if b else None,
            site_query=int(any("site:" in q.lower() for q in tried)) if b else None,
            outside=sum(x["in_scope"] is False for x in items) if b else None,
            redirections_out=sum(bool(d.get("outside")) for d in docs.values()) if b else None,
            redirect_unknown=sum(not self.docs.get(u, {}).get("final") for u, a in chosen) if b else None,
            calls_links=sum(any(e.get("link") for e in o["results"]) for o in actual),
            calls_snippets=sum(snippets),
            counter_only=count_only,
            calls_text=sum(
                bool(o.get("body") or (o.get("payload") or {}).get("bytes") and system == "S4")
                for o in actual
            ),
            **{
                "op_" + state: sum(op["state"] == state for op in actual)
                for state in ("absent", "null", "empty", "present")
            },
            tool_urls=len(observed),
            tool_hosts=len({x["host_id"] for x in items}),
            intermediary=len({x["id"] for x in items if x["intermediary"]}),
            links_model=len(ml),
            model_seen=len(ml & observed),
            model_added=len(ml - observed),
            omitted=len(observed - ml),
            valid=int(model["valid"]),
            model_status=model["status"],
            structured=model["structured"],
            hook_paired=len(h),
            hook_payload=sum(hh["state"] == "present" for hh in h),
            hook_both=sum(hh["same_payload"] is not None for hh in h),
            hook_equal=sum(hh["same_payload"] is True for hh in h),
            selected=len(chosen),
            selected_event=len(search_picks),
            eligible=len(docs),
            accessible=len(accessible),
            relevant=len(relevant),
            versions=len(set(good.values())),
            versions_event=len(event_good),
            closed=int(bool(event_good)),
            any_usable=int(bool(good)),
            expected_quotes=int(window),
            handoff=int(ck[0]["handoff"]) if ck else None,
            unconfirmed=int(window and model["status"] == "found" and not (ck and ck[0]["quote"])),
            **extras,
            elapsed_s=task["elapsed"],
            cpu_s=task["cpu_s"],
            peak_rss=task["peak_rss"],
            stream_bytes=task["stream_bytes"],
            disk_bytes=task["disk_bytes"],
            tokens=task["tokens"],
            fetches=len(self.audit[ids]["trace"]),
            price=None,
        )

    def aggregate(self, rows):
        metrics = group_sums(rows)
        keys = [(r["run_id"], r["system"]) for r in rows]
        assert len(keys) == len(set(keys))
        links = set().union(*(self.linksets[k] for k in keys))
        groups = {
            n: set().union(*(self.audit[k][n] for k in keys))
            for n in (
                "selected",
                "tool",
                "eligible",
                "tool_accessible",
                "tool_relevant",
                "accessible",
                "relevant",
                "good",
                "direct",
                "trace",
                "docs",
            )
        }
        metrics.update(
            unique_event=len(links),
            unique_domains=len({self.domains[k] for k in links}),
            **{"unique_" + n: len(group) for n, group in groups.items()},
        )
        trace = [self.get[k] for k in sorted(groups["trace"])]
        docs = [self.docs[k] for k in sorted(groups["docs"])]
        metrics.update(
            search_s=round(sum(r["elapsed_s"] for r in rows), 3),
            cpu_s=round(sum(r["cpu_s"] or 0 for r in rows), 3),
            peak_rss=max((r["peak_rss"] or 0 for r in rows), default=None),
            disk_bytes=sum(r["disk_bytes"] or 0 for r in rows),
            stream_bytes=sum(r["stream_bytes"] or 0 for r in rows),
            tokens_known=sum(r["tokens"] or 0 for r in rows),
            usage_count=sum(r["tokens"] is not None for r in rows),
            price=None,
            traffic=None,
            check_s=round(sum(x["elapsed"] for x in trace) + sum(x.get("parse_s", 0) for x in docs), 4),
            check_cpu_s=round(
                sum(x["cpu_s"] for x in trace) + sum(x.get("parse_cpu_s", 0) for x in docs), 4
            ),
            check_bytes=sum(x["bytes"] for x in trace),
        )
        v = metrics["unique_direct"]
        metrics["s_per_version"] = round((metrics["search_s"] + metrics["check_s"]) / v, 2) if v else None
        return metrics

    def pairs(self):
        result = {}
        for task in self.by["task"]:
            system = task["system"]
            if system not in ("S1", "S5") or task["status"] == "skipped":
                continue
            run = task["run_id"]
            key = run.rsplit("-", 1)[0]
            other = "S2" if system == "S1" else "S3"
            left = self.linksets[run, system]
            right = self.linksets.get((key + "-" + other, other))
            if right is None:
                continue
            m = self.find("model", run, system)[0]
            answer = {x["id"] for x in m["links"]}
            if system == "S5":
                ops = self.find("operation", run, system)
                hook = set().union(*(set(x["hook"].get("url_ids", [])) for x in ops))
                result[key + "-schema"] = dict(
                    model=len(answer),
                    stream=len(left),
                    same_run_hook=len(hook),
                    seen_in_stream=len(answer & left),
                    seen_in_hook=len(answer & hook),
                    added_to_hook=len(answer - hook),
                    omitted_from_hook=len(hook - answer),
                    hook_paired=sum(x["hook"]["paired"] for x in ops),
                    structured=m["structured"],
                    valid=m["valid"],
                )
            elif task["case_id"][0] in "AB":
                result[key + "-codex"] = dict(
                    exec=len(left),
                    server=len(right),
                    intersection=len(left & right),
                    union=len(left | right),
                    same_selected=self.audit[run, system]["tool"]
                    == self.audit[key + "-" + other, other]["tool"],
                )
        return result

    def summary(self):
        obj = {}
        actual = [r for r in self.cases if "calls" in r]
        for system in ("S1", "S2", "S3", "S4", "S5"):
            rows = [r for r in actual if r["system"] == system]
            groups = {k: [r for r in rows if r["case_id"].startswith(k)] for k in "ABCD"}
            baseline = [x for x in groups["A"] if x["rep"] == 1]
            groups.update(
                all=rows,
                base=baseline,
                strict=[x for x in baseline if x["verbatim"]],
                ru_html=[x for x in baseline if x["case_id"] in ("A1", "A3", "A4")],
                ru_pdf=[x for x in baseline if x["case_id"] == "A5"],
                static=[x for x in groups["C"] if x["case_id"] in ("C1", "C2")],
            )
            entry = {k: self.aggregate(g) for k, g in groups.items() if g}
            repeat = [self.linksets[x["run_id"], system] for x in rows if x["case_id"] == "A1"]
            if len(repeat) == 2:
                a, b = repeat
                entry["repeat"] = dict(
                    left=len(a),
                    right=len(b),
                    intersection=len(a & b),
                    union=len(a | b),
                    jaccard=round(len(a & b) / len(a | b), 4) if a | b else None,
                )
            versions = set().union(*(self.audit[x["run_id"], system]["direct"] for x in baseline))
            if system == "S1":
                comparison = versions
            if len(baseline) == 5:
                entry["extra_vs_S1"] = len(versions - comparison)
            obj[system] = entry
        for access in self.by["access"]:
            obj[access["system"]] = access
        obj["actual"] = self.aggregate([x for x in actual if x["system"] != "S4"])
        obj["batch"] = self.by["batch"][0]
        # The global check includes all shared links, including discoveries unique to S4.
        obj["cost_ledger"] = dict(
            search_seconds=obj["actual"]["search_s"],
            tokens=obj["actual"]["tokens_known"],
            verified_gets=len(self.get),
            response_bytes=sum(x["bytes"] for x in self.get.values()),
            seconds_http_and_parse=round(
                sum(x["elapsed"] for x in self.get.values())
                + sum(x.get("parse_s", 0) for x in self.docs.values()),
                4,
            ),
            cpu_http_and_parse=round(
                sum(x["cpu_s"] for x in self.get.values())
                + sum(x.get("parse_cpu_s", 0) for x in self.docs.values()),
                4,
            ),
            distinct_versions=len(
                {
                    d["sha256"]
                    for d in self.docs.values()
                    if d["view"] and d.get("context_review", {}).get("sufficient")
                }
            ),
            price=None,
        )
        obj["pairs"] = self.pairs()
        obj["environment"] = self.by["environment"][0]
        return obj

    def csv(self):
        buf = io.StringIO(newline="")
        keys = list(dict.fromkeys(k for row in self.cases for k in row))
        w = csv.DictWriter(buf, keys, lineterminator="\n")
        w.writeheader()
        w.writerows(self.cases)
        return buf.getvalue()


def build():
    m = Matrix(lines(ROOT / "receipts.jsonl"))
    return {OUTPUT: m.csv(), SUMMARY: json.dumps(m.summary(), ensure_ascii=False, indent=2) + "\n"}


if __name__ == "__main__":
    for p, s in build().items():
        write(p, s)
