"""Offline paired experiment. Public projections suffice; no network clients here."""

import csv
import io
import json
import math
from collections import Counter
from datetime import datetime

from core import (
    CASES,
    CFG,
    DEPTH,
    REPORT,
    ROOT,
    RULES,
    K,
    js,
    read,
    require,
    rows,
    unique_charges,
    write,
)

CSV = REPORT / "WDA-00B.csv"
A_IDS = [k for k in CASES if k[0] == "A"]
T_IDS = [k for k in CASES if k[0] == "T"]
N_IDS = [k for k in CASES if k[0] == "N"]
SPLITS = {
    "A": A_IDS,
    "T": T_IDS,
    "N": N_IDS,
    "HTML": [k for k in T_IDS if CASES[k]["format"] == "html"],
    "PDF": [k for k in T_IDS if CASES[k]["format"] == "pdf"],
    "known": [k for k in T_IDS if CASES[k].get("domain")],
    "hidden": [k for k in T_IDS if not CASES[k].get("domain")],
}
VIEWS = {"main": ("main", 1), "repeat": ("main", 2), "full": ("full", 1)}


def rnd(x):
    return round(x, 6)


def summed(rows, field):
    # Preserve the registered 3.11 addition order even on Python >= 3.12.
    # Changing the rounding of each historical sample would change the record.
    total = 0
    for row in rows:
        total += row.get(field) or 0
    return rnd(total)


def sign_test(w, losses):
    n = w + losses
    return min(1, 2 * sum(math.comb(n, i) for i in range(min(w, losses) + 1)) / (2**n)) if n else 1.0


def possibilities(a, b):
    # Unknown outcome of the same URL is shared, never independently imputed twice.
    if a["lower"] or b["lower"]:
        return {(x, y) for x in range(a["lower"], a["upper"] + 1) for y in range(b["lower"], b["upper"] + 1)}
    sa, sb = set(a["unknown_ids"]), set(b["unknown_ids"])
    pairs = {(0, 0)}
    if sa and sb:
        pairs.add((1, 1))
    if sa - sb:
        pairs.add((1, 0))
    if sb - sa:
        pairs.add((0, 1))
    return pairs


def paired(left, right):
    require([x["case"] for x in left] == [x["case"] for x in right], "unpaired")
    n = len(left)
    cnt = Counter()
    counts = {(0, 0)}
    for a, b in zip(left, right):
        p = possibilities(a, b)
        delta = {x - y for x, y in p}
        if a["upper"] != a["lower"] or b["upper"] != b["lower"]:
            cnt["unknown"] += 1
            if len(delta) == 1:
                cnt["same_unknown"] += 1
        else:
            cnt[{1: "win", -1: "loss", 0: "tie"}[next(iter(delta))]] += 1
        counts = {(w + (d == 1), losses + (d == -1)) for w, losses in counts for d in delta}
    diffs = [w - losses for w, losses in counts]
    return dict(
        n=n,
        win=cnt["win"],
        loss=cnt["loss"],
        tie=cnt["tie"],
        unknown=cnt["unknown"],
        same_unknown=cnt["same_unknown"],
        resolved=n - cnt["unknown"],
        min_delta=min(diffs),
        max_delta=max(diffs),
        min_pp=rnd(100 * min(diffs) / n),
        max_pp=rnd(100 * max(diffs) / n),
        p_known=sign_test(cnt["win"], cnt["loss"]),
        p_worst=max(sign_test(w, losses) for w, losses in counts),
        p_best=min(sign_test(w, losses) for w, losses in counts),
    )


def elapsed_window(events):
    return rnd(
        (
            datetime.fromisoformat(max(x["end"] for x in events))
            - datetime.fromisoformat(min(x["start"] for x in events))
        ).total_seconds()
    )


def cost_audit(data, charge):
    cost = [r["cost"] for r in data]
    total = summed(cost, "elapsed") + summed(data, "prep_s")
    docs = [x for x in charge if x["kind"] in ("fetch", "robots")]
    return dict(
        selection_s=rnd(total),
        selection_calls=sum("requested" in x for x in cost),
        selection_prep_s=summed(data, "prep_s"),
        selection_cpu_s=rnd(summed(cost, "cpu_s") + summed(data, "prep_cpu_s")),
        selection_tokens=summed(cost, "tokens"),
        tokens_unreported=sum(x.get("tokens") is None for x in cost),
        selection_stream_bytes=summed(cost, "stream_bytes"),
        selection_peak_rss=max((x.get("peak_rss") or 0 for x in cost), default=0) or None,
        gets=len(docs),
        robots=sum(x["kind"] == "robots" for x in docs),
        redirects=sum(x["status"] == "redirect" for x in docs),
        downloaded_bytes=summed(docs, "bytes"),
        verify_s=summed(charge, "elapsed"),
        fetch_s=summed(docs, "elapsed"),
        parse_s=summed([x for x in charge if x["kind"] == "parse"], "elapsed"),
        network_over_timeout=sum(x["elapsed"] > CFG["fetch_timeout_s"] for x in docs),
        verify_cpu_s=summed(charge, "cpu_s"),
        copy_bytes=summed(charge, "disk_bytes"),
    )


class Experiment:
    def __init__(self):
        self.search = {r["case_id"]: r for r in rows(ROOT / "snapshots.jsonl")}
        self.pick = {
            (x["depth"], x["repeat"], x["case_id"], x["strategy"]): x for x in rows(ROOT / "choices.jsonl")
        }
        self.docs = {r["source_id"]: r for r in rows(ROOT / "documents.jsonl")}
        self.scope = {(r["case_id"], r["source_id"]): r["access"] for r in rows(ROOT / "scope.jsonl")}
        ops = rows(ROOT / "operations.jsonl")
        self.ops = {r["operation_id"]: r for r in ops if r["kind"] != "batch"}
        self.batch = next(r for r in ops if r["kind"] == "batch")
        self.h = rows(ROOT / "history.jsonl")
        self.trials = {}

    def decision(self, case, sid):
        state = self.scope.get((case, sid))
        if state == "accepted":
            return self.docs[sid]["decisions"][case]["state"]
        if state:
            return "no"
        return "unverified"

    def charges(self, ids):
        return unique_charges(
            self.ops,
            [
                self.docs[i]["trace"] + ([self.docs[i]["parse_id"]] if self.docs[i]["parse_id"] else [])
                for i in ids
            ],
        )

    def trial(self, key):
        if key in self.trials:
            return self.trials[key]
        depth, rep, c, u = key
        row = self.pick[key]
        picks = row["picks"]
        ids = [x["id"] for x in picks]
        policy = [x["id"] for x in picks if x["permitted"]]
        approved = [i for i in policy if self.scope[c, i] == "accepted"]
        docs = [self.docs[i] for i in approved]
        fetched = [x for x in docs if x["http"] == 200 and x["sha256"]]
        usable = [x for x in approved if self.decision(c, x) == "yes"]
        versions = sorted({self.docs[x]["sha256"] for x in usable})
        unknown = [x for x in approved if self.decision(c, x) == "unknown"]
        if row["outcome"] not in (
            "chosen",
            "abstained",
            "empty_pool",
            "invalid_shape",
            "invalid_json",
            "unknown_id",
            "duplicate_id",
            "too_many",
            "no_snapshot_empty",
        ):
            unknown.append(
                ("snapshot-" + c) if row["outcome"].startswith("no_snapshot_") else row["operation_id"]
            )
        snapshot = self.search[c]
        window = snapshot["items"][: DEPTH[depth]]
        distinct = [x for x in window if x["id"] and x["pos"] == x["first"]]
        eligible = [x["id"] for x in distinct if x["permitted"]]
        available = {i for i in eligible if self.decision(c, i) == "yes"}
        pre = set(row["pool"])
        entry = dict(
            dataset="P",
            series=depth,
            repeat=rep,
            case=c,
            group=c[0],
            strategy=u,
            format=CASES[c]["format"],
            known_domain=int("domain" in CASES[c]),
            snapshot_id=row["snapshot_id"],
            operation_id=row["operation_id"],
            status=row["outcome"],
            positions=len(window),
            unique=len(distinct),
            filtered=len(eligible),
            pool=len(pre),
            selected=len(picks),
            inside=len(policy),
            denied_after=len(ids) - len(policy),
            outside_issuer=len(policy) - len(approved),
            approved=len(approved),
            empty_slots=K - len(ids),
            not_submitted=K - len(approved),
            retrieved=len(fetched),
            readable=sum(bool(x["view"]) and x["status"] == "ok" for x in fetched),
            verified_urls=len(usable),
            usable_versions=len(versions),
            selection=ids,
            source_positions=[x["pos"] for x in picks],
            verified=usable,
            versions=versions,
            unresolved=len(unknown),
            unknown_ids=unknown,
            lower=int(bool(usable)),
            upper=int(bool(usable or unknown)),
            proposed_false=int(c in N_IDS and bool(ids)),
            admitted_false=int(c in N_IDS and bool(usable)),
            abstained=int(row["outcome"] == "abstained"),
            pre_loss=len(available - pre) if u == "U6" else None,
            final_loss=len((available & pre) - set(ids)) if u == "U6" else None,
            check_ids=approved,
            search_s=snapshot["search"]["elapsed"],
            search_tokens=snapshot["search"]["tokens"],
            **cost_audit([row], self.charges(approved)),
        )
        self.trials[key] = entry
        return entry

    def group(self, series, ids, u):
        return [self.trial((*VIEWS[series], c, u)) for c in ids]

    def aggregate(self, series, ids, u):
        results = self.group(series, ids, u)
        data = [self.pick[*VIEWS[series], c, u] for c in ids]
        searches = [self.search[c]["search"] for c in ids]
        versions = {h for r in results for h in r["versions"]}
        sources = sorted({s for r in results for s in r["check_ids"]})
        stats = cost_audit(data, self.charges(sources))
        total = rnd(summed(searches, "elapsed") + stats["selection_s"] + stats["verify_s"])
        lower = summed(results, "lower")
        tokens = summed(searches, "tokens") + stats["selection_tokens"]
        cpu = rnd(summed(searches, "cpu_s") + stats["selection_cpu_s"] + stats["verify_cpu_s"])
        units = {
            name: {
                metric: rnd(value / n) if n else None
                for metric, value in (
                    ("tokens", tokens),
                    ("cpu_s", cpu),
                    ("gets", stats["gets"]),
                    ("bytes", stats["downloaded_bytes"]),
                    ("elapsed", total),
                )
            }
            for name, n in (("per_closed", lower), ("per_version", len(versions)))
        }
        flds = [
            "positions",
            "unique",
            "filtered",
            "pool",
            "selected",
            "inside",
            "denied_after",
            "outside_issuer",
            "approved",
            "empty_slots",
            "not_submitted",
            "retrieved",
            "readable",
            "verified_urls",
            "lower",
            "upper",
            "unresolved",
            "proposed_false",
            "admitted_false",
            "abstained",
            "pre_loss",
            "final_loss",
        ]
        return dict(
            n=len(results),
            **{k: summed(results, k) for k in flds},
            distinct_versions=len(versions),
            state_counts=dict(Counter(r["status"] for r in results)),
            **stats,
            search_s=summed(searches, "elapsed"),
            search_tokens=summed(searches, "tokens"),
            search_cpu_s=summed(searches, "cpu_s"),
            search_stream_bytes=summed(searches, "stream_bytes"),
            search_peak_rss=max(x.get("peak_rss") or 0 for x in searches),
            disk_projection_bytes=sum(
                len(
                    (json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()
                )
                for x in [self.search[c] for c in ids] + data
            ),
            total_s=total,
            total_tokens=tokens,
            total_cpu_s=cpu,
            **units,
            s_per_case=rnd(total / lower) if lower else None,
            s_per_version=rnd(total / len(versions)) if versions else None,
            price=None,
        )

    def calibration(self):
        counts = {u: self.aggregate("main", A_IDS, u)["lower"] for u in RULES[:4]}
        return dict(counts=counts, chosen=max(counts, key=counts.get), criterion="closed_desc_then_number")

    def repeatability(self, u, ids):
        scores = []
        blank = 0
        for a, b in zip(self.group("main", ids, u), self.group("repeat", ids, u)):
            x, y = set(a["selection"]), set(b["selection"])
            if x | y:
                scores.append(len(x & y) / len(x | y))
            else:
                blank += 1
        return dict(
            n=len(ids),
            empty_pairs=blank,
            equal_nonempty=sum(v == 1 for v in scores),
            jaccard=rnd(sum(scores) / len(scores)) if scores else None,
        )

    def comparison(self, series, u, v):
        return {
            k: paired(self.group(series, cs, u), self.group(series, cs, v))
            for k, cs in SPLITS.items()
            if k not in ["A", "N"]
        }

    def all_costs(self):
        search = [x["search"] for x in self.search.values()]
        choices = list(self.pick.values())
        return dict(
            searches=len(search),
            search_window_s=elapsed_window(search),
            rank_window_s=elapsed_window([x["cost"] for x in choices]),
            search_to_last_choice_s=elapsed_window(search + [x["cost"] for x in choices]),
            total_tokens=summed(search, "tokens") + summed([x["cost"] for x in choices], "tokens"),
            search_actions=summed(search, "actions"),
            rank_attempts=sum("requested" in x["cost"] for x in choices),
            search_s=summed(search, "elapsed"),
            search_cpu_s=summed(search, "cpu_s"),
            search_tokens=summed(search, "tokens"),
            search_stream_bytes=summed(search, "stream_bytes"),
            search_peak_rss=max(x["peak_rss"] or 0 for x in search),
            search_private_bytes=sum(x["local_bytes"] for x in self.search.values()),
            projection_bytes=sum(
                len(read(ROOT / n).encode())
                for n in [
                    "snapshots.jsonl",
                    "choices.jsonl",
                    "documents.jsonl",
                    "operations.jsonl",
                    "scope.jsonl",
                ]
            ),
            **cost_audit(choices, list(self.ops.values())),
            batch=self.batch,
            money=None,
            provider_bytes=None,
            reason="not_metered",
            usage=js(ROOT / "usage.json"),
        )

    def summary(self):
        best = self.calibration()
        require(best == js(ROOT / "calibration.json"), "calibration mismatch")
        m = dict(
            calibration=best, costs=self.all_costs(), repeatability={}, summary={}, pairs={}, historical={}
        )
        for src in ("S1", "S2"):
            data = [r for r in self.h if r["system"] == src]
            m["historical"][src] = dict(
                tasks=len(data),
                positions=summed(data, "positions"),
                unique=sum(len(r["unique"]) for r in data),
                allowed=sum(len(r["allowed"]) for r in data),
                diagnostic=sum(len(r["diagnostic"]) for r in data),
                closed=summed(data, "closed"),
            )
        for u in RULES:
            m["repeatability"][u] = {
                k: self.repeatability(u, vs) for k, vs in SPLITS.items() if k in ("A", "T", "N")
            }
        for view in VIEWS:
            m["summary"][view] = {
                g: {u: self.aggregate(view, ids, u) for u in RULES} for g, ids in SPLITS.items()
            }
            pairs = (
                [(x, "U1") for x in RULES[1:]]
                + list(zip(RULES[2:], RULES[1:]))
                + [(x, best["chosen"]) for x in RULES[4:]]
            )
            m["pairs"][view] = {a + "-" + b: self.comparison(view, a, b) for a, b in pairs}
        m["verdicts"] = verdicts(m)
        return m

    def csv(self):
        historical = [
            dict(
                dataset="H",
                strategy="U1",
                case=x["case_id"],
                repeat=1,
                series=x["system"],
                positions=x["positions"],
                unique=len(x["unique"]),
                selected=len(x["picks"]),
                approved=len(x["allowed"]),
                selection=x["picks"],
                verified=x["good"],
                lower=x["closed"],
                diagnostic_only=len(x["diagnostic"]),
                new_unknown=len(x["unobserved"]),
            )
            for x in self.h
        ]
        records = historical + [self.trial(k) for k in self.pick]
        out = io.StringIO(newline="")
        writer = csv.DictWriter(out, list(dict.fromkeys(k for x in records for k in x)), lineterminator="\n")
        writer.writeheader()
        for row in records:
            writer.writerow({k: " ".join(map(str, v)) if isinstance(v, list) else v for k, v in row.items()})
        return out.getvalue()


def verdicts(m):
    statuses = {}
    best = m["calibration"]["chosen"]
    totals = m["summary"]["main"]["T"]
    pairs = m["pairs"]["main"]
    for u in RULES:
        if m["summary"]["main"]["N"][u]["admitted_false"]:
            statuses[u] = ["FAIL", "false_admission"]
            continue
        if u == "U1":
            statuses[u] = ["PASS", "baseline_replay"]
            continue
        refs = list(dict.fromkeys(["U1"] + ([best] if u in ("U5", "U6") else [])))
        fail = []
        undecided = []
        for v in refs:
            comp = pairs[u + "-" + v]
            t = comp["T"]
            if t["resolved"] < CFG["min_pairs"]:
                undecided.append("insufficient_pairs_" + v)
            gain = math.ceil(CFG["gain"] * t["n"])
            if t["max_delta"] < gain:
                fail.append("gain_" + v)
            elif t["min_delta"] < gain:
                undecided.append("gain_" + v)
            if t["p_best"] > CFG["alpha"]:
                fail.append("sign_test_" + v)
            elif t["p_worst"] > CFG["alpha"]:
                undecided.append("sign_test_" + v)
            for name in ("HTML", "PDF", "known", "hidden"):
                if comp[name]["max_delta"] < -CFG["max_group_loss"]:
                    fail.append(name + "_loss_" + v)
                elif comp[name]["min_delta"] < -CFG["max_group_loss"]:
                    undecided.append(name + "_loss_" + v)
            for field, limit in [
                ("selection_s", "extra_seconds_per_case"),
                ("selection_tokens", "extra_tokens_per_case"),
            ]:
                if totals[u][field] - totals[v][field] > CFG[limit] * t["n"]:
                    fail.append(field + "_" + v)
        if any(x.startswith("insufficient") for x in undecided):
            statuses[u] = ["INCONCLUSIVE", *undecided, *fail]
        elif fail:
            statuses[u] = ["FAIL", *fail]
        elif undecided:
            statuses[u] = ["INCONCLUSIVE", *undecided]
        else:
            statuses[u] = ["PASS", "thresholds_met"]
    return statuses


def build():
    exp = Experiment()
    return {
        CSV: exp.csv(),
        ROOT / "metrics.json": json.dumps(exp.summary(), ensure_ascii=False, indent=2) + "\n",
    }


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--calibrate"]:
        write(ROOT / "calibration.json", Experiment().calibration(), exclusive=True)
    else:
        for file, data in build().items():
            write(file, data)
