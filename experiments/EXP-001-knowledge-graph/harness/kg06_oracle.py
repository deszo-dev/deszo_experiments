"""An independent P1 checker for D3. It only sees writes after a verified SEND."""

from collections import defaultdict
from fixtures.generate import P, SW, OTHER, ERP, ref, sha, encode
from fixtures.replay import CLASS, APPROVED, EMPTY
from harness.check import require
from harness.knowledge_oracle import decision, eligible_attempt, evidence_link, seconds


def identical(a, b):
    return {k: v for k, v in a.items() if k not in ("id", "snapshot", "versions")} == {
        k: v for k, v in b.items() if k not in ("id", "snapshot", "versions")
    }


def permitted_path(tables, product, q, now):
    """Only these two approved, directed D3 paths entail the requested class."""
    path = []
    for label, start, end, kind in [
        ("erp" if product == SW else "other", product, ERP, "instance_of"),
        ("enterprise", ERP, CLASS, "subclass_of"),
    ]:
        r = tables["relations"][label]
        require(
            r["src"] == start
            and r["dst"] == end
            and r["kind"] == kind
            and r["state"] == "approved"
            and r["version"] == 1
            and r["access"] == q["access"]
            and r["at"] <= q["snapshot"]
            and r["recorded_at"] <= now
            and r["valid_time"] == {"from": None, "to": None},
            "D3 relation",
        )
        path.append(label)
    return path


def attempt_action(a, q, now):
    if eligible_attempt(a, q, now):
        return dict(hold=a["id"])
    age = seconds(now) - seconds(a["finished"])
    require(age >= 0, "future attempt")
    if age >= P["search"]["attempt_ttl_seconds"]:
        why = "TTL_EXPIRED"
    elif a["result"] == "FAILED":
        require(age >= P["search"]["retry_backoff_seconds"], "unexpected backoff")
        why = "RETRY"
    elif not a["completed"]:
        why = "INCOMPLETE_ATTEMPT"
    elif None in (q["versions"]["A"], a["version"]):
        why = "VERSION_UNKNOWN"
    elif q["versions"]["A"] != a["version"]:
        why = "VERSION_CHANGED"
    else:
        raise ValueError("incompatible attempt outside D3")
    return dict(attempt=a["id"], reason=why)


class Timeline:
    def __init__(self, spec):
        self.docs = {
            k: {r["id"]: r for r in rows} for k, rows in spec["tables"].items()
        }
        self.clock = spec["policy"]["snapshots"]
        self.prior = defaultdict(list)
        self.position = 1

    def evaluate(self, q, arm):
        require(self.position == q["snapshot"], "snapshot order")
        if q["query"] in APPROVED:
            require(q["target"] == ref(APPROVED[q["query"]]), "alias binding")
        now = self.clock[f"K{self.position}"]
        sources = defaultdict(dict)
        stale = False
        attempts = []
        as_of = seconds(q["as_of"])
        for prior, write in self.prior[q["subject_id"]]:
            if arm == "none" or (arm == "exact" and not identical(prior, q)):
                continue
            if arm == "literal" and prior["query"] != q["query"]:
                continue
            a = write["attempts"][0]
            if a["result"] != "FOUND":
                if arm in ("exact", "graph_attempts"):
                    # All repeatable D3 searches of this subject have the same key.
                    require(identical(prior, q), "different negative key")
                    attempts.append(a)
                continue
            o = write["observations"][0]
            assertion = self.docs["assertions"][o["assertion"]]
            b = assertion["body"]
            obj = b["object"]["id"]
            indirect = (
                q["target"] == ref(CLASS)
                and obj in (SW, OTHER)
                and arm in ("graph", "graph_attempts")
            )
            if b["object"] != q["target"] and not indirect:
                continue
            e = self.docs["evidence"][o["evidence"]]
            v = self.docs["versions"][e["version"]]
            s = self.docs["sources"][v["source"]]
            obs = o["observed_as_of"]
            if not (
                b["subject_id"] == q["subject_id"]
                and b["predicate_id"] == q["predicate_id"]
                and b["predicate_version"] == q["predicate_version"]
                and b["qualifiers"]["scope"] == q["scope"]
                and b["modality"] == P["default_modality"]
                and b["access_scope"] == s["access"] == q["access"]
                and b["valid_time"] == {"from": None, "to": None}
                and b["polarity"] == "positive"
                and b["quantifier"] == "exact"
                and o["trust"] in P["evidence"]["admissible"]
                and max(assertion["at"], o["at"]) <= self.position
                and max(
                    assertion["recorded_at"],
                    o["recorded_at"],
                    v["fetched_at"],
                    o["discovered_at"],
                )
                <= now
                and obs["precision"] == "second"
                and seconds(obs["from"]) < seconds(obs["to"]) <= as_of + 1
            ):
                continue
            link = evidence_link(assertion, o, e, v, s)
            if seconds(obs["from"]) < as_of - P["max_age_days_inclusive"] * 86400:
                stale = True
            else:
                sources[obj].setdefault(s["origin"], link)
        for obj, origins in sorted(sources.items()):
            if len(origins) >= q["minimum"]:
                proof = list(origins.values())[: q["minimum"]]
                if ref(obj) == q["target"]:
                    return decision(q, "EXACT", proof, [], [])
                path = permitted_path(self.docs, obj, q, now)
                return decision(q, "SATISFIED", proof, path, ["R1", "R2", "R3"])
        state = "INSUFFICIENT_EVIDENCE" if sources else "STALE" if stale else "MISSING"
        action = attempt_action(attempts[-1], q, now) if attempts else {}
        return decision(q, state, [], [], [], **action)

    def advance(self, step, send):
        q, w = step["q"], step["write"]
        require(q["snapshot"] == self.position, "out of order")
        self.position += 1
        if not send:
            return 0
        a = w["attempts"][0]
        require(
            a["subject"] == q["subject_id"]
            and a["version"] == q["versions"]["A"]
            and a["started"] == self.clock[f"K{self.position-1}"]
            and a["started"] < a["finished"] < self.clock[f"K{self.position}"]
            and a["result"] in ("FOUND", EMPTY, "PARTIAL", "FAILED")
            and a["completed"] == (a["result"] in ("FOUND", EMPTY))
            and len(w.get("observations", [])) == int(a["result"] == "FOUND"),
            "D3 response",
        )
        added = 0
        for table, rows in w.items():
            for row in rows:
                if "at" in row:
                    require(
                        row["at"] == self.position
                        and row["recorded_at"] == a["finished"],
                        "publication time",
                    )
                doc = self.docs[table]
                if row["id"] in doc:
                    require(
                        table == "assertions" and doc[row["id"]]["body"] == row["body"],
                        "duplicate",
                    )
                    continue
                doc[row["id"]] = row
                added += len(encode(row))
        self.prior[q["subject_id"]].append((q, w))
        return added

    def records(self):
        return {
            k: dict(
                count=len(rows), sha256=sha(encode([rows[i] for i in sorted(rows)]))
            )
            for k, rows in self.docs.items()
        }


def verify_answer(state, step, arm, event):
    q = step["q"]
    actual = event["answer"]
    expected = state.evaluate(q, arm)
    if encode(actual) != encode(expected):
        changed = {
            k: (actual.get(k), expected.get(k))
            for k in set(actual) | set(expected)
            if actual.get(k) != expected.get(k)
        }
        raise ValueError(f"D3 {arm} K{state.position}: {changed}")
    gold = state.evaluate(q, "graph_attempts")
    sent = actual["dispatch"] == "SEND_A"
    require(gold["dispatch"] != "SEND_A" or sent, "unsafe suppression")
    require(actual["need_search"] or not gold["need_search"], "false closure")
    require(
        event["written"] == (step["write"]["attempts"][0]["id"] if sent else None),
        "write without send or lost write",
    )
    added = state.advance(step, sent)
    return gold, added
