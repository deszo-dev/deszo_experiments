"""Independent causal check of one KG-07D worker trajectory.

Only the single-source, positive, existential profile in source.timeline is
supported. Optional preverified receipt references are limited to incomplete
attempts. No network, worker/DB calls, source generation or cross-arm state.
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
import json
import re
import sys

KG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KG.parent))
from fixtures.generate import P, encode, sha  # noqa: E402
from harness.knowledge_oracle import decision, evidence_link, seconds  # noqa: E402

SEED = json.loads((KG / "seed.json").read_bytes())
ACL = SEED["scope"]
TABLES = (
    "entities",
    "concepts",
    "predicates",
    "relations",
    "assertions",
    "sources",
    "versions",
    "evidence",
    "observations",
    "events",
    "attempts",
    "certificates",
    "archive",
)
EMPTY = "NOT_FOUND_WITHIN_SCOPE"
GRAPH = {"A3", "A4", "A3-no-attempts"}


class _Mismatch(ValueError):
    """The argument is a trusted field path, never data from a trace."""


def _check(ok, field):
    if not ok:
        raise _Mismatch(field)


def _same(value, expected, path):
    _check(type(value) is type(expected), path)
    if isinstance(expected, dict):
        for key, item in expected.items():
            _check(key in value, f"{path}.{key}")
            _same(value[key], item, f"{path}.{key}")
        _check(len(value) == len(expected), path + ".extra")
    elif isinstance(expected, list):
        _check(len(value) == len(expected), path + ".length")
        for i, item in enumerate(expected):
            _same(value[i], item, f"{path}[{i}]")
    else:
        _check(value == expected, path)


def _hash(value):
    return sha(encode(value))


def _without(row, *keys):
    return {k: v for k, v in row.items() if k not in keys}


def _cache(q):
    return encode(_without(q, "id", "snapshot", "versions"))


def _window(stamp):
    end = datetime.fromisoformat(stamp) + timedelta(seconds=1)
    return {
        "precision": "second",
        "from": stamp,
        "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _key(q, ontology):
    keys = (
        "subject_id",
        "predicate_id",
        "predicate_version",
        "scope",
        "target",
        "as_of",
        "access",
        "minimum",
        "coverage",
        "threshold",
        "required",
        "historical",
        "catalog",
    )
    return {k: q[k] for k in keys} | dict(
        policy=P["revision"],
        ontology=ontology,
        rules=P["ruleset"],
        modality=P["default_modality"],
        polarity="positive",
    )


def _fingerprint(q):
    return _hash(["web:v1", q["query"], q["language"], "RU", "default", "rank:v1"])


def _edge(finish):
    # Independently bind the one possible registry change to the pinned KG-07C
    # document and its byte range. An arbitrary 'review:' prefix is not enough.
    root = KG / "registry/inputs"
    raw = (root / "lab.json").read_bytes()
    _check(
        sha(raw) == json.loads((root / "pins.json").read_bytes())["lab.json"], "lab.pin"
    )
    case = json.loads(raw)
    fragment = case["source"]["text"].encode()
    p = case["proposal"] | dict(
        access=ACL,
        schema="RegistryProposal/1",
        state="PROPOSED",
        reviewer=None,
        fragment=fragment.decode(),
        source_sha256=sha(fragment),
        fragment_sha256=sha(fragment),
        locator=[0, len(fragment)],
    )
    ident = _hash(p)
    return {
        k: p[k] for k in ("kind", "src", "dst", "scope", "version", "access")
    } | dict(
        id=ident,
        at=2,
        state="approved",
        provenance="review:" + ident,
        recorded_at=finish,
        valid_time={"from": _window(p["valid_from"]), "to": _window(p["valid_to"])},
    )


def _path(relations, item, q):
    target = q["target"]["id"]
    if item == target:
        return []
    if q["target"]["kind"] != "concept_ref":
        return None
    paths, seen = deque([(item, [])]), {item}
    while paths:
        node, edges = paths.popleft()
        kind = "subclass_of" if node.startswith("class:") else "instance_of"
        for r in sorted(relations, key=lambda x: x["id"]):
            if (
                r["src"] != node
                or r["kind"] != kind
                or r["state"] != "approved"
                or r["access"] != q["access"]
                or r["scope"] != q["scope"]
                or r["at"] > q["snapshot"]
                or r["dst"] in seen
            ):
                continue
            start, end = (r["valid_time"][key] for key in ("from", "to"))
            if (start and start["from"] > q["as_of"]) or (
                end and end["from"] <= q["as_of"]
            ):
                continue
            _check(len(edges) < P["max_hierarchy_edges"], "path.depth")
            if r["dst"] == target:
                return edges + [r]
            seen.add(r["dst"])
            paths.append((r["dst"], edges + [r]))
    return None


def _attempts(history, q, ontology, now):
    fallback = {}
    # Two incomplete responses may be recorded in the same second. The more
    # recent completion wins and equal completion times use ascending ID.
    for previous, attempt, _ in sorted(
        history, key=lambda entry: (-seconds(entry[1]["finished"]), entry[1]["id"])
    ):
        if attempt["result"] == "FOUND":
            continue
        age = seconds(now) - seconds(attempt["finished"])
        _check(age >= 0 and previous["snapshot"] < q["snapshot"], "attempt.future")
        if age >= P["search"]["attempt_ttl_seconds"]:
            why = "TTL_EXPIRED"
        elif attempt["fingerprint"] != _fingerprint(q):
            why = "QUERY_MISMATCH"
        elif attempt["key"] != _key(q, ontology):
            why = "ATTEMPT_MISMATCH"
        elif attempt["result"] == "FAILED":
            why = "BACKOFF" if age < P["search"]["retry_backoff_seconds"] else "RETRY"
        elif not attempt["completed"] or attempt["outcome"] != EMPTY:
            why = "INCOMPLETE_ATTEMPT"
        elif None in (attempt["version"], q["versions"]["A"]):
            why = "VERSION_UNKNOWN"
        elif attempt["version"] != q["versions"]["A"]:
            why = "VERSION_CHANGED"
        else:
            return {"hold": attempt["id"]}
        if not fallback:
            fallback = dict(reason=why, attempt=attempt["id"])
        if why in ("VERSION_UNKNOWN", "VERSION_CHANGED"):
            break
    return fallback


def _document(packet, q, i, finish):
    a, o, e, v, s = (
        packet[k][0]
        for k in ("assertions", "observations", "evidence", "versions", "sources")
    )
    link = evidence_link(a, o, e, v, s)
    item = link["object"]["id"]
    _check(item in SEED["products"] + SEED["concepts"], "write.object")
    concept = item in SEED["concepts"]
    body = dict(
        subject_id=q["subject_id"],
        schema_version=P["schema"],
        predicate_id=q["predicate_id"],
        predicate_version=q["predicate_version"],
        qualifiers={"scope": q["scope"]},
        access_scope=ACL,
        object=dict(id=item, kind="concept_ref" if concept else "entity_ref"),
        quantifier="exists" if concept else "exact",
        modality="asserted_actual",
        polarity="positive",
        valid_time={"from": None, "to": None},
        event_at=None,
    )
    _same(a["body"], body, "write.assertions.body")
    date = o["observed_as_of"]["from"]
    claim = dict(
        subject=q["subject_id"],
        predicate=q["predicate_id"],
        object=item,
        scope=q["scope"],
        date=date,
        origin=s["origin"],
        modality="asserted_actual",
        polarity="positive",
    )
    text = "Синтетический документ. " + encode(claim).decode()
    _check(
        v["content"] == text and date <= q["as_of"] and s["origin"], "write.document"
    )
    _same(o["observed_as_of"], _window(date), "write.date")
    label = f"kg07-{i:04}"
    _check(
        o["check_id"] == label
        and o["method"] == "controlled_grammar@1"
        and o["trust"] == "direct_verified"
        and o["discovered_at"] == v["fetched_at"] == finish,
        "write.observation",
    )
    _check(
        e["locator"] == [0, len(text.encode())]
        and e["language"] == "ru"
        and s["access"] == ACL
        and s["id"] == "src:" + label
        and s["uri"] == "fixture://" + s["id"]
        and s["retention"] == "synthetic"
        and v["published_at"] is None
        and s["catalog"] is None,
        "write.source",
    )
    return link


def _live(receipt, step, i, status, start, finish):
    """Check the binding to source.actual() references, not the external documents."""
    _check(status in ("PARTIAL", "FAILED"), "receipt.status")
    for field in ("request", "response"):
        _check(re.fullmatch(r"[0-9a-f]{64}", receipt[field]), "receipt." + field)
    expected = dict(
        request=receipt["request"],
        response=receipt["response"],
        status=status,
        start=start,
        finish=finish,
        version=None,
        available=i + 2,
        document=None,
        query=step["q"]["query"],
        complete=False,
    )
    _same(receipt, expected, "receipt")
    _check(_hash(receipt) == step["receipt"], "receipt.id")


def _packet(step, i, ontology, start, cutoff, live_receipts):
    """Only called after SEND_A has been established independently and verified."""
    q, packet = step["q"], step["write"]
    attempt = packet["attempts"][0]
    status = attempt["result"]
    _check(status in ("FOUND", EMPTY, "FAILED", "PARTIAL", "CANCELLED"), "write.status")
    hit, complete = status == "FOUND", status in ("FOUND", EMPTY)
    fields = {"attempts"}
    if hit:
        fields.update(("assertions", "observations", "sources", "versions", "evidence"))
        if i == 0:
            fields.add("relations")
    _check(
        packet.keys() == fields and all(len(v) == 1 for v in packet.values()),
        "write.tables",
    )
    finish = attempt["finished"]
    _check(start <= finish <= cutoff, "write.availability")
    if live_receipts is not None:
        _live(live_receipts[i], step, i, status, start, finish)
    expected = dict(
        id=f"attempt:kg07:{i:04}",
        subject=q["subject_id"],
        key=_key(q, SEED["version"]),
        access=ACL,
        channel="web",
        fingerprint=_fingerprint(q),
        part="A",
        source="A",
        version=q["versions"]["A"],
        result=status,
        completed=complete,
        finished=finish,
        started=start,
        recorded_at=finish,
        at=i + 2,
        group=None,
        cost=None if live_receipts is not None else 0,
        query=q["query"],
        language=q["language"],
        error="timeout" if status == "FAILED" else None,
        outcome=status,
        bounds=[0, 10],
        items=[],
    )
    _same(attempt, expected, "write.attempt")
    for table in ("relations", "observations", "assertions"):
        for r in packet.get(table, []):
            _check(r["at"] == i + 2 and r["recorded_at"] == finish, "write.position")
    link = _document(packet, q, i, finish) if hit else None
    if "relations" in packet:
        _same(packet["relations"][0], _edge(finish), "write.relation")
        _check(
            packet["relations"][0]["src"] == link["object"]["id"],
            "write.relation.basis",
        )
    if live_receipts is None:
        # Synthetic unknown-version sensitivity masks the version in q,
        # never in the underlying receipt.
        versions = (
            [attempt["version"]]
            if attempt["version"] is not None
            else ["v1", "v2", None]
        )
        receipt = dict(
            status=status,
            available=i + 2,
            query=q["query"],
            complete=complete,
            document=packet["versions"][0]["content"] if hit else None,
            origin=link["origin"] if hit else f"lab-origin-{i}",
        )
        _check(
            any(_hash(receipt | {"version": v}) == step["receipt"] for v in versions),
            "receipt.id",
        )
    stored = attempt | {"key": _key(q, ontology)}
    return packet | {"attempts": [stored]}, link


class _Trace:
    def __init__(self, spec, live_receipts=None):
        self.live_receipts = live_receipts
        if live_receipts is not None:
            _check(len(live_receipts) == len(spec["steps"]), "receipts.length")
        self.arm = spec["arm"]
        _check(self.arm in GRAPH | {"A0", "A1", "A2"}, "arm")
        self.clock = spec["policy"]["snapshots"]
        _same(
            _without(spec["policy"], "snapshots"),
            _without(P, "snapshots", "time_vectors")
            | dict(access_scope=ACL, ontology=SEED["version"]),
            "policy",
        )
        tables = spec["tables"]
        _check(tables.keys() == set(TABLES), "tables")
        self.docs = {name: {row["id"]: row for row in tables[name]} for name in TABLES}
        _check(
            all(len(rows) == len(tables[name]) for name, rows in self.docs.items())
            and all(not tables[name] for name in TABLES[4:]),
            "tables.initial",
        )
        self.subjects = {e["id"] for e in tables["entities"] if e["kind"] == "company"}
        _check(
            all(
                v.startswith("fixture:")
                or (live_receipts is not None and v.startswith("ru:inn:"))
                for v in self.subjects
            ),
            "subject.namespace",
        )
        _check(
            set(self.docs["entities"]) == self.subjects | set(SEED["products"])
            and set(self.docs["concepts"]) == set(SEED["concepts"])
            and set(self.docs["predicates"]) == {p + "@1" for p in SEED["predicates"]},
            "tables.registry",
        )
        _check(len(tables["relations"]) == len(SEED["edges"]), "tables.relations")
        for name, src, dst, kind in SEED["edges"]:
            edge = self.docs["relations"][name]
            _same(
                edge,
                dict(
                    id=name,
                    src=src,
                    dst=dst,
                    kind=kind,
                    at=1,
                    state="approved",
                    version=1,
                    scope="production_department",
                    access=ACL,
                    provenance=SEED["version"],
                    recorded_at=P["snapshots"]["K1"],
                    valid_time={"from": None, "to": None},
                ),
                "tables.edge",
            )
        self.history = defaultdict(list)
        self.records, self.deliveries = [], []
        self.ontology = SEED["version"]

    def evaluate(self, q, after=False):
        history = self.history[q["subject_id"]]
        if self.arm == "A0":
            history = [
                entry for entry in history if after and entry[1]["at"] == q["snapshot"]
            ]
        elif self.arm == "A1":
            key = _cache(q)
            history = [entry for entry in history if _cache(entry[0]) == key]
        origins = defaultdict(dict)
        witnesses = {}
        stale = set()
        as_of = seconds(q["as_of"])
        for _, _, link in history:
            if not link:
                continue
            body = self.docs["assertions"][link["assertion"]]["body"]
            if (
                body["predicate_id"] != q["predicate_id"]
                or body["predicate_version"] != q["predicate_version"]
                or body["qualifiers"]["scope"] != q["scope"]
            ):
                continue
            item = link["object"]["id"]
            if self.arm not in GRAPH and item != q["target"]["id"]:
                continue
            path = _path(self.docs["relations"].values(), item, q)
            if path is None:
                continue
            obs = self.docs["observations"][link["observation"]]
            when = seconds(obs["observed_as_of"]["from"])
            if when > as_of:
                continue
            if when < as_of - P["max_age_days_inclusive"] * 86400:
                stale.add(link["assertion"])
                continue
            witnesses[link["assertion"]] = (item, path)
            # check_id is monotone in this fixture, so first per origin is the SQL witness.
            origins[link["assertion"]].setdefault(link["origin"], link)
        eligible = [
            (item, aid, path)
            for aid, (item, path) in witnesses.items()
            if len(origins[aid]) >= q["minimum"]
        ]
        if eligible:
            _, aid, path = min(eligible)
            proof = list(origins[aid].values())[: q["minimum"]]
            rules = {"R3"} if path else set()
            rules.update("R1" if e["kind"] == "subclass_of" else "R2" for e in path)
            result = decision(
                q,
                "SATISFIED" if path else "EXACT",
                proof,
                [r["id"] for r in path],
                sorted(rules),
            )
        else:
            # Fresh corroboration replaces stale support of the same assertion.
            # A different stale candidate still precedes weak evidence in P1.
            state = "INSUFFICIENT_EVIDENCE" if origins else "MISSING"
            if stale - origins.keys():
                state = "STALE"
            options = (
                {}
                if self.arm == "A3-no-attempts"
                else _attempts(
                    history, q, self.ontology, self.clock[f"K{q['snapshot']}"]
                )
            )
            result = decision(q, state, [], [], [], **options)
            if result["reason"] == "BACKOFF":
                result["dispatch"] = result["parts"][0]["action"] = "DEFER_RETRY"
        result["ontology"] = self.ontology
        result["id"] = _hash(_without(result, "id"))
        return result

    def publish(self, step, i, prior):
        q = step["q"]
        sent = prior["dispatch"] == "SEND_A"
        added, receipt = [], None
        if sent and self.live_receipts is not None:
            _check(step["write"] is not None, "receipt.absent")
        if sent and step["write"] is not None:
            packet, link = _packet(
                step,
                i,
                self.ontology,
                self.clock[f"K{i + 1}"],
                self.clock[f"K{i + 2}"],
                self.live_receipts,
            )
            for name in TABLES:
                if name == "relations" and self.arm != "A4":
                    continue
                for row in packet.get(name, []):
                    key = row["id"]
                    if key in self.docs[name]:
                        _check(
                            name == "assertions"
                            and row["body"] == self.docs[name][key]["body"],
                            "write.collision",
                        )
                        continue
                    self.docs[name][key] = row
                    added.append([name, key])
                    if name == "relations":
                        self.ontology = "O_growth/2"
            self.history[q["subject_id"]].append((q, packet["attempts"][0], link))
            receipt = dict(
                id=step["receipt"],
                position=i + 2,
                changes=_hash(added),
                payload=_hash(packet),
            )
            self.deliveries.append(receipt)
        after = self.evaluate(step["next"], True)
        record = dict(
            id=q["id"],
            access=q["access"],
            prior=prior,
            after=after,
            facts=prior["proof"] + after["proof"],
            delivery=receipt,
            missing_response=sent and receipt is None,
        )
        self.records.append(record)
        return record, added

    def summary(self):
        records = {
            name: dict(count=len(rows), sha256=_hash([rows[k] for k in sorted(rows)]))
            for name, rows in self.docs.items()
        }
        return dict(
            event="trajectory",
            historical=len(self.records),
            records=records,
            decisions=_hash(sorted(self.records, key=lambda a: a["id"])),
            deliveries=_hash(self.deliveries),
        )


def _count(value):
    return type(value) is int and value >= 0


def _usage(usage, path):
    _check(usage.keys() == {"peak_bytes", "current_bytes", "cpu_us"}, path)
    for key in ("peak_bytes", "current_bytes", "cpu_us"):
        _check(usage[key] is None or _count(usage[key]), f"{path}.{key}")


def _events(raw):
    if isinstance(raw, dict):
        _check(
            {"steps", "trajectory"}
            <= raw.keys()
            <= {"steps", "trajectory", "complete"},
            "events",
        )
        raw = [*raw["steps"], raw["trajectory"]] + (
            [raw["complete"]] if "complete" in raw else []
        )
    _check(isinstance(raw, list) and raw, "events")
    if raw[-1].get("event") == "complete":
        if "guards" in raw[-1]:
            _check(raw[-1].keys() == {"event", "usage", "guards"}, "complete")
            _check(
                raw[-1]["guards"]["partial_revokes"] in (0, 5),
                "complete.guards.partial_revokes",
            )
            _same(
                raw[-1]["guards"],
                dict(
                    unsealed_entity_hidden=True,
                    closed_identity_sqlstate="23514",
                    partial_revokes=raw[-1]["guards"]["partial_revokes"],
                ),
                "complete.guards",
            )
        else:
            _check(raw[-1].keys() == {"event", "usage"}, "complete")
        _usage(raw[-1]["usage"], "complete.usage")
        raw = raw[:-1]
    return raw


def _query(trace, step, i):
    q = step["q"]
    _check(
        q.keys()
        == {
            "id",
            "subject_id",
            "predicate_id",
            "predicate_version",
            "scope",
            "target",
            "as_of",
            "access",
            "minimum",
            "coverage",
            "parts",
            "channel",
            "query",
            "language",
            "versions",
            "budget",
            "snapshot",
            "threshold",
            "required",
            "catalog",
            "historical",
            "timeout_ms",
            "projection",
        }
        and q["target"].keys() == {"id", "kind"},
        "q.fields",
    )
    _check(
        _count(q["snapshot"])
        and _count(q["minimum"])
        and _count(q["threshold"])
        and _count(q["predicate_version"])
        and isinstance(q["query"], str)
        and isinstance(q["as_of"], str)
        and (q["versions"]["A"] is None or isinstance(q["versions"]["A"], str))
        and q["timeout_ms"] is None,
        "q.types",
    )
    if trace.live_receipts is not None:
        _check(q["versions"] == {"A": None}, "q.version")
    _check(q["snapshot"] == i + 1 and q["id"] == _hash(_without(q, "id")), "q.id")
    _check(q["subject_id"] in trace.subjects and q["access"] == ACL, "q.subject")
    _check(
        q["parts"] == ["A"]
        and q["channel"] == "web"
        and q["versions"].keys() == {"A"}
        and q["language"] == "ru"
        and q["coverage"] == "exists"
        and q["historical"] is None
        and q["catalog"] is None
        and q["projection"] is None
        and q["budget"] == 10
        and q["threshold"] == 1
        and q["required"] == []
        and q["minimum"] >= 1
        and q["predicate_version"] == 1
        and q["predicate_id"] in SEED["predicates"]
        and q["scope"] in ("production_department", "sales_department"),
        "q.profile",
    )
    obj = q["target"]["id"]
    _check(
        obj in SEED["products"] + SEED["concepts"]
        and q["target"]["kind"]
        == ("concept_ref" if obj in SEED["concepts"] else "entity_ref"),
        "q.target",
    )
    after = _without(q, "id") | {"snapshot": i + 2}
    _same(step["next"], after | {"id": _hash(after)}, "next")
    _check(
        seconds(trace.clock[f"K{i + 1}"]) <= seconds(trace.clock[f"K{i + 2}"]),
        "snapshots.order",
    )
    return q


def verify(spec, observed, live_receipts=None, *, with_reference=False):
    """Validate step events and trajectory (optionally a final complete event).

    live_receipts must be the already authenticated references from source.actual().
    Only a verified SEND_A can read the corresponding reference or write.
    Returns counts only by default. with_reference returns the independent
    records in memory after every check passes, for local protocol scoring.
    Errors include zero-based seq and field, never a
    company identifier, source text, worker-supplied message or observed value.
    """
    i, field = 0, "spec"
    try:
        trace = _Trace(spec, live_receipts)
        steps = spec["steps"]
        _check(len(trace.clock) == len(steps) + 1, "snapshots.length")
        events = _events(observed)
        _check(len(events) == len(steps) + 1, "events.length")
        for i, step in enumerate(steps):
            event = events[i]
            field = "step"
            _check(
                event.keys()
                == {
                    "event",
                    "seq",
                    "record",
                    "added",
                    "read_us",
                    "write_us",
                    "elapsed_us",
                },
                "step.fields",
            )
            _same(event["event"], "step", "event")
            _same(event["seq"], i, "seq")
            for key in ("read_us", "write_us", "elapsed_us"):
                _check(_count(event[key]), key)
            _check(
                event["elapsed_us"] >= event["read_us"] + event["write_us"],
                "elapsed_us",
            )
            field = "q"
            q = _query(trace, step, i)
            field = "prior"
            prior = trace.evaluate(q)
            _same(event["record"]["prior"], prior, "prior")
            field = "write"
            record, added = trace.publish(step, i, prior)
            field = "after"
            _same(event["record"]["after"], record["after"], "after")
            _same(event["record"], record, "record")
            _same(event["added"], added, "added")
        i, field = len(steps), "trajectory"
        end = events[-1]
        _same(
            _without(end, "before", "space", "wal", "usage"),
            trace.summary(),
            "trajectory",
        )
        for key in ("before", "space"):
            area = end[key]
            _check(
                area.keys() == {"bytes", "index_bytes"}
                and all(_count(v) for v in area.values())
                and area["index_bytes"] <= area["bytes"],
                "trajectory." + key,
            )
        _check(_count(end["wal"]), "trajectory.wal")
        _usage(end["usage"], "trajectory.usage")
        counts = dict(
            steps=i,
            deliveries=len(trace.deliveries),
            missing_responses=sum(r["missing_response"] for r in trace.records),
            roundtrip_records=sum(map(len, trace.docs.values())),
        )
        return (counts, trace.records) if with_reference else counts
    except _Mismatch as error:
        field = error.args[0]
    except (TypeError, ValueError, IndexError, KeyError, AttributeError, OverflowError):
        pass
    raise ValueError(f"KG-07D seq={i} field={field}") from None
