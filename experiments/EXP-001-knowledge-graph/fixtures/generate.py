"""Deterministic D0. Emit input and verifier-only bindings as separate documents."""

import csv
import hashlib
import json
import random
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
P = json.loads((ROOT / "kg-00/policy.json").read_bytes())
PLAN = json.loads((ROOT / "kg-00/plan.json").read_bytes())
PUBLIC = P["access_scope"]
PRIVATE = "tenant:other"
PROD = P["default_scope"]
USE, OWN = "uses_software", "owns_and_uses"
SW, OTHER = "software:1c-erp", "software:other"
AS_OF = P["as_of"]
NOW = datetime.fromisoformat(AS_OF.replace("Z", "+00:00"))
FRESH = "2026-11-20T00:00:00Z"
OLD = "2022-06-01T00:00:00Z"
ERP = "class:ERP"
CNC = "machine:cnc-5"
METAL = "class:metalworking_equipment"


def encode(obj):
    text = json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return unicodedata.normalize("NFC", text).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def second(iso):
    if iso is None or isinstance(iso, dict):
        return iso
    hi = datetime.fromisoformat(iso.replace("Z", "+00:00")) + timedelta(seconds=1)
    return {"from": iso, "to": hi.strftime("%Y-%m-%dT%H:%M:%SZ"), "precision": "second"}


def quantity(unit, value=1000):
    return {"kind": "quantity", "unit": unit, "value": str(value)}


def ref(s):
    if isinstance(s, dict):
        return s
    return {"kind": "concept_ref" if s.startswith("class:") else "entity_ref", "id": s}


def company(n):
    return f"company:C{n}"


def predicate(name, version=1):
    return f"{name}@{version}"


def request(n, obj=SW, **changes):
    q = dict(
        subject_id=company(n),
        predicate_id=USE,
        predicate_version=1,
        scope=PROD,
        target=ref(obj),
        as_of=AS_OF,
        access=PUBLIC,
        minimum=1,
        coverage="exists",
        parts=["A"],
        channel="web",
        query="использует 1С ERP",
        language="ru",
        versions={"A": "v1"},
        budget=10,
        snapshot=1,
        threshold=1,
        required=[],
        catalog=None,
        historical=None,
        timeout_ms=None,
        projection=None,
    )
    q.update(changes)
    if "query" not in changes and (obj != SW or q["predicate_id"] != USE):
        q["query"] = q["predicate_id"] + " " + encode(q["target"]).decode()
    for part in q["parts"]:
        q["versions"].setdefault(part, "v1")
    return q


def reuse_key(q):
    # The input key is independently reconstructed by the Rust evaluator.
    return {
        k: q[k]
        for k in (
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
    } | {
        "policy": P["revision"],
        "ontology": P["ontology"],
        "rules": P["ruleset"],
        "modality": P["default_modality"],
        "polarity": "positive",
    }


def fingerprint(q):
    return sha(
        encode(["web:v1", q["query"], q["language"], "RU", "default", "rank:v1"])
    )


class Corpus:
    def __init__(self):
        self.rows = {
            k: []
            for k in (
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
        }
        self.index = {}
        self.by_label = {}
        self.queries = {}
        self.bindings = {}

    def put(self, table, row_id, **data):
        if "at" in data:
            data.setdefault("recorded_at", P["snapshots"][f"K{data['at']}"])
        if table == "entities":
            data.setdefault("parent", None)
            data.update(provenance="fixture:D0", version=1, state="approved")
        if table == "concepts":
            data.update(provenance="fixture:D0", definition="D0 " + row_id)
        if table == "predicates":
            data.update(
                cardinality="many",
                temporal="event" if data["name"] == "migration" else "state",
                units=sorted(P["units"]) if data["object"] == "quantity" else [],
                rules=(
                    ["R5"] if data["object"] == "quantity" else ["R1", "R2", "R3", "R4"]
                ),
            )
        if table == "relations":
            data.update(scope="D0", valid_time={"from": None, "to": None})
        if table == "events":
            data.update(author="fixture:D0", reason=data["kind"], replacement=None)
        if table == "sources":
            data.update(retention="synthetic")
        record = dict(id=row_id, **data)
        existing = self.index.get((table, row_id))
        if existing is None:
            self.index[table, row_id] = record
            self.rows[table].append(record)
        elif existing != record:
            raise ValueError(f"Conflicting {table}/{row_id}")
        return row_id

    def edge(
        self, label, a, b, kind="instance_of", state="approved", at=1, access=PUBLIC
    ):
        return self.put(
            "relations",
            label,
            src=a,
            dst=b,
            kind=kind,
            state=state,
            at=at,
            access=access,
            provenance="synthetic:registry",
            version=1,
        )

    def fact(
        self,
        n,
        obj=SW,
        pred=USE,
        *,
        neg=False,
        scope=PROD,
        date=FRESH,
        mode=None,
        start=None,
        end=None,
        event=None,
        access=PUBLIC,
        evidence_access=None,
        version=1,
        trust=True,
        origin="auto",
        broken=False,
        label=None,
        source=None,
        text=None,
        fetched=AS_OF,
        catalog=None,
    ):
        obj = ref(obj)
        quantifier = (
            ("none" if neg else "exists") if obj["kind"] == "concept_ref" else "exact"
        )
        body = dict(
            schema_version=P["schema"],
            subject_id=company(n),
            predicate_id=pred,
            predicate_version=version,
            object=obj,
            quantifier=quantifier,
            polarity="negative" if neg else "positive",
            modality=mode or P["default_modality"],
            qualifiers={"scope": scope},
            valid_time={"from": second(start), "to": second(end)},
            event_at=second(event),
            access_scope=access,
        )
        aid = sha(P["assertion_namespace"].encode() + b"\0" + encode(body))
        self.put("assertions", aid, body=body, at=1, recorded_at=AS_OF)
        label = label or f"c{n}"
        if label in self.by_label:
            raise ValueError("Duplicate observation label " + label)
        acl = evidence_access or access
        sid = source or "src:" + label
        self.put(
            "sources",
            sid,
            uri="fixture://" + sid,
            catalog=catalog,
            origin=sid if origin == "auto" else origin,
            access=acl,
        )
        text = text or f"Синтетическое свидетельство {label}. " + encode(body).decode()
        digest = sha(text.encode())
        vid = self.put(
            "versions",
            sha(encode([sid, digest])),
            source=sid,
            content=text,
            sha256=digest,
            fetched_at=fetched,
            published_at=None,
        )
        locator = [0, len(text.encode())]
        extract = "0" * 64 if broken else digest
        eid = self.put(
            "evidence",
            sha(encode([vid, locator, extract])),
            version=vid,
            locator=locator,
            sha256=extract,
            language="ru",
        )
        oid = self.put(
            "observations",
            sha(encode(["D0", label, aid, eid])),
            assertion=aid,
            evidence=eid,
            check_id=label,
            observed_as_of=second(date),
            discovered_at=fetched,
            recorded_at=AS_OF,
            method="fixture@1",
            trust="direct_verified" if trust else "unverified",
            at=1,
        )
        self.by_label[label] = oid
        return aid

    def attempt(
        self,
        q,
        *,
        part="A",
        age=86400,
        result="NOT_FOUND_WITHIN_SCOPE",
        complete=True,
        version="v1",
        previous=None,
        access=PUBLIC,
        group=None,
    ):
        prev = previous or q
        done = NOW - timedelta(seconds=age)
        self.put(
            "attempts",
            f"attempt:{len(self.rows['attempts'])+1}",
            subject=q["subject_id"],
            key=reuse_key(prev),
            access=access,
            channel=prev["channel"],
            fingerprint=fingerprint(prev),
            part=part,
            source=part[0],
            version=version,
            result=result,
            completed=complete,
            finished=done.strftime("%Y-%m-%dT%H:%M:%SZ"),
            at=1,
            group=group,
            cost=1,
            query=prev["query"],
            language=prev["language"],
            started=(done - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            error="timeout" if result == "FAILED" else None,
            outcome=(
                "NOT_FOUND_WITHIN_SCOPE"
                if complete and result == "CANCELLED"
                else result
            ),
            bounds=[0, 10],
            items=[part] if prev["channel"] == "catalog" else [],
        )

    def cert(self, n, items):
        data = dict(
            subject=company(n),
            scope=PROD,
            catalog="A",
            version="v1",
            predicate=predicate(USE),
            as_of=AS_OF,
            access=PUBLIC,
            at=1,
            items=sorted(items),
            expected=["A1", "A2"],
            checked=["A1", "A2"],
            errors=0,
        )
        return self.put("certificates", sha(encode(data)), **data)

    def case(self, label, q, support=(), paths=(), **expected):
        if label in self.queries:
            raise ValueError("Duplicate query " + label)
        self.queries[label] = q
        self.bindings[label] = dict(
            observations=sorted(self.by_label[k] for k in support),
            paths=list(paths),
            **expected,
        )


def registry(d):
    for n in range(1, 151):
        d.put(
            "entities",
            company(n),
            kind="company",
            title="Один бренд" if n in (11, 12) else f"Завод {n}",
            parent=company(112) if n == 113 else None,
        )
    for product in [
        SW,
        OTHER,
        CNC,
        "software:x",
        "software:y",
        "software:proposed",
        "software:private",
        "software:new",
        "software:fork",
        "software:deep",
        "software:deeper",
        "software:staff",
    ]:
        d.put("entities", product, kind="product", title=product)
    for i in range(12):
        d.put(
            "entities",
            f"software:bulk{i}",
            kind="product",
            title=[
                "Склад",
                "Логистика",
                "Строительство",
                "Розница",
                "Кадры",
                "Производство",
            ][i % 6]
            + f" {i}",
        )
    concepts = [
        "ERP",
        "enterprise_software",
        "five_axis_milling_machine",
        "metalworking_equipment",
        "left",
        "right",
        "root",
        "related",
        "part",
        "other_sense",
    ] + [f"level{i}" for i in range(1, 18)]
    for c in concepts + [f"term{i}" for i in range(200 - len(concepts))]:
        d.put(
            "concepts",
            "class:" + c,
            aliases=(
                ["ERP", "система планирования ресурсов", "Управление"]
                if c == "ERP"
                else (
                    ["Управление", "Management", "управление станком"]
                    if c == "other_sense"
                    else [c]
                )
            ),
            state="approved",
            version=1,
        )
    for name in [
        USE,
        OWN,
        "proposed_use",
        "sells",
        "requires_skill",
        "uses_machine",
        "measures",
        "supplies",
        "migration",
        "manages",
    ]:
        d.put(
            "predicates",
            predicate(name),
            name=name,
            version=1,
            subject="company",
            object="quantity" if name == "measures" else "reference",
            qualifiers=["scope"],
        )
    d.put(
        "predicates",
        predicate(USE, 2),
        name=USE,
        version=2,
        subject="company",
        object="reference",
        qualifiers=["scope"],
        incompatible=True,
    )
    e = d.edge
    e("erp", SW, ERP)
    e("enterprise", ERP, "class:enterprise_software", "subclass_of")
    e("other", OTHER, ERP)
    e("cnc", CNC, "class:five_axis_milling_machine")
    e("metal", "class:five_axis_milling_machine", METAL, "subclass_of")
    e("related", "software:x", "class:related", "related_to")
    e("part", "software:x", "class:part", "part_of")
    for side in ["left", "right"]:
        e(side, "software:fork", "class:" + side)
        e(side + "-root", "class:" + side, "class:root", "subclass_of")
    e("provisional", "software:proposed", ERP, state="proposed")
    e("approved", "software:proposed", ERP, at=2)
    e("unapproved", "software:new", ERP, state="proposed")
    e("hidden", "software:private", ERP, access=PRIVATE)
    e("r4", predicate(OWN), predicate(USE), "subproperty_of")
    e(
        "draft-r4",
        predicate("proposed_use"),
        predicate(USE),
        "subproperty_of",
        state="proposed",
    )
    e("deep", "software:deep", "class:level2")
    e("deeper", "software:deeper", "class:level1")
    for i in range(1, 17):
        e(f"up{i}", f"class:level{i}", f"class:level{i+1}", "subclass_of")
    for i, growth in enumerate([11, 10, 9], 1):
        d.put("archive", company(i), growth=growth, snapshot="archive@1")


def mandatory(d):
    f, c, a = d.fact, d.case, d.attempt
    vectors = P["time_vectors"]
    first = f(1, date=vectors["T01"])
    f(2, pred="sells")
    f(3, mode="planned")
    f(4, date=OLD, fetched="2026-11-25T00:00:00Z")
    f(5)
    f(5, neg=True, label="deny5")
    f(6, ERP)
    f(7, neg=True)
    f(10, scope="sales")
    f(11)
    f(13, "software:staff", "requires_skill")
    f(14, CNC, "uses_machine")
    f(15, CNC, "sells")
    f(16)
    f(16, evidence_access=PRIVATE, label="hidden16")
    f(17, access=PRIVATE)
    c("T01", request(1), ["c1"])
    c("T02", request(1, ERP), ["c1"], [["erp"]])
    c("T03", request(1, "class:enterprise_software"), ["c1"], [["erp", "enterprise"]])
    for key, n in [("T04", 6), ("T05", 2), ("T06", 3), ("T07", 4)]:
        c(key, request(n))
    c(
        "T08",
        request(4, historical=["2022-06-01T00:00:00Z", "2022-06-02T00:00:00Z"]),
        ["c4"],
    )
    c("T09", request(5), ["c5", "deny5"])
    c("T10", request(7), ["c7"])
    q = request(8)
    a(q)
    c("T11", q, held=["A"])
    q9 = request(9)
    a(q9, result="FAILED", age=7200, complete=False)
    c("T12", q9)
    expired = request(8, query="применение ERP", channel="catalog")
    a(expired, age=604800)
    c("T13", expired)
    c("T14", request(8, parts=["A", "B"]), held=["A"])
    c("T15", request(10))
    c("T16", request(1, "*", coverage="exhaustive"), ["c1"])
    c("T17", request(12))
    c("T18", request(13))
    c(
        "T19",
        request(14, METAL, predicate_id="uses_machine"),
        ["c14"],
        [["cnc", "metal"]],
    )
    c("T20", request(15, CNC, predicate_id="uses_machine"))
    f(80, "software:x")
    c("T21", request(80, "class:related"))
    c("T22", request(80, "class:part"))
    f(81, "software:fork")
    c(
        "T23",
        request(81, "class:root"),
        ["c81"],
        [["left", "left-root"], ["right", "right-root"]],
    )
    f(82, "software:proposed")
    c("T25", request(82, ERP))
    c("T26/K2", request(82, ERP, snapshot=2), ["c82"], [["approved"]])
    c("T26/replay", request(82, ERP))
    for i in range(100):
        f(
            83,
            label=f"copy{i}",
            origin="primary",
            text="Единый исходный материал об использовании ERP",
        )
    c("T29", request(83, minimum=2))
    f(84, date=vectors["T31"])
    c("T31", request(84))
    f(85, date=OLD)
    c("T32", request(85))
    d.put(
        "events",
        "end1",
        assertion=first,
        kind="ended",
        at=2,
        effective="2026-11-30T00:00:00Z",
        evidence="Акт окончания использования в производстве",
        access=PUBLIC,
    )
    c("T33", request(1), ["c1"])
    c("T33/K2", request(1, snapshot=2))
    c("T33/replay", request(1), ["c1"])
    revoked = f(86)
    d.put(
        "events",
        "withdraw",
        assertion=revoked,
        kind="retracted",
        at=2,
        effective=AS_OF,
        evidence="Ошибочная атрибуция",
        access=PUBLIC,
    )
    c("T34", request(86), ["c86"])
    c("T34/K2", request(86, snapshot=2))
    c("T36", request(16), ["c16"])
    c("T37", request(17))
    f(87, "software:private")
    c("T38", request(87, ERP))
    for k in ("A", "B"):
        f(88, origin="common-origin", label=f"mirror{k}")
    c("T39", request(88, minimum=2))
    f(89, quantity("kW"), "measures")
    c("T40", request(89, quantity("MW", 1), predicate_id="measures"), ["c89"])
    c("T41", request(89, quantity("kWh"), predicate_id="measures"))
    f(110, company(111), "supplies")
    f(111, company(112), "supplies")
    f(112)
    c("T43", request(113))
    c("T44/K2", request(1, scope="company", snapshot=2))
    f(90)
    f(90, OTHER, label="other90")
    c(
        "T45",
        request(90, "*", coverage="count", threshold=3),
        ["c90", "other90"],
        deficit=1,
    )
    c("T46", request(91, "*", catalog="A"), certificate=d.cert(91, []))
    a(request(92))
    c("T47/stricter", request(92, minimum=2))
    c("T47/scope", request(92, scope="sales"))
    c("T48", request(93, budget=0))
    c("T49/timeout", request(94, timeout_ms=2))
    f(95, "software:deeper")
    c("T49/depth", request(95, "class:level17"))
    q = request(96, parts=["A1", "A2"])
    a(q, part="A1", result="CANCELLED", group="pages")
    a(q, part="A2", result="CANCELLED", complete=False, group="pages")
    c("T50", q, held=["A1"])
    f(97, broken=True)
    c("T52", request(97))
    c("T53/K2", request(1, snapshot=2, projection=1), fallback=True)
    f(98, trust=False)
    c("T58", request(98))
    f(99, "class:other_sense", "manages")
    c("T59", request(99, ERP, predicate_id="manages"))
    # Records for isolated storage operations.
    f(100)
    f(101)
    f(101, label="another101")
    f(102)
    f(102, scope="sales", label="sales102")
    f(102, neg=True, label="deny102")
    f(102, end=AS_OF, label="end102")
    f(103, source="changed-url", text="Версия 1")
    f(103, source="changed-url", text="Версия 2", label="changed103")
    f(104)
    f(105)
    f(
        105,
        label="recheck105",
        source="src:c105",
        text=d.index["versions", d.rows["versions"][-1]["id"]]["content"],
    )


def boundaries(d):
    f, c, a = d.fact, d.case, d.attempt
    tv = P["time_vectors"]
    for j in (1, 2, 3, 4, 49, 50, 51, 52, 53, 54):
        k = f"E{j:02}"
        n = j + 17 if j < 5 else j + 15
        f(n, date=tv[k])
        c(k, request(n), [f"c{n}"] if j in (1, 3, 52, 54) else [])
    f(22, date="2026-11-25T00:00:00Z")
    c("E05", request(22, historical=["2026-11-10T00:00:00Z", "2026-11-11T00:00:00Z"]))
    f(23, end=AS_OF)
    c("E06", request(23))
    f(24, start=AS_OF, date=AS_OF)
    c("E07", request(24), ["c24"])
    f(25, start=OLD, date=OLD)
    c("E08", request(25))
    for n in (26, 27, 28, 29):
        f(n)
        c(f"E{n-17:02}", request(n, "*" if n == 29 else SW), [f"c{n}"])
    f(26, date=OLD, label="old26")
    f(27, scope="sales", neg=True, label="sales27")
    f(28, date=OLD, neg=True, label="old28")
    f(29, OTHER, label="yes29")
    f(29, OTHER, neg=True, label="no29")
    f(31, "software:y", label="y31")
    for n in (30, 31):
        f(n, "software:x")
        c(
            f"E{n-17}",
            request(
                n, "*", coverage="known_set", required=["software:x", "software:y"]
            ),
            ["c30"] if n == 30 else ["c31", "y31"],
            missing=["software:y"] if n == 30 else [],
        )
    for n in (32, 33, 34):
        f(n)
        f(n, label=f"second{n}", origin=None if n == 34 else "auto")
    c("E15", request(32, "*", coverage="count", threshold=2), ["c32"], deficit=1)
    c("E16", request(33, minimum=2), ["c33", "second33"])
    c("E17", request(34, minimum=2))
    f(35, neg=True)
    c("E18", request(35, ERP))
    c("E19", request(36, "*", catalog="A"))
    d.cert(37, [])
    c("E20", request(37, "*"))
    f(38, pred=OWN)
    c("E21", request(38), ["c38"], [["r4"]])
    f(39)
    c("E22", request(39, predicate_id=OWN))
    f(40, "software:deep")
    c(
        "E23",
        request(40, "class:level17"),
        ["c40"],
        [["deep"] + [f"up{i}" for i in range(2, 17)]],
    )
    c("E24", request(11, subject_id="Один бренд"))
    for n in (41, 42):
        q = request(n)
        a(q, age=3599 if n == 41 else 3600, result="FAILED", complete=False)
        c(f"E{n-16}", q)
    for n in (43, 44, 45, 46):
        q = request(n)
        c(f"E{n-16}", q, held=["A"] if n == 43 else [])
    a(request(43), age=604799)
    a(request(44), access=PRIVATE)
    a(request(45), result="FOUND")
    f(45, pred="sells")
    a(request(46), result="PARTIAL", complete=False)
    f(47)
    f(47, OTHER, label="other47")
    c(
        "E31",
        request(47, "*", coverage="count", threshold=3, budget=0),
        ["c47", "other47"],
        deficit=1,
    )
    f(48, catalog="A")
    c(
        "E32",
        request(48, "*", catalog="A", coverage="exhaustive"),
        ["c48"],
        certificate=d.cert(48, [SW]),
    )
    f(49)
    f(49, ERP, neg=True, label="none49")
    c("E33", request(49), ["c49", "none49"], [["erp"]])
    c("E34", request(49, ERP), ["c49", "none49"], [["erp"]])
    f(50, ERP, neg=True)
    c("E35", request(50), ["c50"], [["erp"]])
    f(51, neg=True)
    f(51, OTHER, label="other51")
    c("E36", request(51, ERP), ["other51"], [["other"]])
    for n in (52, 53, 54):
        obj = "software:new" if n == 52 else SW
        f(n, obj)
        f(
            n,
            ERP,
            neg=True,
            scope="sales" if n == 53 else PROD,
            date=OLD if n == 54 else FRESH,
            label=f"none{n}",
        )
        c(f"E{n-15}", request(n, obj), [f"c{n}"])
    f(55, ERP, neg=True)
    c("E40", request(55, ERP), ["c55"])
    for n in (56, 57, 58, 59, 62):
        q = request(n, versions={57: {"A": None}, 58: {"A": "v2"}}.get(n, {}))
        prev = {
            56: request(n, ERP, query="продукты 1С"),
            62: request(n, language="en"),
        }.get(n)
        a(q, previous=prev)
        c(f"E{n-15}", q, held=["A"] if n == 59 else [])
    for n in (60, 61, 63, 70):
        q = request(
            n,
            parts=["A1"] if n == 61 else ["A1", "A2"],
            channel="catalog" if n == 61 else "web",
            versions={"A2": None} if n == 60 else {},
        )
        for part in ["A1", "A2"]:
            a(q, part=part, age=604800 if (n == 63 and part == "A1") else 86400)
        c(f"E{n-15}", q, held={60: ["A1"], 61: ["A1"], 63: ["A2"], 70: ["A1", "A2"]}[n])
    f(71, pred="migration", event=tv["E03"])
    c("E56", request(71))
    for n in range(72, 80):
        ver = 2 if n == 79 else 1
        f(
            n,
            pred="proposed_use" if n == 75 else OWN,
            mode=None,
            scope="sales" if n == 74 else PROD,
            date=OLD if n == 77 else FRESH,
            neg=n == 76,
        )
        f(n, ERP if n == 73 else SW, version=ver, neg=n != 76, label=f"general{n}")
        conflict = n in (72, 73, 78)
        c(
            f"E{n-15}",
            request(n, predicate_id=OWN if n == 78 else USE, predicate_version=ver),
            [f"c{n}", f"general{n}"] if conflict else [f"general{n}"],
            [["r4", "erp"]] if n == 73 else [["r4"]] if conflict else [],
        )


def build():
    d = Corpus()
    registry(d)
    mandatory(d)
    boundaries(d)
    rng = random.Random(PLAN["seed"])
    # Extra rows use disjoint companies. No split from D1 is used for D0.
    for n in range(114, 151):
        for i in rng.sample(range(12), 8):
            for repeat in range(2):
                d.fact(n, f"software:bulk{i}", label=f"bulk-{n}-{i}-{repeat}")
        for j in range(3):
            d.attempt(request(n, f"software:bulk{j}"), age=rng.randrange(1000, 900000))
    with (ROOT / "kg-00/oracle.tsv").open(encoding="utf-8") as source:
        oracle = list(csv.DictReader(source, delimiter="\t"))
    queries, gold = [], []
    for r in oracle:
        if r["status"] == "INVARIANT":
            continue
        label = r["case_id"] + ("" if r["step"] == "K1" else "/" + r["step"])
        q = d.queries.pop(label)
        q["id"] = sha(encode(q))
        queries.append(q)
        binding = d.bindings.pop(label)
        for oid in binding["observations"]:
            if ("observations", oid) not in d.index:
                raise ValueError(oid)
        for path in binding["paths"]:
            if not all(("relations", edge) in d.index for edge in path):
                raise ValueError(path)
        gold.append(dict(id=q["id"], case=r["case_id"], step=r["step"], **binding))
    if d.queries or d.bindings:
        raise ValueError("Unbound cases")
    policy = {k: v for k, v in P.items() if k != "time_vectors"}
    return {"policy": policy, "tables": d.rows, "queries": queries}, gold


def check_schema(name, obj):
    schema = json.loads((ROOT / "schemas" / f"{name}.schema.json").read_bytes())
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(schema)
    Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    ).validate(obj)


def validate_records(data):
    """Check relationships and bounds that JSON Schema cannot express."""
    tables = data["tables"]
    index = {k: {r["id"]: r for r in rows} for k, rows in tables.items()}
    for k, rows in tables.items():
        if len(rows) != len(index[k]):
            raise ValueError(f"Duplicate ID in {k}")
        for r in rows:
            if "at" in r and r["recorded_at"] != P["snapshots"][f"K{r['at']}"]:
                raise ValueError("Invalid snapshot")
    for r in tables["relations"]:
        kind = r["kind"]
        left, right = {
            "subclass_of": ("concepts", "concepts"),
            "subproperty_of": ("predicates", "predicates"),
        }.get(kind, ("entities", "concepts"))
        if (
            r["src"] not in index[left]
            or r["dst"] not in index[right]
            or r["version"] != 1
        ):
            raise ValueError("Invalid relation endpoints or version")
        if kind == "subproperty_of":
            a, b = (index["predicates"][r[k]] for k in ("src", "dst"))
            if any(
                a[f] != b[f]
                for f in ("subject", "object", "qualifiers", "temporal", "units")
            ):
                raise ValueError("Incompatible predicates")
    for r in tables["assertions"]:
        b = r["body"]
        obj = b["object"]
        pred = index["predicates"][predicate(b["predicate_id"], b["predicate_version"])]
        if obj["kind"] == "quantity":
            if obj["unit"] not in pred["units"] or obj["unit"] == "MW":
                raise ValueError("Noncanonical quantity")
        elif (
            obj["id"]
            not in index["entities" if obj["kind"] == "entity_ref" else "concepts"]
            or pred["object"] != "reference"
        ):
            raise ValueError("Invalid assertion object")
    for o in tables["observations"]:
        value = o["observed_as_of"]
        if value["precision"] != "unknown" and value["from"] >= value["to"]:
            raise ValueError("Empty time interval")


def generate(update=False):
    data, gold = build()
    check_schema("d0", data)
    validate_records(data)
    tables = data["tables"]
    counts = {name: len(rows) for name, rows in tables.items()}
    counts.update(
        companies=sum(e["kind"] == "company" for e in tables["entities"]),
        search_attempts=counts["attempts"],
        gold_requirements=len({q["id"] for q in data["queries"]}),
        assessment_steps=len(gold),
    )
    for name, low in PLAN["datasets"]["D0_min"].items():
        if counts[name] < low:
            raise ValueError(f"Below D0 minimum {name}")
    files = {"input.json": encode(data), "bindings.json": encode(gold)}
    refs = [
        "kg-00/SHA256SUMS",
        "kg-00/oracle.tsv",
        "kg-00/policy.json",
        "fixtures/generate.py",
        "schemas/d0.schema.json",
    ]
    manifest = {
        "dataset": "D0",
        "revision": "0.1.0",
        "seed": PLAN["seed"],
        "counts": counts,
        "holdout": "D1 NOT RUN",
        "files": {k: sha(v) for k, v in files.items()},
        "sources": {
            k: sha((ROOT / k).read_bytes().replace(b"\r\n", b"\n")) for k in refs
        },
    }
    path = ROOT / "fixtures/manifest.json"
    if update:
        path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf8",
            newline="\n",
        )
    if json.loads(path.read_bytes()) != manifest:
        raise ValueError("D0 differs from fixtures/manifest.json")
    out = ROOT / "fixtures/generated"
    out.mkdir(exist_ok=True)
    for name, body in files.items():
        (out / name).write_bytes(body)
    return data, gold, manifest


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--update-manifest", action="store_true")
    print(json.dumps(generate(parser.parse_args().update_manifest)[2], indent=2))
