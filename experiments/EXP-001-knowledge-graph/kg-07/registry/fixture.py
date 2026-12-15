"""Synthetic registry for KG-07C. No connector, DB, production approval or kernel dependency."""
from collections import deque
from copy import deepcopy
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import unicodedata


ROOT = Path(__file__).resolve().parent
DATA = ROOT / "inputs"
PINS = json.loads((DATA / "pins.json").read_bytes())


def compact(row):
    return json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return sha256(data).hexdigest()


def read(name):
    raw = (DATA / name).read_bytes()
    if digest(raw) != PINS[name]:
        raise ValueError(f"fixture digest mismatch: {name}")
    if name.endswith(".jsonl"):
        return [json.loads(s) for s in raw.splitlines()]
    return json.loads(raw)


SEED = read("seed.json")
PUBLIC, PRIVATE = SEED["access"], SEED["private"]
AS_OF, SCOPE = SEED["as_of"], SEED["scope"]
ALLOWED = {
    "concept": [], "alias": [], "identity": [], "predicate": [],
    "subclass_of": ["R1"], "instance_of": ["R2", "R3"], "subproperty_of": ["R4"],
}


def timestamp(text):
    parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != text:
        raise ValueError("canonical second UTC timestamp required")
    return parsed


def interval(text):
    end = timestamp(text) + timedelta(seconds=1)
    return {"from": text, "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "precision": "second"}


def norm(s):
    return " ".join(re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", s).casefold()))


def visible(label, access):
    return access in (PUBLIC, PRIVATE) and label in (PUBLIC, access)


def item(case):
    """Turn a fixture proposal into a RegistryProposal/1 with source-byte bindings."""
    row, doc = deepcopy(case["proposal"]), case["source"]
    text = doc["text"].encode()
    row.setdefault("fragment", doc["text"])
    row.update(schema="RegistryProposal/1", state="PROPOSED", reviewer=None,
               source_sha256=digest(text), locator=[0, len(text)],
               fragment_sha256=digest(row["fragment"].encode()))
    row["id"] = digest(compact(row))
    return row


def identity(row):
    return tuple(row[k] for k in ("kind", "src", "dst", "scope", "access"))


def trail(edges, src, dst):
    """Return a typed upward path or None. Never traverse predicates as class edges."""
    todo, visited = deque([(src, [])]), set()
    while todo:
        current, path = todo.popleft()
        if current == dst:
            return path
        if current in visited:
            continue
        visited.add(current)
        for edge in edges:
            if edge["src"] == current and edge["kind"] in ("instance_of", "subclass_of"):
                if len(path) >= 16:
                    raise ValueError("incomplete traversal")
                todo.append((edge["dst"], path + [edge]))
    return None


def verdict(row, doc, nodes, approved, history):
    """Structural and provenance review. The expected answers are never inputs here."""
    kind, src, dst = row["kind"], row["src"], row["dst"]
    access = row["access"]
    if row["scope"] != SCOPE or row["scope"] != doc["scope"]:
        return "SCOPE"
    if not visible(doc["access"], access):
        return "ACCESS"
    if doc["available_at"] > row["at"]:
        return "FUTURE"
    if doc["id"] != row["provenance"] or not doc["id"].startswith("synthetic:kg07c/"):
        return "PROVENANCE"
    raw = doc["text"].encode()
    lo, hi = row["locator"]
    if (not 0 <= lo < hi <= len(raw) or digest(raw) != row["source_sha256"]
            or raw[lo:hi] != row["fragment"].encode()
            or digest(raw[lo:hi]) != row["fragment_sha256"]):
        return "FRAGMENT"
    if doc["grade"] != ("legal_register" if kind == "identity" else "specification"):
        return "WEAK_BASIS"
    if (doc["kind"], doc["src"], doc["dst"]) != (kind, src, dst):
        return "DIRECTION"
    if row["definition"] not in row["fragment"]:
        return "UNSUPPORTED_DEFINITION"
    start, end = timestamp(row["valid_from"]), timestamp(row["valid_to"])
    if not start <= timestamp(AS_OF) < end:
        return "OUT_OF_TIME"
    if start < timestamp(doc["valid_from"]) or end > timestamp(doc["valid_to"]):
        return "EXCESS_TIME"
    versions = [e["version"] for e in history if identity(e) == identity(row)
                and e["state"] in ("APPROVED", "RETIRED")]
    if row["version"] != 1 + max(versions, default=0):
        return "VERSION"
    if kind not in ALLOWED or row["rules"] != ALLOWED[kind]:
        return "RULES"
    if kind == "predicate":
        return "CONTRACT_REQUIRED"
    if kind == "concept":
        if (src in nodes or not src.startswith("class:") or dst not in ("software", "machine")
                or (row["src_type"], row["dst_type"]) != ("class", "category")):
            return "TYPE"
        return "APPROVED"

    for side in (("dst",) if kind == "alias" else ("src", "dst")):
        node = nodes.get(row[side])
        if node is None:
            # This reason belongs to the isolated technical review log only.
            # Query projections never distinguish absent nodes from restricted nodes.
            original = SEED["nodes"].get(row[side])
            if original and not visible(original.get("access", PUBLIC), access):
                return "ACCESS"
            return "UNKNOWN_NODE"
        if not visible(node.get("access", PUBLIC), access):
            return "ACCESS"
        if node["type"] != row[side + "_type"]:
            return "TYPE"
        if node["version"] != row[side + "_version"]:
            return "ENDPOINT_VERSION"
    a, b = nodes.get(src), nodes[dst]
    if kind == "alias":
        if row["src_type"] != "name" or not norm(src):
            return "TYPE"
        for nid, node in nodes.items():
            if nid != dst and norm(src) in map(norm, node["names"]):
                return "AMBIGUOUS_ALIAS"
        if any(e["kind"] == "alias" and e["dst"] != dst and norm(src) == norm(e["src"])
               for e in approved):
            return "AMBIGUOUS_ALIAS"
    elif kind == "identity":
        if a["type"] != "company" or b["type"] != "company" or src == dst:
            return "TYPE"
        if not a.get("legal") or not b.get("legal"):
            return "LEGAL_KEY_REQUIRED"
        if a["legal"] != b["legal"]:
            return "LEGAL_KEY_MISMATCH"
    elif kind == "instance_of":
        if a["type"] not in ("machine", "software") or b["type"] != "class":
            return "TYPE"
        if a["type"] != b["category"]:
            return "CATEGORY"
    elif kind == "subclass_of":
        if a["type"] != "class" or b["type"] != "class":
            return "TYPE"
        if a["category"] != b["category"]:
            return "CATEGORY"
        if trail(approved, dst, src) is not None:
            return "CYCLE"
    elif kind == "subproperty_of":
        if a["type"] != "predicate" or b["type"] != "predicate":
            return "TYPE"
        if a["signature"] != b["signature"]:
            return "SIGNATURE"
        if [src, dst] not in SEED["R4"]:
            return "R4_NOT_LICENSED"
    return "APPROVED"


def stamp(at):
    """A virtual minute per position, for reproducible synthetic receipts only."""
    return (timestamp("2026-12-13T00:00:00Z") + timedelta(minutes=at)).strftime("%Y-%m-%dT%H:%M:%SZ")


def as_edge(row, accepted):
    return dict(id=row["id"], src=row["src"], dst=row["dst"], kind=row["kind"],
                version=row["version"], state="approved", at=accepted, scope=row["scope"],
                access=row["access"], provenance="review:" + row["id"], recorded_at=stamp(accepted),
                valid_time={"from": interval(row["valid_from"]), "to": interval(row["valid_to"])})


def seed_edges():
    return [dict(edge, state="approved", at=0, scope=SCOPE, access=PUBLIC,
                 provenance="synthetic:O_seed/" + edge["id"], recorded_at=stamp(0),
                 valid_time={"from": None, "to": None}) for edge in SEED["edges"]]


class Registry:
    """Append-only synthetic exercise. Only predeclared technical reviewers can act."""

    def __init__(self, *, lab_episode=None):
        self.log = []
        self.sources = {}
        self.cache = {}
        self.revoked = set()
        self.lab_episode = lab_episode
        self._exercise = None

    @property
    def head(self):
        return self.log[-1]["at"] if self.log else 0

    def append(self, at, changes):
        if type(at) is not int or at <= self.head:
            raise ValueError("positions must increase")
        entry = dict(at=at, time=stamp(at), previous=self.log[-1]["hash"] if self.log else PINS["seed.json"],
                     changes=changes)
        entry["hash"] = digest(compact(entry))
        self.log.append(entry)
        self.cache.clear()

    def records(self, at):
        if not 0 <= at <= self.head:
            raise ValueError("unknown snapshot")
        rows, previous = {}, PINS["seed.json"]
        for receipt in self.log:
            if receipt["at"] > at:
                break
            if (receipt["previous"] != previous
                    or receipt["hash"] != digest(compact({k: v for k, v in receipt.items() if k != "hash"}))):
                raise ValueError("corrupt journal")
            previous = receipt["hash"]
            for change in receipt["changes"]:
                row = change["row"]
                rows[row["id"]] = row, receipt["at"]
        return rows

    def propose(self, case):
        row = item(case)
        if (row["id"] in self.records(self.head) or row["author"] != "fixture:author"
                or not row["provenance"].startswith("synthetic:kg07c/")):
            raise ValueError("only fresh synthetic exercise proposals")
        self.append(row["at"], [{"row": row, "reason": "PROPOSED"}])
        self.sources[row["id"]] = deepcopy(case["source"])
        return row["id"]

    def _scripted(self, row, reviewer, at):
        # A familiar name or a forged "synthetic:" label cannot authorize a fresh claim.
        # Only scheduled fixture actions are eligible for this technical exercise.
        if self._exercise is None:
            examples = ([_lab_case(*self.lab_episode)] if self.lab_episode is not None
                        else [read("lab.json")] + read("cases.jsonl"))
            self._exercise = {item(c)["id"]: c for c in examples}
        case = self._exercise.get(row["id"])
        return (case and case["review"] and case["review"]["reviewer"] == reviewer
                and case["review"]["at"] == at and self.sources[row["id"]] == case["source"])

    def decide(self, record_id, at, reviewer, retire=False, explanation=None):
        history = self.records(self.head)
        row = history[record_id][0]
        if row["author"] == reviewer or row["access"] not in SEED["signers"].get(reviewer, []):
            raise PermissionError("reviewer separation or rights")
        if row["state"] != ("APPROVED" if retire else "PROPOSED"):
            raise ValueError("illegal transition")
        changes = []
        if retire:
            if not explanation:
                raise ValueError("missing retirement reason")
            state, reason = "RETIRED", explanation
        else:
            if not self._scripted(row, reviewer, at):
                raise PermissionError("outside the pinned exercise, keep pending for human review")
            nodes, active = self.snapshot(self.head, access=row["access"])
            reason = verdict(row, self.sources[record_id], nodes, active, [r for r, _ in history.values()])
            state = "APPROVED" if reason == "APPROVED" else "REJECTED"
            if state == "APPROVED":
                for older, _ in history.values():
                    if older["state"] == "APPROVED" and identity(older) == identity(row):
                        changes.append({"row": dict(older, state="RETIRED", reviewer=reviewer),
                                        "reason": "SUPERSEDED"})
        changes.append({"row": dict(row, state=state, reviewer=reviewer), "reason": reason})
        self.append(at, changes)
        return reason

    def snapshot(self, at, *, access=PUBLIC, scope=SCOPE, as_of=AS_OF, arm="A4"):
        timestamp(as_of)
        if access in self.revoked:
            raise PermissionError("access withdrawn, including historical reads")
        if not visible(PUBLIC, access) or scope != SCOPE or arm not in ("A3", "A4"):
            raise PermissionError("no projection for this scope")
        nodes = {k: v for k, v in SEED["nodes"].items() if visible(v.get("access", PUBLIC), access)}
        active = seed_edges()
        rows = self.records(at) if arm == "A4" else {}
        for row, tick in rows.values():
            if (row["state"] != "APPROVED" or not visible(row["access"], access)
                    or row["access"] in self.revoked or row["scope"] != scope
                    or not row["valid_from"] <= as_of < row["valid_to"]):
                continue
            if row["kind"] == "concept":
                nodes[row["src"]] = dict(type="class", category=row["dst"], names=[],
                                         version=row["version"], access=row["access"])
            else:
                active.append(as_edge(row, tick))
        active = [r for r in active if (r["kind"] == "alias" or r["src"] in nodes) and r["dst"] in nodes]
        return deepcopy(nodes), active

    def classify(self, src, dst, at, *, access=PUBLIC, scope=SCOPE, as_of=AS_OF, arm="A4", refresh=False):
        if access in self.revoked:
            raise PermissionError("access withdrawn")
        key = (at, arm, access, scope, as_of)
        head = self.log[-1]["hash"] if self.log else PINS["seed.json"]
        # A stale or damaged projection is never evidence. Rebuild from the canonical prefix.
        saved = self.cache.get(key)
        if refresh or saved is None or saved[0] != head or digest(compact(saved[1])) != saved[2]:
            edges = self.snapshot(at, access=access, scope=scope, as_of=as_of, arm=arm)[1]
            self.cache[key] = head, edges, digest(compact(edges))
        return deepcopy(trail(self.cache[key][1], src, dst))

    def revoke(self, access):
        self.revoked.add(access)
        self.cache.clear()


def _lab_case(evidence_step, access):
    case = read("lab.json")
    case["proposal"].update(at=evidence_step, access=access)
    case["source"]["available_at"] = evidence_step
    case["review"].update(at=evidence_step + 1, reviewer=(
        "fixture:private" if access == PRIVATE else "fixture:public"))
    return case


def lab_receipt(evidence_step, access):
    case = _lab_case(evidence_step, access)
    reg = Registry(lab_episode=(evidence_step, access))
    ref = reg.propose(case)
    if reg.decide(ref, **case["review"]) != "APPROVED":
        raise ValueError("lab fixture did not meet synthetic review conditions")
    return reg


def lab_edge(*, arm, step, evidence_step=None, access=PUBLIC, scope=SCOPE, as_of=AS_OF):
    """Single synthetic episode, isolated from every other case and all answer keys.

    Caller supplies the first actual successful collection step of this arm.
    Reuse of private evidence and pending proposals across arms is not permitted.
    """
    if (arm != "A4" or access not in (PUBLIC, PRIVATE) or scope != SCOPE
            or type(step) is not int or type(evidence_step) is not int
            or evidence_step < 1 or step <= evidence_step):
        return None
    reg = lab_receipt(evidence_step, access)
    approved = reg.classify("software:lab-suite", "class:ERP", reg.head, access=access, as_of=as_of)
    return approved[0] if approved else None
