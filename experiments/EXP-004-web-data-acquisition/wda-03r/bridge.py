"""Import WDA-02 evidence once, then replay the join without a checkout or a network."""

from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urljoin

from local import ROOT, check, digest, encode, load, save, sha

BRIDGE = ROOT / "bridge"
HASH = "71fcc315ac470fc4db72c2deff99c3092421d6bb99b6db7bf22b67e3c4e91257"
CHECKER = "d6a124017ebaf507360989cfd6b2cfbce18ca939"
RIGHTS = "synthetic_test_only"


def restrict(event, args):
    if event.startswith(("socket.", "os.system", "os.spawn")):
        raise PermissionError("offline")


def authorize(folder):
    """The pinned 02R procedure checks all historical inputs, including both releases."""
    verifier = folder / "verify.py"
    check(digest(verifier) == HASH, "02r_checker")
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-S", str(verifier)],
        check=True,
        capture_output=True,
        timeout=90,
    )
    return dict(checker=CHECKER, sha256=HASH, result=json.loads(result.stdout))


def read_logs(old, registration):
    logs = []
    for name in ("measure.jsonl", "wda-03.jsonl"):
        packed = BRIDGE / (name + ".gz")
        if old:
            data = (old / "results" / name).read_bytes().replace(b"\r\n", b"\n")
        else:
            data = gzip.decompress(packed.read_bytes())
        check(sha(data) == registration["crawler"]["results/" + name], name)
        if old:
            packed.write_bytes(gzip.compress(data, mtime=0))
        logs.append([json.loads(s) for s in data.splitlines()])
    return logs


def verify_page(run, page, handoff, events, by_url, edge, read):
    """Join one snapshot to its discovery, policy decisions and final response."""
    op = page["step"]
    e = events[op]
    check(
        handoff["origin"] == "WDA-02"
        and handoff["rights"] == RIGHTS
        and handoff["reuse"] is True
        and handoff["reopened"] is True,
        "rights",
    )
    check(
        handoff["operation_id"] == op
        and all(
            handoff[k] == run[k] for k in ("run", "adapter", "graph", "retrieved_at")
        ),
        "operation",
    )
    check(
        handoff["document_id"] == sha(e["endpoint"].encode())[:20]
        and handoff["source_url"] == page["url"] == edge["url"]
        and handoff["final_url"] == e["endpoint"]
        and handoff["received_us"] == e["done_us"]
        and handoff["mime"] == e["mime"]
        and e["status"] == 200
        and e["bytes"] == handoff["original"]["bytes"]
        and handoff["ref"] == handoff["original"]["ref"],
        "response",
    )
    check(
        handoff["version_id"]
        == read["version"]
        == page["original"]
        == e["sha256"]
        == handoff["original"]["sha256"]
        and handoff["requirement"] == read["need"]
        and handoff["status"] == read["outcome"],
        "version",
    )
    parent = by_url.get(page["parent"])
    check(
        page["depth"] == edge["depth"] == handoff["depth"]
        and page["parent"] == edge["parent"],
        "edge",
    )
    if parent:
        prev = events[parent["step"]]
        check(
            page["depth"] == parent["depth"] + 1
            and parent["original"]
            and urljoin(prev["endpoint"], edge["href"]).split("#")[0] == page["url"],
            "discovery",
        )
        check(
            handoff["parent"]
            == dict(
                operation_id=parent["step"],
                discovered_at=parent["url"],
                version_id=parent["original"],
                representation=parent["dom"] or parent["original"],
                url=prev["endpoint"],
            ),
            "parent",
        )
    else:
        check(
            page["parent"] is None and handoff["parent"] is None and page["depth"] == 0,
            "seed",
        )
    previous = None
    url = page["url"]
    for hop in handoff["http_chain"]:
        event = events[hop["operation_id"]]
        rule = events[event["policy"]]
        check(
            event["endpoint"] == url
            and event["via"] == previous
            and event["decision"] == "allow"
            and event["robots"] == "ok"
            and rule["kind"] == "robots"
            and rule["done_us"] <= event["sent_us"]
            and hop
            == dict(
                operation_id=event["operation_id"],
                url=url,
                status=event["status"],
                edge="request" if not previous else "redirect",
                policy=event["policy"],
            ),
            "chain",
        )
        previous = event["operation_id"]
        if event["location"]:
            url = urljoin(url, event["location"])
    check(previous == op, "chain_end")
    kind = "html" if e["mime"] == "text/html" else "digital"
    check(
        handoff["edge"]
        == ("start" if not parent else "attachment" if kind == "digital" else "link"),
        "edge_role",
    )
    check(
        page["dom"] == (handoff["dom"]["sha256"] if handoff["dom"] else None)
        and page["ready"] == handoff["ready"],
        "dom",
    )
    return kind


def project(runs, records, objects):
    """Make a reader-only manifest. The evaluator keeps all 322 origins separately."""
    manifest = {}
    origins = {}
    unavailable = []
    roles = defaultdict(Counter)
    ids = set()
    stream = iter(records)
    check(len(runs) == 128 and len(records) == 322, "scope")

    def content(o, role):
        key = o["sha256"]
        check(
            re.fullmatch("[a-f0-9]{64}", key)
            and o["ref"] == "results/objects/" + key
            and o["kind"] == role,
            "ref",
        )
        data = objects[key]
        check(len(data) == o["bytes"] and sha(data) == key, "object")
        roles[key][role] += 1
        return data

    def register(h, o, kind):
        # A duplicate is reusable only in the same resolution context and role.
        key = "B-" + sha(encode([kind, o["sha256"], h["final_url"]]))[:24]
        meta = dict(
            origin="WDA-02",
            url=h["source_url"],
            final=h["final_url"],
            rights=RIGHTS,
            retrieved_at=h["retrieved_at"],
            published_at=None,
        )

        if kind == "dom":
            meta["parent"] = h["version_id"]
        m = dict(
            id=key,
            kind=kind,
            sha256=o["sha256"],
            bytes=o["bytes"],
            rights=RIGHTS,
            document_id=h["document_id"],
            ref="objects/" + o["sha256"],
            source=meta,
        )
        first = manifest.setdefault(key, m)
        check(
            all(m[k] == first[k] for k in m if k != "source")
            and first["source"]["final"] == meta["final"]
            and first["source"].get("parent") == meta.get("parent"),
            "duplicate_context",
        )
        return key

    for run in runs:
        events = {e["operation_id"]: e for e in run["gate"]}
        by_url = {p["url"]: p for p in run["pages"]}
        queue = {e["url"]: e for e in run["edges"] if e["action"] == "queue"}
        reads = {r["step"]: r for r in run["reads"]}
        for page in run["pages"]:
            op = page["step"]
            check(op not in ids, "repeated_operation")
            ids.add(op)
            e = events[op]
            if not page["original"]:
                check(
                    op not in reads
                    and not page["dom"]
                    and (e["decision"] == "deny" or e["status"] == 429),
                    "unavailable",
                )
                unavailable.append(
                    dict(
                        run=run["run"],
                        operation_id=op,
                        url=e["endpoint"],
                        reason=e.get("reason", "http_429"),
                        source=page["url"],
                    )
                )
                continue
            h = next(stream)
            edge = queue[page["url"]]
            kind = verify_page(run, page, h, events, by_url, edge, reads.pop(op))
            raw = content(h["original"], h["kind"])
            record = dict(
                original=register(h, h["original"], kind), dom=None, href=edge["href"]
            )
            if h["dom"]:
                check(kind == "html" and run["adapter"] == "C01", "dom_origin")
                dom = content(h["dom"], "dom")
                record["dom"] = register(h, h["dom"], "dom")
            ready = h["ready"]
            check(bool(ready) == bool(h["resources"]), "ready_resource")
            if ready:
                check(
                    h["dom"]
                    and ready["marker"] == "#ready"
                    and b'id="ready"' not in raw
                    and b'id="ready"' in dom
                    and ('href="' + ready["href"] + '"').encode() in dom
                    and e["done_us"] <= ready["us"] <= page["us"],
                    "readiness",
                )
            for resource in h["resources"]:
                content(resource, "script")
                s = events[resource["operation_id"]]
                check(
                    s["kind"] == "resource"
                    and s["decision"] == "allow"
                    and s["status"] == 200
                    and s["sha256"] == resource["sha256"]
                    and s["endpoint"] == resource["url"]
                    and s["bytes"] == resource["bytes"]
                    and e["done_us"] <= s["sent_us"] <= s["done_us"] <= ready["us"],
                    "resource",
                )
            origins[op] = record
        check(not reads, "missing_source")
    check(
        len(origins) == len(records)
        and frozenset(roles) == objects.keys()
        and len(roles) == 39,
        "scope_join",
    )
    check(len(manifest) == 44 and len(unavailable) == 22, "contexts")
    return manifest, dict(origins=origins, unavailable=unavailable, roles=roles)


def prepare(folder=None):
    reg = load(ROOT / "freeze.json")
    if folder:
        check(not BRIDGE.exists(), "immutable_input")
        auth = authorize(folder)
        old = folder.parent / "wda-02"
        (BRIDGE / "objects").mkdir(parents=True)
        save(BRIDGE / "02r.json", auth)
    else:
        auth = load(BRIDGE / "02r.json")
        old = None
    verify = auth["result"]
    check(
        auth["checker"] == CHECKER
        and auth["sha256"] == HASH
        and verify["status"] == "PASS"
        and verify["commit"] == reg["baselines"]["WDA02"]
        and verify["manifest_lf_sha256"] == reg["crawler"]["SHA256SUMS"]
        and verify["projections_sha256"]["results/wda-03.jsonl"]
        == reg["crawler"]["results/wda-03.jsonl"]
        and verify["entries"] == 104
        and verify["multiset_equal"]
        and verify["new_gets"] == 0,
        "02r_archive",
    )
    runs, rows = read_logs(old, reg)
    place = (old / "results" if old else BRIDGE) / "objects"
    objects = {
        p.name: p.read_bytes()
        for p in place.iterdir()
        if p.is_file() and not p.is_symlink()
    }
    manifest, provenance = project(runs, rows, objects)
    if old:
        for key, data in objects.items():
            (BRIDGE / "objects" / key).write_bytes(data)
        save(BRIDGE / "manifest.json", manifest)
        save(BRIDGE / "provenance.json", provenance)
    else:
        check(load(BRIDGE / "manifest.json") == manifest, "manifest")
        check(load(BRIDGE / "provenance.json") == provenance, "provenance")
    return manifest, rows, provenance


if __name__ == "__main__":
    sys.addaudithook(restrict)
    check(len(sys.argv) == 2, "usage: bridge.py WDA02R_FOLDER | --check | --report")
    if sys.argv[1] in ("--check", "--report"):
        from bridge_check import audit

        print(
            json.dumps(
                audit(*prepare(), write=sys.argv[1] == "--report"), sort_keys=True
            )
        )
    else:
        m, rows, p = prepare(Path(sys.argv[1]).resolve())
        print(len(rows), len(p["roles"]), Counter(x["kind"] for x in m.values()))
