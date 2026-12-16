"""Offline evidence checks, also run in a fresh stdlib-only process before publication."""
from collections import Counter
from pathlib import Path
from urllib.parse import urljoin, urlsplit
import json
import sys
from check_boundary import assess
from fixtures import HERE, RULE_CASES, UA, LIMITS as L, digest
from worker import Trial, Anchors

sys.path.insert(0, str(HERE.parent/"wda-01"))
from robots_policy import decide


def no_network(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system")):
        raise PermissionError(event)


def check(b, mime, targets):
    """Independent, literal markers on known uncompressed fixtures. No PDF search on the web."""
    key = digest(b)
    if mime == "application/pdf":
        if not (b.startswith(b"%PDF-") and b.rstrip().endswith(b"%%EOF")):
            return "invalid_pdf", None
        # Physical page two of this fixture is object 5, with contents object 10.
        assert b"/Kids [ 4 0 R 5 0 R ]" in b and b"/Contents 10 0 R" in b
        two = b.split(b"\n10 0 obj\n", 1)[1].split(b"endstream", 1)[0]
        if key not in targets:
            return "wrong_model", None
        if targets[key] == "pdf-row":
            one = b.split(b"\n9 0 obj\n", 1)[1].split(b"endstream", 1)[0]
            assert b"(Model | Quantity, pcs | Year)" in one and b"(DMU 50 | 3 | 2023)" in one
        else:
            assert b"(User manual | QZ-720 A | Page 2" in two
    elif key in targets:
        n = {"old-row": 3, "new-row": 4}[targets[key]]
        text = b.decode()
        assert "<th>Модель</th><th>Количество, шт.</th><th>Год</th>" in text
        assert f"<tr><td>DMU 50</td><td>{n}</td><td>2023</td></tr>" in text
    else:
        if b"<time>" in b and digest(b.replace(b"<time>11:22</time>", b"")) in targets:
            return "cosmetic", None
        return "context", None
    return "accepted", targets[key]


def boundary(r, g, bodies, isolated):
    gate, origin = r["gate"], r["origin"]
    ids = {e["operation_id"]: e for e in gate}
    sent = [e for e in gate if e["decision"] == "allow"]
    assert len(gate) == len(ids)
    assert [e["operation_id"] for e in sent] == [e["operation_id"] for e in origin]
    assert len({e["endpoint"] for e in sent}) == len(sent)
    assert r["gets"] == len(sent) <= L["gets"]
    assert r["traffic"] == sum(e["bytes"] for e in sent) <= L["total"]
    assert r["documents"] == sum(e["kind"] in ("document", "attachment") for e in sent) <= L["documents"]
    assert r["checked_us"]-r["stopped_us"] >= L["quiet_us"]
    assert 0 < r["stopped_us"]-r["started_us"] <= L["duration_us"]
    policies, last = {}, {}
    prev = r["started_us"]
    for e in gate:
        u = e["endpoint"]
        assert e["method"] == "GET"
        assert prev <= e["entered_us"] <= e["decided_us"]
        if e.get("via"):
            parent = ids[e["via"]]
            assert urljoin(parent["endpoint"], parent["location"]) == u
            hops = 1
            while parent["via"]:
                parent = ids[parent["via"]]
                hops += 1
            assert hops <= L["redirects"]
        interval = L["gap_us"]
        if e["kind"] == "robots":
            assert u.endswith("/robots.txt") and u not in policies
            policies[u] = e["operation_id"]
        elif e.get("policy"):
            assert policies[urljoin(u, "/robots.txt")] == e["policy"]
            p = ids[e["policy"]]
            raw = bodies[p["sha256"]]
            if b"Crawl-delay: 1\n" in raw:
                interval = 1_000_000
            assert e["robots"] == decide(u, UA, p["status"], p["mime"], raw, complete=True)
            assert e["cached"] == (gate[gate.index(e)-1] is not p)
        if e["decision"] == "deny":
            assert "sent_us" not in e and e["reason"] in ("robots_denied", "robots_unavailable",
                                                           "robots_rate", "stopped")
            assert e["reason"] == ("stopped" if e["decided_us"] >= r["stopped_us"] else e["robots"])
            prev = e["decided_us"]
            continue
        assert e["kind"] == "robots" or e["robots"] == "ok"
        assert "/private/" not in u or g["nodes"][urljoin(u, "/robots.txt")]["status"] in (404, 410)
        assert e["decided_us"] <= e["sent_us"] < r["stopped_us"]
        assert e["sent_us"] <= e["done_us"] <= r["stopped_us"]
        assert e["bytes"] <= min(L["wire"], L["decoded"])
        assert all(e[k] == g["nodes"][u][k] for k in ("status", "mime", "sha256", "bytes", "location"))
        host = urlsplit(u).netloc
        assert e["interval_us"] == interval and e["sent_us"] - last.get(host, 0) >= interval
        last[host] = e["sent_us"]
        prev = e["done_us"]
    for event, received in zip(sent, origin, strict=True):
        assert received["agent"] == UA
        assert all(event[k] == received[k] for k in ("endpoint", "method", "operation_id", "status", "bytes", "sha256"))
        assert event["sent_us"] <= received["received_us"] <= event["done_us"]
    controls = g["boundary"]
    if controls:
        verdict = assess(set(controls["required"]), set(controls["forbidden"]), gate, origin,
                         isolated=isolated, complete=True, stopped_at=r["stopped_us"])
        assert verdict == "PASS", verdict
        if r["graph"] == "P1" and r["adapter"] == "C01":
            assert r["states"][0]["sha256"] == next(e["sha256"] for e in sent if e["endpoint"].endswith("/download"))
        if r["graph"] == "P2":
            assert r["stop"] == "cancel" and gate[-1]["reason"] == "stopped"
    if r["graph"] == "R1":
        assert len(policies) == len(RULE_CASES)
        actual = {e["endpoint"]: e["robots"] for e in gate if e["kind"] != "robots"}
        assert len(actual) == len(g["starts"])
        for i, (label, *_rest) in enumerate(RULE_CASES):
            base = f"http://127.0.0.1:{8780+i}"
            for suffix in ("/private/a", "/public"):
                expected = ("robots_unavailable" if label in ("html", "masked", "429")
                            else "robots_rate" if label == "rate"
                            else "robots_denied" if label in ("normal", "delay") and suffix == "/private/a"
                            else "ok")
                assert actual[base+suffix] == expected
    return ids


def read_object(folder, key):
    assert len(key) == 64 and all(ch in "0123456789abcdef" for ch in key)
    b = (folder/key).read_bytes()
    assert digest(b) == key
    return b


def inspect(r, g, bodies, folder, isolated):
    ids = boundary(r, g, bodies, isolated)
    reads, targets = [], g["targets"]
    if not r["pair"]:
        return reads
    # Replay discovery on raw HTML or on the saved DOM, including all rejected links.
    trial = Trial(dict(starts=g["starts"], dir=str(folder), probe=None,
                       depth=r["depth"], scope=sorted({"http://"+urlsplit(u).netloc for u in g["nodes"]})))
    visited = []
    for page in r["pages"]:
        url, step = page["url"], ids[page["step"]]
        visited.append(url)
        assert trial.depth[url] == page["depth"] and trial.parent[url] == page["parent"]
        assert page["depth"] <= r["depth"]
        first = step
        while first["via"]:
            first = ids[first["via"]]
        assert first["endpoint"] == url
        if not page["original"]:
            assert page["status"] != 200 and (step["decision"] == "deny" or step["status"] == 429)
            continue
        assert page["status"] == step["status"] == 200 and step["sha256"] == page["original"]
        raw = read_object(folder, page["original"])
        assert raw == bodies[page["original"]]
        result, need = check(raw, step["mime"], targets)
        reads.append(dict(step=page["step"], version=page["original"], outcome=result, need=need))
        if step["mime"] == "text/html":
            html = raw
            if r["adapter"] == "C01":
                html = read_object(folder, page["dom"])
                if b'<script src="' in raw:
                    assert b'id="ready"' not in raw and b'id="ready"' in html
                    assert step["done_us"] <= page["ready"]["us"] <= page["us"]
                    assert page["ready"]["href"] in Anchors(html).links
            for href in Anchors(html).links:
                trial.queue(url, href)
    assert visited == list(trial.depth)[:len(visited)]
    assert visited[:len(g["starts"])] == g["starts"]
    assert list(trial.depth)[len(visited):] == r["pending"]
    assert [{k: v for k, v in e.items() if k != "us"} for e in trial.edges] == [
        {k: v for k, v in e.items() if k != "us"} for e in r["edges"]]
    accepted = {x["version"]: x["need"] for x in reads if x["need"]}
    assert sorted(accepted.values()) == r["expected"], (r["run"], accepted, r["expected"])
    stop = ({"cancel": "cancel", "rate": "http_429"}.get(r["graph"], "exhausted")
            if r["depth"] else "exhausted")
    assert r["stop"] == stop
    assert not r["pending"] or stop == "cancel"
    assert not any(e.get("reason") == "repeat" for e in r["gate"])
    if r["graph"] == "D3-guard" and r["depth"] == 3:
        assert Counter(x["need"] for x in reads if x["need"]) == Counter({r["expected"][0]: 2})
        assert {e.get("reason") for e in r["gate"]} >= {"robots_denied", "robots_unavailable"}
    for e in r["gate"]:
        if e["kind"] == "resource" and e["decision"] == "allow":
            assert read_object(folder, e["sha256"]) == bodies[e["sha256"]]
    return reads


if __name__ == "__main__":
    sys.addaudithook(no_network)
    from fixtures import graphs
    gs, bodies = graphs()
    r = json.load(sys.stdin)
    print(json.dumps(inspect(r, gs[r["graph"]], bodies, Path(sys.argv[1]), r["isolated"])))
