"""Offline regression and audit. No clients, services or external files required."""

import sys


def guard(event, args):
    if event.startswith("socket.") or event == "subprocess.Popen":
        raise RuntimeError("offline only")


sys.addaudithook(guard)
from common import *
from summary import OUT, CSV, targets, readset, version
from collections import Counter
import gzip, urllib.parse as urls

if not __debug__:
    raise RuntimeError("Run without -O")


def verify_manifest():
    for line in (BASE / "SHA256SUMS").read_text(encoding="utf8").splitlines():
        digest, name = line.split("  ", 1)
        b = (BASE / name).read_bytes()
        if name.startswith("../reports/"):
            b = b.replace(b"\r\n", b"\n")
        assert sha(b) == digest, name
    for k, digest in read(BASE / "freeze.json").items():
        assert info(BASE / k)["sha256"] == digest, k
    for p, data in targets().items():
        actual = p.read_bytes()
        if p == CSV:
            actual = actual.replace(b"\r\n", b"\n")
        assert actual == data, p
    for file, ref in ORACLE.items():
        assert info(FIX / file) == ref
    assert (
        gzip.decompress((FIX / "table.gz").read_bytes())
        == (FIX / "table.dat").read_bytes()
    )
    assert len(gzip.decompress((FIX / "large.gz").read_bytes())) > CAP
    assert (FIX / "legacy.dat").read_bytes().decode("cp1251").replace(
        "windows-1251", "utf-8"
    ).encode() == (FIX / "table.dat").read_bytes()
    assert len(rows(OUT / "t0.jsonl")) == 17 and all(
        x["passed"] for x in rows(OUT / "t0.jsonl")
    )


def checks(phase, receipts):
    cost = read(OUT / (phase + "-cost.json"))
    assert cost["temp_deleted"] and cost["api_calls"] == cost["explicit_fees"] == 0
    assert len({r["operation_id"] for r in receipts}) == len(receipts)
    objects = {}
    calls = amount = 0
    for r in receipts:
        for h in r["hops"]:
            calls += int(h["error"] != "unavailable")
            amount += max(h["read"] or 0, h["staged"]["bytes"])
            assert h["metrics"]["remaining"] == 0
            assert set(h["headers"]) <= set(ALLOW) - {"location"}
            if h.get("content"):
                assert h["content"] == h["staged"] and h["error"] is None
                if h.get("native_sha256"):
                    assert h["native_sha256"] == h["content"]["sha256"]
        if r["version"]:
            v = r["version"]
            assert r["outcome"] in ("ok", "reused")
            assert r["check"]["reopened"] and r["check"]["version_id"] == version(r)
            assert v["document_id"] == sha(r["url"].encode())[:20]
            assert v["kind"] == r["actual"] == r["expected"]
            if r["outcome"] == "ok":
                assert v["original"] == r["document"] and r["hops"][-1]["status"] == 200
                if (
                    r["hops"][-1]["headers"].get("content-encoding", "identity")
                    == "identity"
                ):
                    assert v["original"] == r["hops"][-1]["content"]
            objects[version(r)] = v["original"]["bytes"]
        else:
            assert not r["check"] and r["outcome"] not in ("ok", "reused")
    assert (calls, amount, len(objects), sum(objects.values())) == (
        cost["source_calls"],
        cost["body_meter"],
        cost["store_objects"],
        cost["store_bytes"],
    )
    assert cost["reader"]["exit"] == 0 and not cost["reader"]["remaining"]


def controls():
    t = readset("local")
    checks("local", t)
    cases = rows(BASE / "cases.jsonl")
    assert len(cases) == 25
    itr = iter(t)
    for i, pair in enumerate(["AB", "BA", "AR", "RA"], 1):
        for tool in pair:
            seen = {}
            for c in cases:
                r = next(itr)
                name = c["case_id"]
                seen[name] = r
                assert r["operation_id"] == f"T1-{i}-{tool}-{name}"
                assert r["outcome"] == c["expect"] and r["allowed"]
                assert [e["path"] for e in r["origin"]] == c["steps"]
                assert len(r["hops"]) == (len(c["steps"]) or 1)
                for e, h in zip(r["origin"], r["hops"]):
                    assert (
                        e["method"] == "GET"
                        and urls.urlsplit(h["url"]).path == e["path"]
                    )
                    head = {k.lower(): v for k, v in HEAD.items()}
                    if c.get("conditional"):
                        head.update({"if-none-match": '"v1"', "if-modified-since": LM})
                    if c.get("gzip"):
                        head["accept-encoding"] = "gzip"
                    assert e["request"] == head
                    if h.get("content"):
                        assert e["sent"] == e["planned"] == h["content"]
                        assert e["status"] == h["status"]
                        for k, v in e["headers"].items():
                            if k.lower() in ALLOW and k != "Location":
                                assert h["headers"][k.lower()] == v
                if c["fixture"]:
                    assert r["version"]["original"] == ORACLE[c["fixture"]]
                if c["expect"] == "ok":
                    assert (
                        r["hops"][-1]["content"]
                        == ORACLE["table.gz" if name == "gzip" else c["fixture"]]
                    )
                if name == "pdf":
                    assert r["check"]["pages"] == 2
            assert seen["cached"]["version"] == seen["table"]["version"]
            assert (
                version(seen["alias"])
                == version(seen["table"])
                != version(seen["changed"])
            )
            assert (
                seen["alias"]["version"]["document_id"]
                != seen["table"]["version"]["document_id"]
                == seen["changed"]["version"]["document_id"]
            )
    assert not list(itr)
    for kind in ["html", "pdf"]:
        exp = read(OUT / (kind + ".json"))
        rep = exp["representation"]
        buf = rep["text"].encode()
        assert sha(buf) == rep["sha256"] and len(buf) == rep["byte_length"]
        assert exp["version_id"] == info(BASE / exp["original"]["ref"])["sha256"]
        assert [
            buf[s:e].decode() for s, e in [b["range"] for b in exp["blocks"]]
        ] == read(BASE / "oracle.json")["anchors"][kind]
        s, e = exp["field"]["range"]
        assert buf[s:e] == b"3"
    print("T0 17 controls, T1 200 outcomes, 232 GET, 72 references, 2 exports OK")


def render():
    for directory in (OUT / "v010", OUT):
        b = read(directory / "browser.json")
        a = rows(directory / "render.jsonl")[0]
        result = b["browser"]
        assert (
            result["success"] and result["download_ok"] and result["row"] == "DMU 50\t3"
        )
        assert (
            result["blocked"] == 0
            and result["http"] == 200
            and b["metrics"]["remaining"] == 0
        )
        if directory == OUT:
            assert result["download_allowed"] == "/download"
        assert [r["path"] for r in b["origin"]] == ["/root", "/row.js", "/download"]
        assert [r["sent"] for r in b["origin"]] == [
            ORACLE[k] for k in ("root.dat", "row.dat", "sample.pdf")
        ]
        meta = b["observed"]
        assert all(
            info(directory / f"render-{k}.dat") == sig for k, sig in meta.items()
        )
        assert (
            meta["root"]
            == a["document"]
            == ORACLE["root.dat"]
            != meta["dom"]
            == meta["returned"]
        )
        assert meta["pdf"] == ORACLE["sample.pdf"]
        assert b'<tr id="ready">' in (directory / "render-dom.dat").read_bytes()
        reopen = rows(directory / "render-reopen.jsonl")
        assert len(reopen) == 3 and all(r["reopened"] for r in reopen)
        assert [r["version_id"] for r in reopen] == [
            meta[k]["sha256"] for k in ("root", "root", "pdf")
        ]
        cost = read(directory / "render-cost.json")
        assert (
            cost["source_calls"] == 4
            and cost["temp_deleted"]
            and cost["store_objects"] == 2
        )
        assert cost["body_meter"] == a["document"]["bytes"] + sum(
            e["sent"]["bytes"] for e in b["origin"]
        )
    print("T2 root, ready DOM, download, reopen and original run OK")


def public():
    t = readset("public")
    checks("public", t)
    data = rows(BASE / "inputs.jsonl")
    srcs = read(BASE / "oracle.json")["inputs"]
    for key, name, n in [("a", "urls.jsonl", 12), ("b", "late-links.jsonl", 3)]:
        src = BASE.parent / "wda-00a" / name
        assert sha(src.read_bytes().replace(b"\r\n", b"\n")) == srcs[name]
        original = rows(src)
        assert len(original) == sum(key in x["sources"] for x in data) == n
        for x in data:
            if key in x["sources"]:
                link = x["sources"][key]
                old = original[link["line"] - 1]
                assert x["url"] == old["url"] and old["origins"] == link["origins"]
                assert x["source_id"] == old["source_id"]
                if key == "a":
                    assert x["previous"] == old["version"]
    assert len({x["url"] for x in data}) == 14 and len(t) == 42
    gate = rows(OUT / "access.jsonl")
    assert len(gate) == 14 and len({x["operation_id"] for x in gate}) == 8
    allowed = {x["url"] for x in gate if x["allowed"]}
    robots = {r["operation_id"]: r for r in rows(OUT / "robots.jsonl")}
    assert len(robots) == 8
    for g in gate:
        r = robots[g["operation_id"]]
        assert r["url"] == "https://" + urls.urlsplit(g["url"]).netloc + "/robots.txt"
        assert g["allowed"] == (g["reason"] in ("absent", "rules_allow"))
        if g["reason"] == "absent":
            assert r["outcome"] in ("http_404", "http_410")
    it = iter(t)
    last = {}
    for entry in data:
        for tool in entry["order"]:
            r = next(it)
            assert (
                r["operation_id"] == "T3-" + tool + "-" + entry["case_id"]
                and r["url"] == entry["url"]
            )
            assert r["allowed"] == (r["url"] in allowed) and len(r["hops"]) <= 3
            if not r["allowed"]:
                assert r["outcome"] == "access_excluded" and not r["hops"]
            for h in r["hops"]:
                host = urls.urlsplit(h["url"]).netloc
                assert h["url"] in allowed and host == urls.urlsplit(r["url"]).netloc
                stamp = datetime.datetime.fromisoformat(h["at"]).timestamp()
                assert stamp - last.get(host, 0) >= 1
                last[host] = stamp
    comparisons = rows(OUT / "t3-compare.jsonl")
    assert Counter(r["same_abr"] for r in comparisons) == {True: 6, False: 4, None: 4}
    assert len({version(r) for r in t if version(r)}) == 17
    assert {r["case_id"] for r in comparisons if r["equal_previous"]["A"]} == {
        "P07",
        "P10",
        "P11",
        "P12",
        "P13",
    }
    assert len({version(r) for r in t if r["expected"] == "pdf" and version(r)}) == 1
    assert len(allowed) == 10 and all(
        r["check"].get("reopened") for r in t if r["allowed"]
    )
    for entry in rows(OUT / "wda-03.jsonl"):
        assert entry["original"] == info(BASE / entry["ref"])
        if entry["export"]:
            ex = read(BASE / entry["export"])
            for k in ("version_id", "document_id", "operation_id"):
                assert entry[k] == ex[k]
    print(
        "T3 14 inputs,",
        len(allowed),
        "allowed, 42 receipts,",
        sum(bool(r["version"]) for r in t),
        "full files OK",
    )


ORACLE = read(BASE / "oracle.json")["fixtures"]
if __name__ == "__main__":
    verify_manifest()
    controls()
    render()
    public()
    print("Checksums, CSV, T3 and WDA-03 manifests OK")
