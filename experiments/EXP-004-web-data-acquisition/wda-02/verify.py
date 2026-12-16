"""Rebuild all derived tables and re-read every registered copy, without sockets."""
import json
import sys
from audit import inspect, no_network
from fixtures import HERE, LIMITS, graphs, schedule, digest
from freeze import check
from report import OUT, REPORT, loads, projections, accepted

sys.addaudithook(no_network)


def normalized(path):
    raw = path.read_bytes()
    return raw if path.parent.name == "objects" else raw.replace(b"\r\n", b"\n")


def checksums():
    files = sorted(p for p in HERE.iterdir()
                   if p.is_file() and p.name not in ("SHA256SUMS", ".gitignore"))
    files += sorted(p for p in OUT.rglob("*") if p.is_file())
    files += sorted(p for p in (HERE/"v020").rglob("*") if p.is_file())
    files += [REPORT/"WDA-02.csv", REPORT/"WDA-02.md"]
    return "".join(f"{digest(normalized(p))}  " + (p.relative_to(HERE).as_posix() if HERE in p.parents
                   else "../reports/"+p.name)+"\n" for p in files)


def validate():
    check()
    gs, bodies = graphs()
    assert gs == json.loads((HERE/"graph.json").read_bytes())
    series = list(schedule(gs))
    assert series == json.loads((HERE/"series.json").read_bytes())
    assert LIMITS == json.loads((HERE/"limits.json").read_bytes())
    env = json.loads((HERE/"environment.json").read_bytes())
    assert env["isolation"]["interfaces"] == ["lo"] and not env["isolation"]["ipv4_routes"]
    assert int(env["isolation"]["capabilities"], 16) == 0
    containers = loads(OUT/"containers.jsonl")
    for c in [env["smoke"], *containers]:
        h = c["host"]
        assert c["image"] == env["image"] and c["status"] == 0
        assert h["NetworkMode"] == "none" and h["ReadonlyRootfs"] and not h["Privileged"]
        assert not h["PortBindings"] and h["AutoRemove"]
        assert [s.upper() for s in h["CapDrop"]] == ["ALL"] and h["Memory"] == 2 << 30
        assert h["NanoCpus"] == 2_000_000_000 and h["PidsLimit"] == 256
    qualified = set()
    for c in containers:
        if c["phase"] == "controls":
            qualified.update(c["adapters"])
        else:
            assert c["phase"] == "measure" and {"A0", *c["adapters"]} <= qualified
    controls, runs = loads(OUT/"controls.jsonl"), loads(OUT/"measure.jsonl")
    actual = controls + runs
    assert len(controls) == 9 and len(runs) == 128
    assert [r["run"] for r in actual] == [s["run"] for s in series]
    attempts = loads(OUT/"attempts.jsonl")
    objects = set()
    for spec, r, attempt in zip(series, actual, attempts, strict=True):
        assert all(r[k] == v for k, v in spec.items()) and r["isolated"]
        assert attempt == {k: v for k, v in r.items() if k not in ("bytes_saved", "scratch_end", "reads", "audit_us")}
        assert r["reads"] == inspect(r, gs[r["graph"]], bodies, OUT/"objects", True)
        assert 0 < r["elapsed_us"] <= LIMITS["duration_us"]
        for k in ("elapsed_us", "cpu_us", "lab_cpu_us", "sample_rss", "sample_disk", "bytes_saved",
                  "setup_us", "audit_us", "scratch_end"):
            assert type(r[k]) == int and r[k] >= 0
        if not spec["pair"]:
            continue
        keys = {p[k] for p in r["pages"] for k in ("original", "dom") if p[k]}
        keys.update(e["sha256"] for e in r["gate"] if e["kind"] == "resource" and e["decision"] == "allow")
        assert sum((OUT/"objects"/k).stat().st_size for k in keys) == r["bytes_saved"]
        objects.update(keys)
        assert not r["pending"] or r["graph"] == "cancel"
        if r["adapter"] == "C02":
            assert r["states"] and "scheduler/enqueued" in r["states"][0]
        elif r["adapter"] == "C01":
            assert r["states"] and r["states"][-1]["cancelled"] == (r["stop"] in ("cancel", "http_429"))
        assert all(r["started_us"] <= e["us"] <= r["checked_us"] for e in r["edges"])
    assert objects == {p.name for p in (OUT/"objects").iterdir()}
    for path, recomputed in projections(runs, OUT/"objects").items():
        assert normalized(path) == recomputed, path
    by_pair = {}
    for r in runs:
        by_pair.setdefault(r["pair"], []).append(r)
    outcomes = {}
    for pair, records in by_pair.items():
        assert len(records) == 2
        ref, candidate = records if "-AB-" in pair else records[::-1]
        assert ref["adapter"] == "A0" and candidate["adapter"] != "A0"
        delta = set(accepted(candidate)) - set(accepted(ref))
        assert set(accepted(ref)) <= set(accepted(candidate))
        if ref["graph"] == "positive":
            assert delta
        if ref["graph"] in ("duplicates", "D3-wrong"):
            assert not delta
        key = candidate["graph"], candidate["adapter"], candidate["depth"]
        outcome = (accepted(ref), accepted(candidate), candidate["gets"], candidate["traffic"])
        assert outcomes.setdefault(key, outcome) == outcome
    assert len(outcomes)*2 == len(by_pair)
    return dict(probes=len(controls), pairs=len(by_pair), runs=len(runs), objects=len(objects),
                reads=sum(len(r["reads"]) for r in runs), gets=sum(r["gets"] for r in runs),
                control_gets=sum(r["gets"] for r in controls))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    summary = validate()
    assert (HERE/"SHA256SUMS").read_text(encoding="utf-8") == checksums()
    print("WDA-02 OK", json.dumps(summary, sort_keys=True))
