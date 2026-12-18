"""File formats shared with the standard-library reader. No candidate imports."""

import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def encode(x):
    return json.dumps(
        x, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def seal(data):
    return dict(sha256=sha(data), bytes=len(data))


def load(path):
    data = Path(path).read_bytes()
    return json.loads(gzip.decompress(data) if str(path).endswith(".gz") else data)


def save(path, obj):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = encode(obj) + b"\n"
    p.write_bytes(
        gzip.compress(data, compresslevel=6, mtime=0) if p.suffix == ".gz" else data
    )


def lines(path):
    return list(map(json.loads, Path(path).read_bytes().splitlines()))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def imports():
    base = ROOT.parent / "wda-01"
    sums = {
        name: h
        for h, name in (
            l.split("  ", 1) for l in (base / "SHA256SUMS").read_text().splitlines()
        )
    }

    def verified(ref, meta=None):
        p = (base / ref).resolve()
        check(p.is_relative_to(base), "path")
        b = p.read_bytes()
        check(
            sha(b) == sums[ref] and (meta is None or seal(b) == meta), "WDA-01 " + ref
        )
        return b

    fixtures = json.loads(verified("oracle.json"))["fixtures"]
    br = json.loads(verified("results/browser.json"))
    out = {}
    for line in verified("results/wda-03.jsonl").splitlines():
        m = json.loads(line)
        for ref in [m["ref"], *m["resources"]]:
            verified(ref, fixtures[Path(ref).name])
        b = verified(m["ref"], m["original"])
        check(m["version_id"] == sha(b), "version")
        key = Path(m["ref"]).stem
        out[key] = dict(
            id=key,
            split="integration",
            kind=m["kind"],
            ref="../wda-01/" + m["ref"],
            document_id=m["document_id"],
            **seal(b),
            resources=[
                dict(ref="../wda-01/" + r, **fixtures[Path(r).name])
                for r in m["resources"]
            ],
            source=dict(
                url=m["source_url"],
                final=m["source_url"],
                origin=m["origin"],
                operation=m["operation_id"],
                retrieved_at=m["retrieved_at"],
                rights=m["rights"],
                published_at=None,
            ),
        )
    check(
        len(out) == 5 and br["observed"]["root"]["sha256"] == out["root"]["sha256"],
        "integration",
    )
    dom = "results/render-dom.dat"
    b = verified(dom, br["observed"]["dom"])
    out["dom"] = dict(
        out["root"],
        id="dom",
        kind="dom",
        ref="../wda-01/" + dom,
        **seal(b),
        source=dict(
            out["root"]["source"],
            origin="WDA-01 / results/browser.json",
            operation=br["operation_id"],
            retrieved_at=br["at"],
            browser=br["browser"]["version"],
            parent=out["root"]["sha256"],
        ),
    )
    return out


if __name__ == "__main__":
    for k, m in imports().items():
        print(k, m["bytes"], m["sha256"], m["resources"])
