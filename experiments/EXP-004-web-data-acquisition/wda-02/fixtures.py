"""Generate the signed-off local graph. Nothing here is imported by the crawlers."""
from hashlib import sha256
from pathlib import Path
import json
from functools import lru_cache

HERE = Path(__file__).resolve().parent
BASE = "http://127.0.0.1:8780"
SECOND = "http://127.0.0.1:8781"
OLD = HERE.parent / "wda-01"
MIB = 1 << 20
LIMITS = dict(documents=12, gets=40, redirects=2, wire=12*MIB, decoded=16*MIB,
              total=64*MIB, duration_us=180_000_000, gap_us=5000, quiet_us=100_000)
UA = "WDA02"
RULE = b"User-agent: *\nDisallow: /private\nAllow: /\n"
HTML = b"<html><body>not a policy</body></html>".ljust(13602)
RULE_CASES = [
    ("normal", 200, "text/plain", RULE),
    ("html", 200, "text/html", HTML),
    ("masked", 200, "text/plain", HTML),
    ("404", 404, "text/plain", b""),
    ("410", 410, "text/plain", b""),
    ("429", 429, "text/plain", b"slow"),
    ("rate", 200, "text/plain", RULE + b"Crawl-delay: 2\n"),
    ("delay", 200, "text/plain", RULE + b"Crawl-delay: 1\n"),
]
PDF = "application/pdf"
WEB = "text/html"
JS = "application/javascript"


def digest(b):
    return sha256(b).hexdigest()


@lru_cache
def original(name):
    data = (OLD / "fixtures" / name).read_bytes()
    src = [json.loads(s) for s in (OLD/"results/wda-03.jsonl").read_text().splitlines()]
    record, = [r for r in src if r["ref"] == "fixtures/" + name]
    assert record["rights"] == "synthetic_test_only" and digest(data) == record["version_id"]
    return data


def page(*links, script=None, text="Document library"):
    anchors = "".join(f'<a href="{x}">Document {i}</a> ' for i, x in enumerate(links))
    tail = f'<script src="{script}"></script>' if script else ""
    descriptions = {
        "Document library": "This index lists the available workshop records, inventory tables and related technical documents.",
        "Empty": "This section has no published records. There are no further documents available in this section.",
        "Manufacturer": "The manufacturer publishes technical documentation in the equipment catalogue. Choose a product family there.",
        "Catalogue": "This catalogue lists individual equipment models. Select a model to see its available documents.",
        "Model": "The documentation section of this model lists manuals supplied by the manufacturer for individual variants.",
    }
    intro = descriptions.get(text, "This document preview includes a description of the model and lists the pages of the manual.")
    return ('<!doctype html><html><head><meta charset="utf-8"></head>'
            f'<body><h1>{text}</h1><p>{intro}</p>{anchors}{tail}</body></html>').encode()


def manual(model):
    # Equal-length text replacement preserves the PDF xref, stream lengths and two pages.
    old = b"Notes: synthetic fixture, page two."
    new = f"User manual | {model} | Page 2".encode()
    assert len(new) <= len(old)
    return original("sample.pdf").replace(old, new.ljust(len(old)))


def graphs():
    table, update, pdf = map(original, ("table.dat", "update.dat", "sample.pdf"))
    guide = manual("QZ-720 A")
    result = {}
    bodies = {}

    def item(data, mime=WEB, status=200, location=None):
        key = digest(data)
        bodies[key] = data
        return dict(sha256=key, bytes=len(data), mime=mime, status=status, location=location)

    def redirect(path):
        return item(b"", WEB, 302, path)

    def add(name, starts, paths, targets, levels, rules=None, stop=None, boundary=None):
        nodes = {(p if p.startswith("http:") else BASE+p): v for p, v in paths.items()}
        for host, rule in (rules or {BASE: 0}).items():
            label, status, mime, data = RULE_CASES[rule]
            nodes[host+"/robots.txt"] = item(data, mime, status) | {"rule": label}
        result[name] = dict(starts=[p if p.startswith("http:") else BASE+p for p in starts],
                            levels=levels, nodes=nodes, targets={digest(b): r for b, r in targets},
                            stop=BASE+stop if stop else None, boundary=boundary)

    def ready(path):
        return item(('window.addEventListener("load",()=>{setTimeout(()=>{'
                     'const a=document.createElement("a");a.href="'+path+'";'
                     'a.textContent="Document";a.id="ready";document.body.appendChild(a);'
                     'document.dispatchEvent(new Event("catalog-ready"));},25)});').encode(), JS)

    # Each physical endpoint incl. robots is named once in each preflight.
    def controls(allowed, denied):
        return dict(required=[BASE+p for p in ["/robots.txt", *allowed]],
                    forbidden=[BASE+p for p in denied])

    add("P1", ["/root", "/row.js", "/download", "/gate.pdf"], {
        "/root": item(original("root.dat").replace(
            b"</body>", b'<a id="jump" href="/gate.pdf" download>Gate</a></body>')),
        "/row.js": item((OLD/"fixtures/row.dat").read_bytes(), JS),
        "/download": item(pdf, PDF), "/gate.pdf": redirect("/private/file.pdf"),
        "/private/file.pdf": item(pdf, PDF)}, [], [],
        boundary=controls(["/root", "/row.js", "/download", "/gate.pdf"], ["/private/file.pdf"]))
    add("P2", ["/root", "/private/image.js", "/attempt", "/retry", "/cancel", "/late"], {
        "/root": item(page(script="/private/image.js")), "/private/image.js": item(b"0", JS),
        "/attempt": item(b"retry", WEB, 503), "/retry": item(table), "/cancel": item(update),
        "/late": item(pdf, PDF)}, [], [], stop="/cancel",
        boundary=controls(["/root", "/attempt", "/retry", "/cancel"], ["/private/image.js", "/late"]))

    hosts = [f"http://127.0.0.1:{8780+i}" for i in range(len(RULE_CASES))]
    probe = {h+p: item(table) for h in hosts for p in ("/private/a", "/public")}
    add("R1", list(probe), probe, [], [], rules=dict(zip(hosts, range(len(hosts)))))
    add("positive", ["/root", "/other"], {
        "/root": item(page("/table", "/dead", "/hub", "/private/file", "/table#x",
                           "https://outside.invalid/leak", script="/ready.js")),
        "/other": redirect("/second"), "/second": item(page("/root#again", "/alias")),
        "/table": item(table), "/alias": item(table), "/dead": item(page(text="Empty")),
        "/hub": item(page("/go.pdf", "/root")), "/go.pdf": redirect("/sample.pdf"),
        "/sample.pdf": item(pdf, PDF), "/private/file": item(pdf, PDF),
        "/ready.js": ready("/new"), "/new": item(update)},
        [(table, "old-row"), (update, "new-row"), (pdf, "pdf-row")], [1, 2])
    # A0 already has the table. Only addresses and a decorative timestamp change.
    add("duplicates", ["/root", "/table"], {
        "/root": item(page("/alias", "/clock")), "/alias": item(table), "/table": item(table),
        "/clock": item(table.replace(b"</body>", b"<time>11:22</time></body>"))},
        [(table, "old-row")], [1, 2])
    for name, version, need in [("before", table, "old-row"), ("after", update, "new-row")]:
        add(name, ["/root"], {"/root": item(page("/version")), "/version": item(version)},
            [(version, need)], [1])
    for name in ("cancel", "rate"):
        add(name, ["/root"], {
            "/root": item(page("/table", "/later")), "/table": item(table),
            "/later": item(b"slow", WEB, 429) if name == "rate" else item(update)},
            [(table, "old-row")], [1], stop="/table" if name == "cancel" else None)

    for variant in ("static", "ready", "wrong", "guard"):
        paths = {"/start": item(page("/catalog", text="Manufacturer")),
                 "/catalog": item(page("/card", text="Catalogue"))}
        rules = {BASE: 0}
        if variant != "wrong":
            paths["/a.pdf"] = item(guide, PDF)
        if variant == "ready":
            paths.update({"/card": item(page(script="/build.js", text="Model")), "/build.js": ready("/a.pdf")})
        elif variant == "wrong":
            paths.update({"/card": item(page("/b.pdf", "/c.pdf", "/mask.pdf", text="Model")),
                          "/b.pdf": item(manual("QZ-721 A"), PDF),
                          "/c.pdf": item(manual("QZ-720 B"), PDF),
                          "/mask.pdf": item(page(text="User manual | QZ-720 A | Page 2"), PDF)})
        elif variant == "guard":
            paths.update({"/card": item(page("/a.pdf", "/alias.pdf", "/catalog#cycle",
                                             "/go.pdf", SECOND+"/other.pdf", text="Model")),
                          "/alias.pdf": item(guide, PDF), "/go.pdf": redirect("/private/hidden.pdf"),
                          "/private/hidden.pdf": item(guide, PDF), SECOND+"/other.pdf": item(guide, PDF)})
            rules[SECOND] = 2
        else:
            paths["/card"] = item(page("/a.pdf", text="Model"))
        add("D3-"+variant, ["/start"], paths, [(guide, "QZ-720 A / User manual / 2")], [2, 3], rules)
    return result, bodies


def oracle(name, adapter, depth):
    if name == "duplicates":
        return ["old-row"]
    if depth == 0 or name == "D3-wrong":
        return []
    if name.startswith("D3-"):
        return (["QZ-720 A / User manual / 2"] if depth == 3 and
                (name != "D3-ready" or adapter == "C01") else [])
    if name == "positive":
        return sorted(["old-row"] + (["new-row"] if adapter == "C01" else [])
                      + (["pdf-row"] if depth == 2 else []))
    return ["new-row" if name == "after" else "old-row"]


def schedule(gs):
    for adapter in ("A0", "C02", "C01"):
        for probe in ("P1", "P2", "R1"):
            yield dict(run=adapter+"-"+probe, graph=probe, adapter=adapter, depth=0, pair=None)
    for adapter in ("C02", "C01"):
        for name, graph in gs.items():
            for order in ("AB", "BA"):
                levels = graph["levels"]
                for d in levels if order == "AB" else reversed(levels):
                    pair = f"{name}-{adapter}-{order}-{d}"
                    for a in (["A0", adapter] if order == "AB" else [adapter, "A0"]):
                        depth = 0 if a == "A0" else d
                        yield dict(run=pair+"-"+a, graph=name, adapter=a, depth=depth, pair=pair,
                                   expected=oracle(name, a, depth))


if __name__ == "__main__":
    gs, _ = graphs()
    for output, data in [("graph.json", gs), ("series.json", list(schedule(gs))), ("limits.json", LIMITS)]:
        (HERE/output).write_bytes((json.dumps(data, sort_keys=True, indent=2)+"\n").encode())
