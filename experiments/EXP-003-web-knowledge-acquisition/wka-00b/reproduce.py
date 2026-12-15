"""One immutable input set for the historical and current locator algorithms."""
from pathlib import Path
import sys
import hashlib
import json

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent / "wka-00"))
import checks as old


def case(context, anchor, quote, prefix="Цех № 2. ", suffix=""):
    data = (prefix + context + suffix).encode()
    x = len(prefix.encode())
    y = x + len(context.encode())
    i = data.index(anchor.encode(), x, y)
    src = dict(url="u", text_sha256=old.sha(data), anchors={
        "P1": dict(part="6", printed="2", bytes=[i, i + len(anchor.encode())],
                   context=[x, y], sha256=old.sha(anchor.encode()))})
    row = dict(status="supported", url="u", page=6, printed="2", quote=quote)
    return src, data, {"P1": row}


def fixtures():
    for tag, sep in (("LF", "-\n"), ("CRLF", "-\r\n"), ("solid", ""), ("hyphen", "-")):
        word = "металло" + sep + "обработка"
        yield tag, case(word + ".", word, "металлообработка")
    yield "elsewhere", case("Завод использует станок. Завод продаёт станок.",
                            "станок", "Завод продаёт станок.", prefix="")
    yield "overlap", case("ааа", "аа", "аа", prefix="")


def trial(compare):
    out = {}
    for tag, args in fixtures():
        v = compare(*args)["P1"]
        out[tag] = {k: v[k] for k in ("match", "bytes", "reference_hit", "fragment_sha256", "quote_sha256")}
    return out


def historical():
    results = trial(old.compare)
    observed = [(v["match"], v["bytes"], v["reference_hit"]) for v in results.values()]
    expected = [("normalized", None, False), ("normalized", None, False), ("exact", [14, 46], True),
                ("mismatch", None, False), ("exact", [46, 85], True), ("exact", [0, 4], True)]
    if observed != expected:
        raise ValueError(observed)
    return dict(version="WKA-00@1121ce6",
                code_sha256=hashlib.sha256(Path(old.__file__).read_bytes()).hexdigest(), tests=results)


if __name__ == "__main__":
    result = historical()
    path = BASE / "before.json"
    if path.exists():
        if result != json.loads(path.read_bytes()):
            raise ValueError("historical output changed")
    else:
        path.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    for name, values in result["tests"].items():
        print(name, values["match"], values["bytes"], values["reference_hit"])
