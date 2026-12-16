"""Pilot invariants. Importing this module never opens the private corpus."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VAULT = ROOT / ".local/wka-01-pilot"
RELEASE = ROOT / ".local/wka-01b/releases/ru-facts-v2"
REPORTS = ROOT / "reports"
sys.path.append(str(ROOT / "wka-01b"))
from reader import validate as packet  # noqa: E402,F401

CLASSES = ("supported", "refuted", "insufficient")
SEED = 20261216


def check(ok, message):
    if not ok:
        raise ValueError(message)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(x):
    return json.dumps(
        x, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def load(raw):
    def unique(pairs):
        result = dict(pairs)
        check(len(result) == len(pairs), "duplicate JSON key")
        return result

    return json.loads(
        raw,
        object_pairs_hook=unique,
        parse_constant=lambda _: check(False, "non-finite"),
    )


def read(path):
    return load(path.read_bytes())


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(data if isinstance(data, bytes) else dump(data) + b"\n")


def validate(obj, schema):
    """Only the closed object/array/string/enum subset used in result.schema.json."""
    if "$ref" in schema:
        check(schema["$ref"] == "#/$defs/answer", "unknown ref")
        schema = SCHEMA["$defs"]["answer"]
    typ = schema["type"]
    if typ == "object":
        check(type(obj) is dict and set(obj) == set(schema["properties"]), "fields")
        for k, v in schema["properties"].items():
            validate(obj[k], v)
    elif typ == "array":
        check(type(obj) is list, "array")
        for el in obj:
            validate(el, schema["items"])
    else:
        check(
            typ == "string"
            and isinstance(obj, str)
            and obj in schema.get("enum", [obj]),
            "invalid string",
        )


SCHEMA = read(HERE / "result.schema.json")


def parse(raw, request):
    data = load(raw)
    validate(data, SCHEMA)
    check(
        data["version"] == request["version"] and data["as_of"] == request["as_of"],
        "version",
    )
    expected = [t["id"] for t in request["tasks"]]
    ids = [a["id"] for a in data["answers"]]
    check(len(ids) == len(set(ids)), "duplicate id")
    check(not set(ids) - set(expected), "foreign id")
    check(set(ids) == set(expected), "missing id")
    check(ids == expected, "answer order")
    return data
