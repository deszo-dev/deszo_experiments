import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
LOCAL = ROOT.parent / ".local"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path, obj):
    path.write_bytes((json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode())


def prompt(task):
    parts = read(ROOT / "prompts.json")
    keys = [task]
    if task in ("search", "H"):
        keys.append("questions")
    if task == "H":
        keys.append("HX")
    url = "" if task == "search" else read(ROOT / "sources.json")[task]["url"]
    return "\n".join(parts[k].format(url=url) for k in ["common", *keys])


def inputs():
    return {name: sha((ROOT / name).read_bytes()) for name in
            ["matrix.json", "prompts.json", "sources.json", "result.schema.json", "L.txt"]}
