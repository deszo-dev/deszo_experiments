import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

D = Path(__file__).resolve().parent
REPORTS = D.parent / "reports"
LOCAL = D.parent / ".local"
CASES = D / "corpus"
TMP = LOCAL / "runs-b"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    return json.loads(p.read_bytes())


def dump(p, value):
    p.write_bytes((json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode())


def canon(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def require(test, msg):
    if not test:
        raise ValueError(msg)
