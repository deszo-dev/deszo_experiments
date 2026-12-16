"""Local temporary store, explicit access on each read and no file-backed URL aliases."""

from common import *
import base64, zlib, os, re


def decode(raw, code, cap):
    if not raw:
        raise ValueError("empty")
    if code.lower() in ("", "identity"):
        body = raw
    elif code.lower() == "gzip":
        z = zlib.decompressobj(31)
        try:
            body = z.decompress(raw, cap + 1)
        except zlib.error:
            raise ValueError("invalid_gzip")
        if len(body) <= cap and (not z.eof or z.unused_data):
            raise ValueError("invalid_gzip")
    elif code == "base64":
        try:
            body = base64.b64decode(raw, validate=True)
        except ValueError:
            raise ValueError("base64")
        if base64.b64encode(body) != raw:
            raise ValueError("base64")
    else:
        raise ValueError("unsupported_encoding")
    if len(body) > cap:
        raise ValueError("decoded_limit")
    if not body:
        raise ValueError("empty")
    return body


def kind(b):
    if b.startswith(b"%PDF-"):
        return "pdf"
    if re.search(rb"(?i)<(?:!doctype\s+html|html|head|body)\b", b[:16384]):
        return "html"
    return "unknown"


def inspect_body(b, expected):
    actual = kind(b)
    if actual != expected:
        return "type"
    if actual == "pdf":
        if not b.rstrip().endswith(b"%%EOF"):
            return "incomplete"
    elif (
        b"Service unavailable" in b
        or b"Just a moment..." in b
        or b"<title>Access Denied" in b
    ):
        return "placeholder"
    return "ok"


def check(b, ref):
    if not b or signature(b) != ref:
        raise ValueError("integrity")


def uid(key):
    return sha(key.encode())[:20]


class Vault:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(exist_ok=True)
        self.ops = {}
        self.denied = set()
        self.cache = {}

    def put(self, op, doc, body, ref, expected):
        check(body, ref)
        why = inspect_body(body, expected)
        if why != "ok":
            raise ValueError(why)
        record = dict(
            document_id=uid(doc), version_id=ref["sha256"], original=ref, kind=expected
        )
        if op in self.ops and self.ops[op] != record:
            raise ValueError("conflict")
        path = self.root / record["version_id"]
        if path.exists():
            check(path.read_bytes(), ref)
        else:
            temp = path.with_suffix(".part")
            try:
                temp.write_bytes(body)
                check(temp.read_bytes(), ref)
                os.replace(temp, path)
            finally:
                temp.unlink(missing_ok=True)
        self.ops[op] = record
        return record

    def get(self, item):
        if item["version_id"] in self.denied or item not in self.ops.values():
            raise PermissionError
        b = self.cache.get(item["version_id"])
        if b is None:
            b = (self.root / item["version_id"]).read_bytes()
            self.cache[item["version_id"]] = b
        check(b, item["original"])
        return b

    def revoke(self, item):
        key = item["version_id"]
        self.denied.add(key)
        self.cache.pop(key, None)
        (self.root / key).unlink(missing_ok=True)
