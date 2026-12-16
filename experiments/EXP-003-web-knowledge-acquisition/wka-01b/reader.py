"""Dry transport probe. No extraction, logging, tool access or conversation state."""

import hashlib
import json
import re
import sys


def validate(raw):
    request = json.loads(raw)

    def valid(test):
        if not test:
            raise ValueError("unexpected input")

    valid(set(request) == {"subject", "version", "as_of", "blocks", "tasks"})
    valid(request["as_of"] == "2026-12-16")
    valid(request["blocks"] and request["tasks"])
    valid(len(raw) <= 262144)
    ids = [request["version"]]
    for block in request["blocks"]:
        valid(set(block) == {"id", "kind", "text"} and block["text"].strip())
        valid(
            block["kind"]
            in {"heading", "row", "header", "cell", "unit", "paragraph", "item"}
        )
        ids.append(block["id"])
    for task in request["tasks"]:
        valid(set(task) == {"id", "requirement"} and task["requirement"].endswith("?"))
        ids.append(task["id"])
    valid(
        len(ids) == len(set(ids)) and all(re.fullmatch("[a-f0-9]{32}", i) for i in ids)
    )
    valid(
        not re.search(
            r"https?://|file:|\.local/|evaluator|\b(?:supported|insufficient|refuted|closed|dev)\b",
            raw.decode(),
            re.I,
        )
    )
    valid(
        raw
        == json.dumps(
            request, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode()
    )
    return request


def guard(event, args):
    if event == "open" or event.startswith(
        ("socket.", "os.", "subprocess.", "ctypes.")
    ):
        raise PermissionError("probe")


if __name__ == "__main__":
    sys.addaudithook(guard)
    try:
        open("evaluator.json", "rb")
    except PermissionError:
        pass
    else:
        raise ValueError("open allowed")
    raw = sys.stdin.buffer.read()
    validate(raw)
    print(hashlib.sha256(raw).hexdigest())
