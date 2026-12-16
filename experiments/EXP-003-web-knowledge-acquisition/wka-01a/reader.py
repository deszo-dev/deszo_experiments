"""One-shot input probe: no arguments, no filesystem, no extraction model."""

import hashlib
import json
import sys


def block(event, args):
    if event == "open" or event.startswith(
        ("socket.", "subprocess.", "os.", "ctypes.")
    ):
        raise PermissionError("isolation probe")


def main():
    sys.addaudithook(block)
    try:
        open("evaluator.json", "rb")
    except PermissionError:
        pass
    else:
        raise RuntimeError("open permitted")
    receipts = []
    for line in sys.stdin.buffer:
        env = json.loads(line)
        if set(env) != {"schema", "document", "tasks"}:
            raise ValueError("envelope")
        doc = env["document"]
        payload = doc["representation"]["text"].encode()
        if hashlib.sha256(payload).hexdigest() != doc["representation"]["sha256"]:
            raise ValueError("hash")
        receipts.append(hashlib.sha256(line).hexdigest())
        del env, doc, payload
    print(json.dumps(receipts))


if __name__ == "__main__":
    main()
