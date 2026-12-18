"""One operation page. Sealed outputs are immutable, requests recheck access."""

import json
import os
import sys
import tempfile
from pathlib import Path
from time import monotonic_ns

from common import FIELDS, ROOT, VERSION, dump, load, offline, require, sha
from packet import LEVELS, PROFILES, address, denied, fetch, ids


def make_request(
    rec, template=None, profile="E00", task="example", operation="example-1", limit=5
):
    if template is None:
        template = load(ROOT / "templates/both.json")
    return dict(
        contract=VERSION,
        op="data_scrape",
        task_id=task,
        operation_id=operation,
        **ids(rec),
        profile=profile,
        schema=dict(id=template["id"], sha256=sha(dump(template)), template=template),
        access=dict(read=True, minimum="unverified"),
        limits=dict(rows=limit, bytes=1048576, time_ms=120000),
        cursor=None,
    )


def validate_request(req):
    from jsonschema import Draft202012Validator

    require(
        Draft202012Validator(load(ROOT / "schemas/request.schema.json")).is_valid(req),
        "invalid_request",
    )
    require(req["access"]["read"], "access_denied")
    scheme = req["schema"]
    t = scheme["template"]
    require(t["id"] == scheme["id"] and sha(dump(t)) == scheme["sha256"], "schema_hash")
    require(set(FIELDS[:-1]) <= set(t["required_fields"]), "required_fields")


def check_time(deadline):
    require(monotonic_ns() < deadline, "timeout")


def page(req, store, state):
    start = monotonic_ns()
    validate_request(req)
    deadline = start + req["limits"]["time_ms"] * 1000000
    check_time(deadline)
    key = address(req)
    packet = fetch(store, key)
    profile = req["profile"]
    require(
        profile in PROFILES[packet["record"]["original"]["kind"]], "unsupported_profile"
    )
    require(
        all(
            LEVELS.index(row["level"]) >= LEVELS.index(req["access"]["minimum"])
            for row in packet["rows"]
        ),
        "minimum_level",
    )
    digest = sha(dump({**req, "cursor": None}) + dump(packet))
    opkey = sha(dump([req["task_id"], req["operation_id"]]))
    state = Path(state)
    path = state / (opkey + ".json")
    fresh = not path.exists()
    if fresh:
        require(req["cursor"] is None, "cursor")
        from extract import compute

        rows = compute(packet, profile, req["schema"]["template"])["rows"]
    else:
        obj = load(path)
        require(obj["digest"] == digest, "operation_conflict")
        rows = obj["rows"]
        require(obj["content"] == sha(dump(rows)), "result_hash")
    rid = sha(dump([digest, sha(dump(rows))]))
    offset = 0
    if req["cursor"]:
        raw, proof = req["cursor"].split(".")
        require(sha(dump([rid, raw])) == proof, "cursor")
        offset = int(raw)
        require(0 < offset < len(rows), "cursor")
    summary = dict(total=len(rows))
    for action in ("automatic", "candidate", "abstain"):
        summary[action] = sum(row["decision"] == action for row in rows)

    def response(stop):
        next_cursor = (
            None if stop == len(rows) else str(stop) + "." + sha(dump([rid, str(stop)]))
        )
        return dict(
            contract=VERSION,
            ok=True,
            task_id=req["task_id"],
            operation_id=req["operation_id"],
            **ids(req),
            profile=profile,
            schema_sha256=req["schema"]["sha256"],
            result=rid,
            page=rid + "#" + str(offset),
            next_cursor=next_cursor,
            summary=summary,
            rows=rows[offset:stop],
        )

    stop = min(len(rows), offset + req["limits"]["rows"])
    while stop > offset and len(dump(response(stop))) + 1 > req["limits"]["bytes"]:
        stop -= 1
    require(stop > offset or not rows, "byte_limit")
    result = response(stop)
    require(len(dump(result)) + 1 <= req["limits"]["bytes"], "byte_limit")
    denied(req["version_id"], store)
    check_time(deadline)
    if fresh:
        state.mkdir(exist_ok=True, parents=True)
        with tempfile.NamedTemporaryFile(dir=state, delete=False) as f:
            f.write(dump(dict(digest=digest, content=sha(dump(rows)), rows=rows)))
        tmp = Path(f.name)
        try:
            denied(req["version_id"], store)
            check_time(deadline)
            try:
                os.link(tmp, path)
            except FileExistsError:
                require(path.read_bytes() == tmp.read_bytes(), "operation_conflict")
        finally:
            tmp.unlink(missing_ok=True)
    return result


if __name__ == "__main__":
    os.environ.update(
        LITELLM_LOCAL_MODEL_COST_MAP="True",
        HF_HUB_OFFLINE="1",
        CRAWL4_AI_BASE_DIRECTORY=str(ROOT / ".temp"),
    )
    offline()
    try:
        data = sys.stdin.buffer.read(65537)
        require(len(data) <= 65536, "request_limit")
        req = json.loads(data)
        result = page(req, sys.argv[1], sys.argv[2])
    except Exception as exc:
        import re

        reason = str(exc)
        if type(exc) != ValueError or not re.fullmatch(
            r"[a-z][a-z_0-9]{0,127}", reason
        ):
            reason = (
                "invalid_request"
                if isinstance(exc, json.JSONDecodeError)
                else "internal_error"
            )
        result = dict(contract=VERSION, ok=False, error=reason)
    sys.stdout.buffer.write(dump(result) + b"\n")
    sys.exit(0 if result["ok"] else 1)
