"""Private web.run bridge. Only the host can submit a reserved, pinned public-name query."""

from datetime import datetime, timedelta
from urllib.parse import urlsplit
import argparse
import base64
import json
import re
import sys
import uuid

from common import (
    KG,
    PLAN,
    PRIVATE,
    digest,
    encode,
    git,
    local_run,
    now,
    read,
    require,
    save,
    sha,
)

COHORT = "archive-9af0576f6495"
REPEAT = "archive-ad8304b486a5"
P = PLAN["live_approval"]
PIN = "486fe97e0b02b7ab6721fd1c8db2309f998e3d5d589ba68e5cf92fd445cc34f7"
TERMS = {
    "class:ERP": "ERP производство",
    "software:1c-erp": "1С:ERP производство",
    "class:enterprise_software": "корпоративное программное обеспечение",
    "class:metalworking_equipment": "металлообрабатывающее оборудование",
    "class:MES": "система MES",
    "activity:own_production": "собственное производство",
    "class:cnc": "станки с ЧПУ",
    "class:five_axis_milling_machine": "пятиосевые фрезерные станки",
}
LABELS = [
    "setup",
    "refinement",
    "overlap",
    "extend",
    "stricter",
    "repeat",
    "disjoint_or_freshness",
]


def approve():
    require(sha((KG / "plan-v1.json").read_bytes()) == PIN, "unapproved live plan")
    require(
        P["status"] == "OWNER_APPROVED_CONDITIONAL"
        and P["approved_by"]
        and P["approved_at"]
        and P["max_total_cost"] == 0
        and P["allow_paid_calls"] is False
        and P["max_llm_calls"] == P["max_input_tokens"] == P["max_output_tokens"] == 0
        and P["max_concurrency"] == 1
        and P["shadow_reserve"]["required_fraction"] == 1,
        "owner approval",
    )


def public_title(value):
    prefix = "ОБЩЕСТВО С ОГРАНИЧЕННОЙ ОТВЕТСТВЕННОСТЬЮ "
    require(
        value.startswith(prefix)
        and re.fullmatch(r'[\w\s«»".,()\-–—:/№+]+', value)
        and not re.search(r"\d{7}|https?:|site:|\n", value, re.I),
        "unresolved legal name",
    )
    title = (
        value[len(prefix) :].replace('"', "").replace("«", "").replace("»", "").strip()
    )
    require(title and len(title) < 100, "name not cleared")
    return 'ООО "' + title + '"'


def schedule(requirements, subjects):
    # Keep the control for the different department separate from the exact repeat.
    entries = []
    for group, task in zip(LABELS, (1, 2, 3, 4, 5, 6, 6), strict=True):
        for n, subject in enumerate(subjects):
            for q in requirements:
                if q["subject"] != subject or q["task"] != task:
                    continue
                if task == 6 and (q["qualifiers"]["scope"] == "sales_department") != (
                    group == LABELS[-1]
                ):
                    continue
                term = TERMS[q["object_condition"]["value"]]
                if group == LABELS[-1]:
                    term = "ERP отдел продаж"
                entries.append(
                    dict(
                        group=group,
                        cohort=n,
                        episode=f"{group}-{n:02}",
                        requirement=q,
                        term=term,
                        research_id=digest([q["research_id"], group, n]),
                    )
                )
    require(
        len(entries)
        == len(requirements)
        == len({s["requirement"]["id"] for s in entries}),
        "coverage",
    )
    return entries


def authorize_dispatch():
    # The owner approved one corpus. Recreating a folder must not reset that grant.
    approve()
    state = read(KG / "status.json")
    require(
        state["approval_sha256"] == PIN
        and state["live"]["reopen_permitted"] is True
        and not state["live"]["closed"],
        "pilot already closed or unapproved revision",
    )


def prepare():
    authorize_dispatch()
    from gate_a import verify
    from record import verify as verify_public
    from archive import sample

    approve()
    a, b = verify(COHORT, REPEAT)
    m = verify_public(KG.parent / "runs/exp001-kg07-a-9af0576f6495")
    require(
        m["status"] == "PASS_TECHNICAL"
        and m["candidate_set"] == a["candidate_sha256"]
        and m["requirements"] == a["requirements_sha256"]
        and all(t["accepted"] for t in a["checks"]),
        "gate A",
    )
    selected = sample(read(PRIVATE / COHORT / "candidate.json")["rows"])[0]
    require(len(selected) == 20, "owner scope")
    names = {"ru:inn:" + r["inn"]: public_title(r["name"]) for r in selected}
    steps = schedule(read(PRIVATE / COHORT / "requirements.json"), list(names))
    require(
        len(steps) + len(names)
        <= P["max_search_calls"] - P["shadow_reserve"]["search"],
        "shadow reserve",
    )
    key = "live-" + uuid.uuid4().hex[:12]
    folder = local_run(key)
    requests = []
    for i in range(len(names) + len(steps)):
        discovery = i < len(names)
        s = steps[i if discovery else i - len(names)]
        q = s["requirement"]
        term = "официальный сайт реквизиты" if discovery else s["term"]
        query = names[q["subject"]] + " " + term
        require(not any(r["inn"] in query for r in selected), "nonpublic field")
        item = dict(
            seq=i,
            discovery=discovery,
            query=query,
            term=term,
            cohort=s["cohort"],
            requirement_id=q["id"],
            research_id=s["research_id"],
            gap_id=digest([q["id"], "identity" if discovery else "evidence"]),
            as_of=q["as_of"],
            language="ru",
            region="RU",
            channel="web",
            source="A",
            model=None,
            provider=P["search_providers"][0],
            ranking="provider-default",
            strategy="KG07/1",
            parameters={"response_length": "short"},
            bounds=[0, 10],
            parts=["A"],
            budget=dict(search=1, fetch=2, paid=0),
        )
        requests.append(item)
    save(
        folder / "frozen.json",
        dict(
            run=key,
            commit=git("rev-parse", "HEAD"),
            approved=PIN,
            created=now(),
            archive=a["candidate_sha256"],
            requirements=a["requirements_sha256"],
            seed=sha((KG / "seed.json").read_bytes()),
            steps=steps,
            queries=requests,
        ),
    )
    save(folder / "seal.json", dict(sha256=sha((folder / "frozen.json").read_bytes())))
    print(key, len(requests), flush=True)


def stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def frozen(folder):
    approve()
    d = read(folder / "frozen.json")
    require(
        sha((folder / "frozen.json").read_bytes())
        == read(folder / "seal.json")["sha256"]
        and d["run"] == folder.name
        and d["approved"] == PIN
        and d["seed"] == sha((KG / "seed.json").read_bytes()),
        "live revision drift",
    )
    return d


def quota(folder, op, shadow=False):
    approve()
    clock = folder / "opened.json"
    if not clock.exists():
        t = now()
        save(
            clock,
            dict(started=t, retain_until=(stamp(t) + timedelta(days=30)).isoformat()),
        )
    require(
        0
        <= (stamp(now()) - stamp(read(clock)["started"])).total_seconds()
        < P["max_wall_seconds"],
        "wall deadline",
    )
    require(
        not (folder / "stop.json").exists() and not (folder / "closed.json").exists(),
        "stopped",
    )
    limit = P["max_" + op + "_calls"]
    reserve = P["shadow_reserve"][op]
    existing = list(folder.glob("*-" + op + "-*.request"))
    require(
        len(existing) < limit
        and (
            shadow
            or sum(p.name.startswith("active-") for p in existing) < limit - reserve
        ),
        "budget stop",
    )
    require(
        all(p.with_suffix(".response").exists() for p in folder.glob("*.request")),
        "in-flight request",
    )


def reserve(folder, num):
    authorize_dispatch()
    data = frozen(folder)
    item = data["queries"][num]
    require(
        num == item["seq"]
        and (num == 0 or (folder / f"active-search-{num-1:03}.response").exists()),
        "noncausal order",
    )
    quota(folder, "search")
    r = dict(schema="SearchRequest/1", **item, requested_at=now())
    r["id"] = digest(r)
    save(folder / f"active-search-{num:03}.request", r)
    return dict(q=r["query"], id=r["id"])


def safe_url(value):
    try:
        x = urlsplit(value)
        if (
            x.scheme != "https"
            or not x.hostname
            or x.port not in (None, 443)
            or x.username
            or x.password
        ):
            return None
        if not re.fullmatch(r"[a-zа-я0-9.-]+\.[a-zа-я]{2,24}", x.hostname, re.I):
            return None
        if re.search(
            r"@|(?<![0-9])[0-9]{7,}|[%]40|[/](login|auth|user|person|people|staff|private)[/]",
            x.path,
            re.I,
        ):
            return None
        return "https://" + x.hostname + x.path
    except ValueError:
        return None


def receive(folder, num, body):
    key = f"active-search-{num:03}"
    r = read(folder / (key + ".request"))
    require(r["id"] == body["id"], "response replay")
    out = []
    for candidate in body["items"][:10]:
        url = safe_url(candidate["url"])
        if not url:
            continue
        out.append(
            dict(
                rank=candidate["rank"],
                url=url,
                identity_marker=bool(candidate["identity_marker"]),
                official_marker=bool(candidate["official_marker"]),
                term_marker=bool(candidate["term_marker"]),
                title_match=bool(candidate["title_match"]),
            )
        )
    # The provider exposes neither a stable index version nor proof of an exhaustive result.
    result = dict(
        schema="SearchResponseReceipt/1",
        request_id=r["id"],
        received_at=now(),
        status="FAILED" if body.get("error") else "PARTIAL",
        bounds=[0, len(out)],
        version=None,
        version_state="UNKNOWN",
        etag=None,
        response_sha256=body.get("sha256"),
        complete=False,
        items=out,
        usage=dict(search=1, fetch=0, external_llm=0),
        price=0,
        error=body.get("error"),
    )
    result["id"] = digest(result)
    save(folder / (key + ".response"), result)
    return dict(count=len(out), official=sum(x["official_marker"] for x in out))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode")
    p.add_argument("run", nargs="?")
    p.add_argument("num", type=int, nargs="?")
    args = p.parse_args()
    if args.mode == "prepare":
        return prepare()
    require(re.fullmatch(r"live-[a-f0-9]{12}", args.run), "bad run id")
    folder = PRIVATE / args.run
    if args.mode == "reserve":
        item = reserve(folder, args.num)
    elif args.mode == "receive":
        item = receive(
            folder,
            args.num,
            json.loads(base64.b64decode(sys.stdin.read().strip(), validate=True)),
        )
    else:
        raise ValueError("unknown operation")
    print(encode(item).decode())


if __name__ == "__main__":
    main()
