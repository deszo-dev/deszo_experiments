"""Explicit host bridge to independently reviewed corporate sites only."""

import base64
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit, unquote
from common import PRIVATE, create, digest, encode, now, read, require, save, sha
from live import authorize_dispatch, P, frozen, quota, safe_url, stamp
from record import validate

REVIEW = "24abbbb677f8ee9bf2bbef75f46d2c039af529e23973105efc1d71d9783a91f1"
CONTACT = re.compile(
    r"@|(?:\d[-\s()+.]*){6}|(?:телефон|тел\.|директор|адрес|имя|контакты|почта|whatsapp|e-mail|https?://|[<>])",
    re.I,
)
SIGNAL = re.compile(
    r"(?<!\w)(?:1[сc][ :.-]*)?ERP(?!\w)|(?<!\w)MES(?!\w)|ЧПУ|пятиосев|фрезер|собственн\w* производств|металлообрабат|корпоративн\w* ПО",
    re.I,
)


def sealed(path, schema=True):
    row = read(path)
    if schema:
        validate(row)
    require(
        digest({k: v for k, v in row.items() if k != "id"}) == row["id"],
        "invalid receipt",
    )
    return row


def eligible(url):
    if not url or safe_url(url) != url:
        return False
    path = unquote(urlsplit(url).path)
    return not re.search(
        r"[^a-zа-яё0-9./_-]|\.\.|(?:^|/)(?:user|auth|profile|staff|admin|personal|account|login|signup|private|checkout|wp-admin|basket|order|redirect|logout|register|send|download|upload|payment)|\.(?:pdf|docx?|xls[x]?|zip|jpg|png|exe)$",
        path,
        re.I,
    )


def sites(d):
    path = d / "domain-review.json"
    require(sha(path.read_bytes()) == REVIEW, "unapproved website review")
    data = read(path)
    require(data["reviewer"] == "independent-technical", "domain reviewer")
    hosts = {}
    for decision in data["decisions"]:
        if decision["accepted"] is not True:
            continue
        n = decision["cohort"]
        values = sealed(d / f"active-search-{n:03}.response")["items"]
        (hit,) = [v for v in values if v["rank"] == decision["rank"]]
        require(
            n < 20
            and hit["title_match"]
            and hit["identity_marker"]
            and hit["official_marker"]
            and eligible(hit["url"])
            and decision["host"] == urlsplit(hit["url"]).hostname,
            "unverified owner",
        )
        require(n not in hosts and decision["host"] not in hosts.values(), "ambiguous")
        hosts[n] = decision["host"]
    return hosts


def plan(d):
    allowed = sites(d)
    data = frozen(d)
    rows = []
    for i, query in enumerate(data["queries"]):
        path = d / f"active-search-{i:03}"
        request = sealed(path.with_suffix(".request"))
        receipt = sealed(path.with_suffix(".response"))
        require(
            request["id"] == receipt["request_id"] and query.items() <= request.items(),
            "wrong parent",
        )
        host = allowed.get(query["cohort"])
        if not host:
            continue
        seen = set()
        for hit in sorted(
            receipt["items"], key=lambda h: (not h["term_marker"], h["rank"])
        ):
            url = hit["url"]
            if not eligible(url) or urlsplit(url).hostname != host or url in seen:
                continue
            if i < 20 and not (hit["title_match"] and hit["identity_marker"]):
                continue
            if i >= 20 and re.search(r"/(?:contacts?|rekvizity)(?:/|$)", url):
                continue
            rows.append(
                dict(
                    parent=request["id"],
                    response=receipt["id"],
                    query_num=i,
                    cohort=query["cohort"],
                    rank=hit["rank"],
                    url=url,
                    research_id=query["research_id"],
                    provider=P["fetch_providers"][0],
                    domain_review=REVIEW,
                )
            )
            seen.add(url)
            if len(seen) == query["budget"]["fetch"]:
                break
    require(
        len(rows) <= P["max_fetch_calls"] - P["shadow_reserve"]["fetch"], "fetch budget"
    )
    return rows


def deferred(d, rows, i):
    # A failed or unidentifiable first page closes this domain for this pilot.
    for n, previous in enumerate(rows[:i]):
        if previous["cohort"] != rows[i]["cohort"]:
            continue
        path = d / f"active-fetch-{n:03}.response"
        if not path.exists():
            continue
        receipt = sealed(path)
        if receipt["status"] == "FAILED" or (
            previous["query_num"] < 20 and not receipt["identity_marker"]
        ):
            return dict(
                reason="ORIGIN_DEFERRED",
                basis=receipt["id"],
                planned=digest(rows[i]),
                sent=False,
            )
    return None


def reserve(d, i):
    authorize_dispatch()
    rows = read(d / "fetch-plan.json")
    require(rows == plan(d) and 0 <= i < len(rows), "fetch-plan drift")
    require(
        not i
        or any(
            (d / f"active-fetch-{i-1:03}.{s}").exists()
            for s in ("response", "deferred")
        ),
        "prior step",
    )
    hold = deferred(d, rows, i)
    if hold:
        save(d / f"active-fetch-{i:03}.deferred", hold)
        return {"deferred": True}
    require(
        all(p.with_suffix(".response").is_file() for p in d.glob("*.request")), "busy"
    )
    quota(d, "fetch")
    req = dict(**rows[i], requested_at=now(), operation="open", response_length="short")
    req["id"] = digest(req)
    save(d / f"active-fetch-{i:03}.request", req)
    return dict(
        id=req["id"],
        url=req["url"],
        cohort=req["cohort"],
        discovery=req["query_num"] < 20,
    )


def receive(d, i, body):
    req = sealed(d / f"active-fetch-{i:03}.request", False)
    require(req["id"] == body["id"], "wrong receipt")
    limit = read(d / "opened.json")["retain_until"]
    require(stamp(now()) < stamp(limit), "retention expired")
    fragment = body.get("fragment", "")
    final = safe_url(body.get("final") or "")
    allowed = (
        final
        and eligible(final)
        and urlsplit(final).hostname == urlsplit(req["url"]).hostname
    )
    status = "PARTIAL" if allowed and not body.get("error") else "FAILED"
    if (
        status != "PARTIAL"
        or not isinstance(fragment, str)
        or len(fragment) > 220
        or len(fragment.split()) > 22
        or CONTACT.search(fragment)
        or not SIGNAL.search(fragment)
    ):
        fragment = ""
    words = fragment.split()
    # A single retained excerpt per URL across the whole pilot.
    filename = None
    if words:
        f = d / ("excerpt-" + digest(req["url"]) + ".txt")
        if not f.exists():
            create(f, fragment.encode())
        if f.read_bytes() == fragment.encode():
            filename = f.name
    result = dict(
        schema="FetchReceipt/1",
        request_id=req["id"],
        url=req["url"],
        canonical_url=req["url"],
        redirects=[],
        redirect_chain="UNEXPOSED",
        final_url=final if allowed else None,
        content_sha256=sha(fragment.encode()) if filename else None,
        hash_scope="retained excerpt only",
        provider_view_sha256=body.get("view_hash"),
        fetched_at=now(),
        published_at=None,
        status=status,
        retention=limit,
        local_bytes=filename,
        version_state="UNKNOWN",
        identity_marker=bool(allowed and body.get("identity_marker")),
        provenance=req["response"],
        error=(
            None if status == "PARTIAL" else "provider error or unverifiable final host"
        ),
    )
    result["id"] = digest(result)
    save(d / f"active-fetch-{i:03}.response", validate(result))
    return dict(
        status=status, excerpt=bool(filename), identity=result["identity_marker"]
    )


def proposal(d, req, ans):
    if not ans["local_bytes"]:
        return None
    f = Path(ans["local_bytes"])
    require(f.name == str(f) == "excerpt-" + digest(req["url"]) + ".txt", "locator")
    raw = (d / f).read_bytes()
    require(sha(raw) == ans["content_sha256"], "invalid excerpt")
    plain = raw.decode("utf8")
    signal = SIGNAL.search(plain)
    require(signal and not CONTACT.search(plain), "retention filter")
    word = signal.group().lower()
    obj = (
        "software:1c-erp"
        if word.startswith("1")
        else (
            "class:ERP"
            if "erp" in word
            else (
                "class:MES"
                if "mes" in word
                else (
                    "class:cnc"
                    if "чпу" in word
                    else (
                        "activity:own_production"
                        if word.startswith("собственн")
                        else "class:metalworking_equipment"
                    )
                )
            )
        )
    )
    reasons = [
        "observed_as_of unknown",
        "scope unverified",
        "human verification required",
    ]
    if not ans["identity_marker"]:
        reasons.append("page has no independent legal identifier")
    modality = "unknown"
    for pattern, kind in [
        (r"ваканси|требуется", "vacancy"),
        (r"прода|поставк|каталог", "sales"),
        (r"планир|намерен", "intent"),
        (r"внедрил|установил", "history"),
        (r"использу|эксплуати", "possible_use"),
    ]:
        if re.search(pattern, plain, re.I):
            modality = kind
            break
    row = dict(
        schema="ExtractionProposal/1",
        document_id=ans["id"],
        origin=urlsplit(req["url"]).hostname,
        subject="review-company-" + str(req["cohort"]),
        claim=plain,
        canonical=dict(object=obj, modality=modality, observed_as_of=None),
        uncertainties=reasons,
        evidence=dict(locator=[0, len(raw)], sha256=sha(raw)),
        reason="Candidate only. No accepted P1 observation",
        language="ru",
        extractor="lexical/1",
        decision="PENDING",
        reviewer=None,
    )
    row["id"] = digest(row)
    return validate(row)


if __name__ == "__main__":
    mode, name, *number = sys.argv[1:]
    require(re.fullmatch("live-[0-9a-f]{12}", name), "run")
    d = PRIVATE / name
    if mode == "plan":
        rows = plan(d)
        save(d / "fetch-plan.json", rows)
        answer = dict(count=len(rows))
    elif mode == "reserve":
        answer = reserve(d, int(number[0]))
    elif mode == "receive":
        answer = receive(
            d,
            int(number[0]),
            json.loads(base64.b64decode(sys.stdin.read().strip(), validate=True)),
        )
    else:
        raise ValueError("unknown mode")
    print(encode(answer).decode())
