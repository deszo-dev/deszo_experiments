"""Re-read integration documents and adversarial cases with the standard library."""

import copy
from common import check, load, sha, Path
from reader import query, validate, locate, name, context, fetch


def reject(fn, reason):
    try:
        fn()
    except (ValueError, PermissionError) as e:
        check(str(e) == reason, reason + " vs " + str(e))
        return reason
    raise AssertionError("accepted " + reason)


def test_cases(catalog, manifest):
    keys = {(v["id"], v["engine"]): k for k, v in catalog.items()}

    def get(k, e="lxml"):
        return fetch(keys[k, e])[0]

    def text(k, e):
        return get(k, e)["representation"]["text"]

    def value(k, e):
        row = context(get(k, e), 1, 2)
        check(
            [b["text"] for b in row[:3]] == ["Модель", "Количество, шт.", "Год"],
            "header",
        )
        return [b["text"] for b in row[3:]]

    out = {}
    for e in ("lxml", "rust"):
        check(
            "DMU 50" not in text("root", e)
            and "DMU 50" in text("dom", e)
            and "innerHTML" not in text("dom", e),
            "dom",
        )
        check(
            get("legacy", e)["representation"]["settings"]["charset"] == "cp1251",
            "legacy",
        )
        check(
            value("legacy", e) == ["DMU 50", "3", "2023"]
            and value("update", e) == ["DMU 50", "4", "2023"],
            "update",
        )
        check(value("table", e) == ["DMU 50", "3", "2023"], "old_version")
        check(("цеха\r\n" if e == "lxml" else "цеха\n") in text("table", e), "newline")
        check(
            query(keys["root", e])["links"][0]["target"].endswith("/download"), "href"
        )
        out["header_" + e] = reject(
            lambda: context(get("dom", e), 1, 1), "missing_header"
        )
    for e in ("plain", "pdfium"):
        r = get("sample", e)
        check(
            len(r["pages"]) == 2 and "DMU 50 | 3 | 2023" in r["representation"]["text"],
            "two_pages",
        )
        check(
            any(
                b.get("target") == "https://example.invalid/wda-01"
                and b["page"] == 1
                and b["text"] == "Reference"
                for b in r["blocks"]
            ),
            "pdf_link",
        )
    sample = get("sample", "docling")
    check(
        [(b["text"], b["page"]) for b in sample["blocks"][-2:]]
        == [("Reference", 1), ("Notes: synthetic fixture, page two.", 2)],
        "cross_page",
    )
    out["provenance"] = "separate_page_regions"
    old_link = keys["table", "lxml"] + "#b6"
    check(query(keys["update", "lxml"] + "#b6")["block"]["text"] == "4", "new_link")
    check(query(old_link)["block"]["text"] == "3", "prior_link")
    out["changed_version"] = "old_link_3_new_link_4"
    http = get("table")
    test = copy.deepcopy(http)
    test["representation"]["sha256"] = "0" * 64
    out["hash"] = reject(lambda: validate(manifest["table"], test), "text_hash")
    bad = copy.deepcopy(http)
    bad["version_id"] = manifest["update"]["sha256"]
    out["version"] = reject(lambda: validate(manifest["table"], bad), "version")
    bad = copy.deepcopy(http)
    bad["blocks"][1]["range"][0] += 1
    out["inside_utf8"] = reject(
        lambda: validate(manifest["table"], bad), "utf8_boundary"
    )
    bad = get("D1-digital", "plain")
    bad["blocks"][0]["page"] = 3
    out["page"] = reject(lambda: validate(manifest["D1-digital"], bad), "page")
    bad["blocks"][0]["page"] = 2
    out["other_page"] = reject(
        lambda: validate(manifest["D1-digital"], bad), "representation"
    )
    old = keys["D1-html", "lxml"]
    addr = query(old)["rows"][0]
    out["ambiguous"] = reject(lambda: locate(get("D1-html"), "Справка"), "ambiguous")
    out["revoked_row"] = reject(
        lambda: query(addr, {manifest["D1-html"]["sha256"]}), "access_revoked"
    )
    out["revoked_block"] = reject(
        lambda: query(old + "#b1", {manifest["D1-html"]["sha256"]}), "access_revoked"
    )
    out["revoked_index"] = reject(
        lambda: query(old, {manifest["D1-html"]["sha256"]}), "access_revoked"
    )
    out["unavailable"] = reject(
        lambda: query(old.replace(old.split("/")[1], "f" * 64)), "not_available"
    )
    check(
        "no_text_layer:1" in query(keys["D1-scan", "plain"])["losses"],
        "scan_without_ocr",
    )
    check(
        get("D4-mixed", "select")["pages"][0]["duplicate_glyphs"] > 0, "duplicate_layer"
    )
    active = load("checks/active.json.gz")
    check(
        active["failures"]
        == dict(
            disguised="mime_mismatch",
            broken="damaged_pdf",
            locked="password_required",
            encoding="encoding_conflict",
        ),
        "negative",
    )
    logs = active["identity"]
    for log, x in logs:
        validate(manifest[log["id"]], x["record"])
    a, b, c, d = [name(x["record"]) for _, x in logs]
    check(
        a == c == keys["table", "lxml"] and b == keys["update", "lxml"] and a != d,
        "variant",
    )
    check(
        active["prior"]
        == active["after"]
        == sha(Path("results/0-html-lxml.json.gz").read_bytes()),
        "cancel",
    )
    log, x = active["cancel"]
    check(
        x["error"] == "timeout" and log["remaining"] == 0 and log["processes"] >= 2,
        "cancel_proof",
    )
    guard = load("checks/guard.json")
    check(
        [x["outcome"] for x in guard]
        == ["network_denied", "memory_denied", "disk_limit", "timeout"]
        and guard[0]["network"] == ["socket.getaddrinfo"],
        "guard",
    )
    check(
        all(x["remaining"] == 0 for x in guard) and guard[3]["processes"] >= 2,
        "termination",
    )
    return dict(
        out,
        **active["failures"],
        identity="stable",
        settings="distinct",
        cancel="prior_intact",
        scan="no_text_layer",
    )
