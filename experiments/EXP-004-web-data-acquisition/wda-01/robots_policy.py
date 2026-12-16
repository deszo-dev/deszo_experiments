"""Offline robots gate for new EXP-004 runs. Call only after source/scope checks.

The caller enforces the byte cap on the wire, the per-host interval and all
other access rules. No credentials, permanent cache or secondary GET here.
"""
import re
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

UNAVAILABLE = "robots_unavailable"
MAX_BYTES = 512 * 1024


def decide(url, agent, status, mime, body, *, complete):
    """Only 'ok' allows the next request. Use the actual request's host and UA."""
    if not complete:
        return UNAVAILABLE
    if status in (404, 410):
        return "ok"
    if status != 200 or not body or len(body) > MAX_BYTES:
        return UNAVAILABLE
    if (mime or "").split(";", 1)[0].strip().lower() not in ("text/plain", "application/octet-stream"):
        return UNAVAILABLE
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return UNAVAILABLE
    if "\x00" in text or re.search(r"<\s*(?:!doctype|/?[a-z])|%PDF-", text, re.I):
        return UNAVAILABLE
    lines = text.splitlines()
    # RobotFileParser also accepts arbitrary prose as an empty, permissive file.
    group = rule = False
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name, sep, value = line.partition(":")
        name, value = name.strip().lower(), value.strip()
        if not sep or not name:
            return UNAVAILABLE
        if name == "user-agent":
            if not value:
                return UNAVAILABLE
            group = True
        elif name in ("disallow", "allow"):
            # The pinned stdlib parser cannot enforce wildcard or end-anchor rules.
            if not group or (value and not value.startswith("/")) or "*" in value or "$" in value:
                return UNAVAILABLE
            rule = True
        elif name == "request-rate" or (name == "crawl-delay" and value not in ("0", "1")):
            # A conservative lab policy, including unsupported rate syntax.
            return "robots_rate"
    if not (group and rule):
        return UNAVAILABLE
    policy = RobotFileParser()
    policy.parse(lines)
    return "ok" if policy.can_fetch(agent, url) else "robots_denied"


def check_once(url, agent, get, cache):
    """One robots decision source per HTTPS origin and run. No automatic redirects."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.netloc != parts.hostname:
        return UNAVAILABLE, []
    rules_url = "https://" + parts.netloc + "/robots.txt"
    if rules_url not in cache:
        receipt, body, _ = get(rules_url, "robots")
        cache[rules_url] = (receipt, body)
    receipt, body = cache[rules_url]
    op = receipt.get("operation_id")
    if not op or receipt.get("url") != rules_url:
        return UNAVAILABLE, []
    status = receipt.get("http")
    expected = "http_error" if status in (404, 410) else "ok"
    result = decide(url, agent, status, receipt.get("mime"), body,
                    complete=receipt.get("status") == expected)
    return result, [op]
