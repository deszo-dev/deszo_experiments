"""HTTPX worker. One process, one checked host, one hop."""

import json, socket, sys, urllib.parse
import httpx


def main(q):
    host = urllib.parse.urlsplit(q["url"]).hostname
    original = socket.getaddrinfo

    def direct(name, port, *a, **kw):
        if name != host:
            raise OSError("scope")
        return original(q["ip"], port, *a, **kw)

    socket.getaddrinfo = direct
    meta = {"read": 0}
    try:
        with httpx.stream(
            "GET",
            q["url"],
            headers=q["headers"],
            trust_env=False,
            follow_redirects=False,
            timeout=q["ms"] / 1000,
        ) as res:
            meta.update(
                status=res.status_code,
                headers={k: v for k, v in res.headers.items() if k in q["allow"]},
            )
            with open(q["file"], "xb", buffering=0) as f:
                for part in res.iter_raw():
                    meta["read"] += len(part)
                    if meta["read"] > q["limit"]:
                        meta["error"] = "limit"
                        break
                    f.write(part)
    except httpx.TimeoutException:
        meta["error"] = "timeout"
    except httpx.HTTPError:
        meta["error"] = "read" if "status" in meta else "transport"
    return meta


if __name__ == "__main__":
    print(json.dumps(main(json.load(sys.stdin))))
