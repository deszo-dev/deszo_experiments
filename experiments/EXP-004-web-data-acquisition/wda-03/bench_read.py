"""One read-only CLI call per process. No parsing of arbitrary source files."""

import sys, subprocess, json, time
from common import load, check, save, sha


def main():
    catalog = load("catalog.json")
    items = []
    for k, engine in [("D1-html", "rust"), ("D1-digital", "plain")]:
        key = next(
            key for key, e in catalog.items() if e["id"] == k and e["engine"] == engine
        )
        for suffix in ("", "#row-1-2"):
            expected = None
            for tool, args in [
                ("python", [sys.executable, "-B", "-S", "reader.py"]),
                ("rust", [".temp/target/release/wda-native.exe", "read"]),
            ]:
                start = time.perf_counter_ns()
                result = subprocess.run(
                    [*args, key + suffix], stdout=subprocess.PIPE, check=True
                )
                us = (time.perf_counter_ns() - start) // 1000
                body = result.stdout
                item = json.loads(body)
                if suffix:
                    check(
                        item["blocks"]
                        and item["verification"] == "original_and_oracle",
                        "selected row",
                    )
                else:
                    check(item["tables"] == [1, 2] and len(item["links"]) == 2, "index")
                check(expected in (None, body), "CLI bytes")
                expected = body
                items.append(
                    dict(
                        id=k,
                        client=tool,
                        address=key + suffix,
                        wall_us=us,
                        bytes=len(body),
                        sha256=sha(body),
                    )
                )
                print(k, tool, suffix or "list", us, len(body))
    save("checks/cli.json", items)


if __name__ == "__main__":
    main()
