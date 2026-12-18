"""Windows-only control receipts for new invocation paths, no closed scoring."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter_ns
from local import check, digest, encode, jsonl, load, save, sha
from reader import query
from run import prepare, publish, supervisor
from controls import address, A, O


def variant():
    key = address(O, "O1-html", "lxml")
    request = dict(op="row", address=key + "#row-1-2")
    old = query(O, request)
    source = load("open/manifest.json")
    with tempfile.TemporaryDirectory(dir=".temp") as d:
        base = Path(d)
        (base / "one.html").write_bytes(Path("open/O1-html.html").read_bytes())
        path = base / "manifest.json"
        save(path, {"O1-html": dict(source["O1-html"], ref="one.html")})
        publish(prepare(path), base / "first")
        check(query(base / "first", request) == old, "stable")
        before = digest(base / "first/catalog.json")
        publish(prepare(path, variant=1), base / "variant")
        other = address(base / "variant", "O1-html", "lxml")
        check(
            other != key and other.split("/")[:2] == key.split("/")[:2],
            "different_settings",
        )
        q = prepare(path)
        # Interrupt a fresh publication in a Job. Its worker creates a real child;
        # killing the job must not disturb the earlier catalog or reach rename.
        original = supervisor.batch
        run = []

        def cancelled(engine, requests):
            log, obj = original("probe", [dict(probe="hang")], timeout=1)[0]
            check(
                obj["error"] == "timeout"
                and not log["remaining"]
                and log["processes"] >= 2,
                "tree_stop",
            )
            run.append(log)
            raise InterruptedError()

        supervisor.batch = cancelled
        try:
            publish(q, base / "aborted")
        except InterruptedError:
            pass
        finally:
            supervisor.batch = original
        check(
            run
            and not (base / "aborted").exists()
            and digest(base / "first/catalog.json") == before,
            "atomic",
        )
        check(query(base / "first", request) == old, "after_abort")
        return dict(original=key, new=other, stable=before, stop=run[0])


def cli():
    for root, doc, engine in [(A, "table", "rust"), (O, "O1-digital", "plain")]:
        key = address(root, doc, engine)
        req = dict(op="row", address=key + "#row-1-2")
        expected = query(root, req)
        args = {
            "python": [sys.executable, "-B", "-S", "reader.py"],
            "rust": [".temp/target/release/wda-native.exe", "read"],
        }
        for kind, cmd in args.items():
            at = perf_counter_ns()
            p = subprocess.run(
                [*cmd, str(root)], input=jsonl([req, req]), stdout=-1, check=True
            )
            elapsed = (perf_counter_ns() - at) // 1000
            replies = list(map(json.loads, p.stdout.splitlines()))
            check(
                len(replies) == 2
                and all(r["ok"] and r["result"] == expected for r in replies),
                "cli_response",
            )
            yield dict(
                client=kind,
                id=doc,
                request=req,
                result_sha256=sha(encode(expected)),
                bytes=len(p.stdout),
                process_us=elapsed,
                first=replies[0]["cost"],
                warm=replies[1]["cost"],
            )


if __name__ == "__main__":
    save("checks/cli.json", list(cli()))
    save("checks/transaction.json", variant())
