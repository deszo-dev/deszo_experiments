"""Recover an interrupted control matrix from complete, independently checked trajectories."""

import argparse
import json
import time
import uuid
from common import PRIVATE, local_run, save, read, require, sha, digest, now, git
from record import checked_revision
import backend
from replay import PIN, file_hash
from independent import verify


def prefix(folder, plan, stream):
    n = 0
    with (folder / "trial.in").open("rb") as inp, (folder / "trial.out").open(
        "rb"
    ) as out:
        for job in plan["jobs"]:
            line = inp.readline()
            require(sha(line) == job["sha256"], "job mismatch")
            spec = json.loads(line)
            group = [out.readline() for _ in range(len(spec["steps"]) + 1)]
            if not group[-1].endswith(b"\n"):
                break
            verify(spec, [json.loads(row) for row in group])
            stream.writelines(group)
            n += 1
    return n


def resume(name):
    import re

    require(re.fullmatch("control-[0-9a-f]{12}", name), "control only")
    old = PRIVATE / name
    plan = read(old / "plan.json")
    require(
        not plan["live"] and not (old / "resources.json").exists(), "already finished"
    )
    require(
        not backend.env.docker("ps", "-q", "--filter", "name=exp001-kg07-").strip(),
        "worker active",
    )
    checked_revision(PIN, plan["commit"])
    pause = read(old / "interruption.json")
    require(pause["binary"] == sha(backend.BIN.read_bytes()), "worker drift")
    require(
        not backend.env.docker(
            "volume", "ls", "-q", "--filter", "label=io.deszo.run=" + pause["id"]
        ).strip(),
        "unclean volume",
    )
    target = local_run("control-" + uuid.uuid4().hex[:12])
    print(target.name, flush=True)
    save(target / "plan.json", plan)
    started = time.monotonic()
    lines = (old / "trial.in").read_bytes().splitlines(keepends=True)
    require(
        [sha(x) for x in lines] == [j["sha256"] for j in plan["jobs"]], "input changed"
    )
    with (target / "trial.in").open("xb") as f:
        f.writelines(lines)
    chunks = []
    with (target / "trial.out").open("xb") as dest:
        n = prefix(old, plan, dest)
        require(36 <= n < 72, "no complete primary trial or missing continuation")
        print(n, "complete trajectories retained", flush=True)
        for start in range(n, len(lines), 12):
            stop = min(len(lines), start + 12)
            path = target / f"chunk-{start}.in"
            result = target / f"chunk-{start}.out"
            with path.open("xb") as f:
                f.writelines(lines[start:stop])
            stats = backend.execute(path, result)
            require(stats["binary"] == pause["binary"], "rebuild mismatch")
            with result.open("rb") as responses:
                for line in lines[start:stop]:
                    spec = json.loads(line)
                    part = [responses.readline() for _ in range(len(spec["steps"]) + 1)]
                    verify(spec, [json.loads(row) for row in part])
                    dest.writelines(part)
                end = responses.readline()
                marker = json.loads(end)
                require(
                    marker["event"] == "complete"
                    and marker["guards"]["partial_revokes"] == 5
                    and not responses.read(1),
                    "worker cleanup",
                )
                if stop == len(lines):
                    dest.write(end)
            chunks.append(
                dict(
                    start=start,
                    stop=stop,
                    stats=stats,
                    hash=file_hash(result),
                    complete=marker,
                )
            )
            print("resumed until", stop, flush=True)
    checked_revision(PIN, plan["commit"])
    checkpoint = dict(
        prior_run=name,
        interruption=pause,
        transcript_sha256=file_hash(old / "trial.out"),
        prefix_jobs=n,
        remaining_chunks=chunks,
        finished=now(),
        resume_revision=git("rev-parse", "HEAD"),
    )
    save(
        target / "resources.json",
        dict(
            stats=dict(binary=pause["binary"], commit=plan["commit"], cleanup=True),
            continuation=checkpoint,
            seconds_since_resume=time.monotonic() - started,
            output_sha256=file_hash(target / "trial.out"),
            workload=digest(plan["jobs"]),
        ),
    )
    print("finished", target.name, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("run")
    resume(p.parse_args().run)
