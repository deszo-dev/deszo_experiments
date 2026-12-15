"""Read-only checks of the documentary K0 record. No network, Docker or D0."""

import argparse
import csv
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPORTS = ROOT / "reports"
STAGE = "IAM-KEYCLOAK-FINAL"
SOURCE = "e514445f9dcdabc5bdcf67cab56c1e49655de067"
SIZES = {"P0": 23, "P1": 7, "P2": 22}
ARMS = {"K-STABLE": ("A1", []), "K-EXPERIMENTAL": ("A1x", ["resource-indicators"])}


def require(ok, detail):
    if not ok:
        raise SystemExit(f"Mismatch: {detail}")


def raw(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def load(path):
    return json.loads(raw(path))


def table(name):
    with (REPORTS / name).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def check_blob(path, data, record):
    require(hashlib.sha256(data).hexdigest() == record["sha256"], f"sha256 {path}")
    header = f"blob {len(data)}\0".encode()
    # Git object IDs are checked alongside the content SHA-256.
    require(
        hashlib.sha1(header + data).hexdigest() == record["git_blob"],
        f"Git blob {path}",
    )


def check_inputs(profile, sources):
    require(profile["stage"] == sources["stage"] == STAGE, "stage")
    require(
        profile["version"] == "0.1.6" and profile["release"] == "26.8.2", "versions"
    )
    for name in ("sources.json", "images.json", "../reports/IAM-KEYCLOAK-FINAL.csv"):
        require(
            hashlib.sha256(raw(HERE / name)).hexdigest() == profile["hashes"][name],
            name,
        )
    for name, record in sources["inputs"].items():
        check_blob(name, raw(ROOT / name), record)
    plan = sources["inputs"][f"reports/{STAGE}-plan.md"]
    require(
        plan["git_blob"] == "903228520712241e0e83b42c840ab9ab3b8402b2", "plan binding"
    )
    parent = load(ROOT / "iam-sec-final/profile.json")
    require(parent["version"] == profile["inherits"]["version"] == "0.1.5", "parent")
    for key in ("rules", "policy", "source_policy"):
        require(parent[key] == profile[key], key)
    require(profile["target_only"]["runtime_attempts"] == 0, "K0 scope")
    require(profile["arms"].keys() == ARMS.keys(), "arms")
    for key, (old, flags) in ARMS.items():
        arm = profile["arms"][key]
        require(
            arm["lineage"] == old and arm["enabled_experimental_features"] == flags, key
        )
        require(
            arm["static_registration"] and not arm["cimd"] and not arm["dcr_used"], key
        )
        require(
            (arm["stop"], arm["screening"], arm["runtime"])
            == ("K0", "NO GO", "NOT RUN"),
            key,
        )
    print(
        f"Inputs {len(sources['inputs'])}, inherited policy and two K0 decisions consistent"
    )


def check_supply():
    data = load(HERE / "images.json")
    lock = load(ROOT / "iam-01/images.json")
    require(set(data["images"]) == {"A1", "db", "proxy"}, "images")
    for key, image in data["images"].items():
        for field in ("tag", "platform", "index", "image"):
            require(lock[key][field] == image[field], (key, field))
        require(image["index_digest"] == image["tag_digest"] == image["index"], key)
        digest = image["image"].split("@")[1]
        require(image["platform_digest"] == image["local_id"] == digest, key)
        require(image["index_amd64"] == image["tag_amd64"] == [digest], key)
        require(image["platform"] == image["local_platform"] == "linux/amd64", key)
    modules = data["modules"]
    require(len(modules) == 5, "module count")
    total = 0
    for name, module in modules.items():
        require(module["image_sha256"] == module["maven_sha256"], name)
        detail = module["sources"]
        require(
            detail["git_java"] == detail["common_paths"] == detail["identical"], name
        )
        require(detail["different"] == 0, name)
        total += detail["identical"]
    require(total == 2932, "Java count")
    print(
        f"Recorded supply comparisons agree for 3 images, 5 JARs and {total} Java files"
    )


def check_matrix(profile, screening):
    spec = load(ROOT / "iam-00/CASES.json")["cases"]
    expected = {(q, c["id"]): c for q in SIZES for c in spec if q in c["profiles"]}
    require(Counter(q for q, _ in expected) == SIZES, "CASES profile sizes")
    for q in SIZES:
        require(profile["cases"][q] == [i for p, i in expected if p == q], q)
    history = {}
    for name in ("IAM-01R.csv", "IAM-02.csv", "IAM-02R.csv"):
        for h in table(name):
            if h["arm"] in ("A1", "A1x") and h["profile"] in SIZES:
                key = (h["arm"], h["profile"], h["case"])
                require(key not in history, key)
                history[key] = name, h
    current = table(f"{STAGE}.csv")
    remaining = {(a, q, i) for a in ARMS for q, i in expected}
    require(len(current) == len(remaining) == len(history) == 104, "coverage")
    for row in current:
        arm, q, case = key = (row["arm"], row["profile"], row["case"])
        require(key in remaining, key)
        remaining.remove(key)
        src = expected[q, case]
        for col in ("actor", "severity", "applicability"):
            require(row[col] == src[col], (key, col))
        require(row["case_source"] == f"../iam-00/CASES.json#{case}", key)
        require(row["mode"] == profile["mode_review"].get(case, "in scope"), key)
        old = ARMS[arm][0]
        name, h = history[old, q, case]
        require(row["historical_source"] == name, key)
        for col, origin in (
            ("arm", "arm"),
            ("verdict", "verdict"),
            ("component", "owner"),
            ("reason", "reason"),
            ("run_id", "run_id"),
            ("evidence", "observation"),
        ):
            require(row["historical_" + col] == h[origin], (key, col))
        require((REPORTS / h["observation"]).is_file(), key)
        require(row["assessment"] == "NOT RUN" and not row["run_id"], key)
        require(
            all(
                row[k]
                for k in (
                    "classification",
                    "component",
                    "reason",
                    "current_observation",
                )
            ),
            key,
        )
        ref, anchor = row["evidence"].split("#")
        require((REPORTS / ref).resolve() == HERE / "SCREENING.md", key)
        require(f'id="{anchor}"' in screening, key)
    require(not remaining, "missing rows")
    print(
        "104 unique cases match CASES and historical rows. Each arm NOT RUN P0=23 P1=7 P2=22"
    )


def check_tag(repo, upstream, screening):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args])

    require(upstream["commit"] == SOURCE and upstream["tag"] == "26.8.2", "tag")
    if repo:
        require(
            git("rev-parse", "26.8.2^{commit}").decode().strip() == SOURCE, "commit"
        )
        require(
            git("rev-parse", SOURCE + "^{tree}").decode().strip() == upstream["tree"],
            "tree",
        )
    declared = set()
    for item in upstream["files"].values():
        path = item["path"]
        if repo:
            data = git("show", f"{SOURCE}:{path}")
            check_blob(path, data, item)
        for a, b in item["lines"]:
            require(1 <= a <= b and (not repo or b <= len(data.splitlines())), path)
            declared.add(f"{path}#L{a}" + (f"-L{b}" if a != b else ""))
    prefix = upstream["url"] + "/blob/" + SOURCE + "/"
    refs = set(re.findall(re.escape(prefix) + r"([^)]+)", screening))
    require(refs and refs <= declared, refs - declared)
    require(
        {r.split("#")[0] for r in refs}
        == {i["path"] for i in upstream["files"].values()},
        "source links",
    )
    print(
        f"Declared source references {len(refs)}. "
        + (
            f"Verified {len(upstream['files'])} upstream blobs"
            if repo
            else "Upstream bytes not rechecked (use --upstream)"
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--upstream", type=Path, help="Local Git repository containing tag 26.8.2"
    )
    args = parser.parse_args()
    profile = load(HERE / "profile.json")
    sources = load(HERE / "sources.json")
    screening = (HERE / "SCREENING.md").read_text(encoding="utf-8")
    check_inputs(profile, sources)
    check_supply()
    check_matrix(profile, screening)
    check_tag(args.upstream, sources["upstream"], screening)
    print("Documentary checks only. No AS verdict or independent review.")


if __name__ == "__main__":
    main()
