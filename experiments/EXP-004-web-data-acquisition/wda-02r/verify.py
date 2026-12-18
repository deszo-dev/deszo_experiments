"""Portable, read-only verifier for the frozen WDA-02 publication. Stdlib only."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import sys
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "01b50ee1db2ecbc77eda4d61d99b59ebddf512cc"
MANIFEST = "da5582e6e9136283e14bfcbff683f2c957af1303e1707788d12a95c25ccddaac"
CANONICAL = "c2f4a3d9e9f9168d5f5df0f0575a3908c19c06ff008b1d4f5fa4a85f370425fc"
IGNORE = "8f7fd1e73fb1cbc8e47bfd36db3838c72bf5cfc7dc7de29404db8b0405b5d24a"
REPORTS = ("../reports/WDA-02.csv", "../reports/WDA-02.md")
DIRECTORIES = {"results", "results/objects", "v020", "v020/results", "v020/results/objects"}
EXPECTED = dict(probes=9, pairs=64, runs=128, gets=490, control_gets=72, reads=322, objects=39)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read(path):
    raw = path.read_bytes()
    return raw if path.parent.name in ("objects", "fixtures") else raw.replace(b"\r\n", b"\n")


def parse(data):
    """Parse before comparison. Never open a path learned from an unchecked line."""
    require(data.endswith(b"\n"), "missing final LF")
    records = {}
    for i, line in enumerate(data[:-1].split(b"\n"), 1):
        m = re.fullmatch(rb"([0-9a-f]{64})  ([a-zA-Z0-9./_-]+)", line)
        require(m, f"invalid SHA256SUMS line {i}")
        path = m[2].decode("ascii")
        if path not in REPORTS:
            require(not {"", ".", ".."}.intersection(path.split("/")), f"forbidden path {path}")
        require(path not in records, f"duplicate path {path}")
        records[path] = m[1].decode("ascii")
    return records


def canonical(items):
    ordered = sorted(items, key=lambda pair: pair[0].encode("utf-8"))
    return b"".join(f"{value}  {name}\n".encode("utf-8") for name, value in ordered)


def is_directory(path):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            f"link or reparse point {path.name}")
    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), f"special file {path.name}")
    return stat.S_ISDIR(info.st_mode)


def exact(relative, directory=False):
    """Check each actual component's spelling, even on a case-insensitive volume."""
    path = ROOT
    for part in relative.split("/"):
        require(part not in ("", ".", ".."), f"invalid component in {relative}")
        path = next((p for p in path.iterdir() if p.name == part), None)
        require(path is not None, f"missing or wrong case {relative}")
        actual_dir = is_directory(path)
    require(actual_dir == directory, f"wrong type {relative}")
    return path


def inventory(old):
    """Enumerate the actual archive, not the paths advertised by SHA256SUMS."""
    pending = [old]
    files = {}
    while pending:
        for entry in pending.pop().iterdir():
            name = entry.relative_to(old).as_posix()
            if is_directory(entry):
                require(name in DIRECTORIES, f"extra directory {name}")
                pending.append(entry)
            else:
                require(name not in files, f"duplicate file {name}")
                files[name] = entry
    for name in REPORTS:
        files[name] = exact(name[3:])
    return files


def authenticate():
    files = inventory(exact("wda-02", directory=True))
    require("SHA256SUMS" in files, "missing SHA256SUMS")
    require(".gitignore" in files, "missing .gitignore")
    require(digest(read(files.pop(".gitignore"))) == IGNORE, "changed .gitignore")
    raw = files.pop("SHA256SUMS").read_bytes()
    data = raw.replace(b"\r\n", b"\n")
    registered = parse(data)
    missing = registered.keys() - files.keys()
    extra = files.keys() - registered.keys()
    require(not (missing or extra), f"inventory missing={sorted(missing)} extra={sorted(extra)}")
    contents = {name: read(path) for name, path in files.items()}
    actual = {name: digest(data) for name, data in contents.items()}
    for name, value in actual.items():
        require(registered[name] == value, f"checksum mismatch {name}")
    # An attacker could change an object AND its line. Anchor the original bytes
    # (LF text convention) before following any input references or executing code.
    require(digest(data) == MANIFEST, "untrusted SHA256SUMS")
    checksum = digest(canonical(actual.items()))
    require(len(actual) == 104 and checksum == CANONICAL, "canonical inventory mismatch")
    inputs = json.loads(contents["inputs.json"])
    for name, value in inputs.items():
        if name.startswith("../"):
            files[name] = exact(name[3:])
            contents[name] = read(files[name])
        require(digest(contents[name]) == value, f"registered input mismatch {name}")
    receipt = dict(commit=COMMIT, manifest_raw_sha256=digest(raw), manifest_lf_sha256=digest(data),
                   canonical_sha256=checksum, entries=len(actual), inputs=len(inputs))
    return files, contents, actual, receipt


def legacy(files, contents):
    """Load only authenticated source, never ambient modules or cached bytecode."""
    modules = {}
    for name in ("fixtures", "check_boundary", "worker", "robots_policy", "freeze",
                 "report", "audit", "verify"):
        key = ("../wda-01/" if name == "robots_policy" else "") + name + ".py"
        path = files[key]
        module = ModuleType(name)
        module.__file__ = str(path)
        modules[name] = module
        if name != "verify":
            sys.modules[name] = module
        # audit.py inserts wda-01 on import. Keep its imports confined to the
        # verified modules above and restore the isolated search path immediately.
        before = sys.path[:]
        try:
            exec(compile(contents[key], str(path), "exec", dont_inherit=True), vars(module))
        finally:
            sys.path[:] = before
    return modules


def verify():
    require(__debug__, "assertions required: disable -O and -OO")
    blocked = []

    def offline(event, args):
        if event.startswith(("socket.", "subprocess.", "os.system", "os.spawn", "os.posix_spawn",
                             "os.exec", "os.fork", "os.startfile", "_winapi.CreateProcess")):
            blocked.append(event)
            raise PermissionError(f"offline verification forbids {event}")

    sys.addaudithook(offline)
    files, contents, actual, receipt = authenticate()
    modules = legacy(files, contents)
    modules["freeze"].check()
    original = modules["verify"]
    # validate() calls projections() in memory and compares each of the three
    # outputs with its archived normalized bytes, including the adjacent CSV.
    summary = original.validate()
    require(summary == EXPECTED, f"unexpected historical totals {summary}")
    regenerated = parse(original.checksums().encode("utf-8"))
    require(Counter(regenerated.items()) == Counter(actual.items()), "legacy record mismatch")
    require(not blocked, f"blocked operations {blocked}")
    derived = {key: actual[key] for key in ("results/pairs.jsonl", "results/wda-03.jsonl", REPORTS[0])}
    return dict(receipt, historical=summary, projections_sha256=derived,
                multiset_equal=True, new_gets=0, status="PASS")


if __name__ == "__main__":
    try:
        print(json.dumps(verify(), sort_keys=True))
    except Exception as exc:
        tb = exc.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        location = f"{Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}"
        print(json.dumps(dict(status="FAIL", reason=f"{type(exc).__name__}: {exc}",
                              location=location)), file=sys.stderr)
        sys.exit(1)
