"""Record the unchanged WDA-02 commands on a trusted, clean checkout."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

OLD = Path(__file__).resolve().parents[1] / "wda-02"
SOURCE = "01b50ee1db2ecbc77eda4d61d99b59ebddf512cc"
SUMS = "da5582e6e9136283e14bfcbff683f2c957af1303e1707788d12a95c25ccddaac"


def environment():
    info = dict(system=platform.system(), python=platform.python_version(),
                machine=platform.machine(), optimize=sys.flags.optimize)
    if sys.platform == "win32":
        info["nt_version"] = platform.version()
        info["build"] = sys.getwindowsversion().build
    else:
        info["release"] = platform.release()
        info["distribution"] = platform.freedesktop_os_release()["PRETTY_NAME"]
    return info


def invoke(*args):
    cmd = [sys.executable, "-B", "-S", *args]
    p = subprocess.run(cmd, capture_output=True, cwd=OLD, text=True)
    return dict(argv=[Path(cmd[0]).name, *cmd[1:]], returncode=p.returncode,
                stdout=p.stdout, stderr=p.stderr.replace(str(OLD), "<wda-02>"))


def positions(lines):
    names = [s[66:] for s in lines]
    return {name: names.index(name) + 1 for name in (
        "Dockerfile", "audit.py", "v020/README.md", "v020/inputs.json")}


def record():
    if not __debug__ or sys.version_info[:2] not in ((3, 11), (3, 12)):
        raise SystemExit("use Python 3.11 or 3.12 with assertions")
    source = (OLD / "SHA256SUMS").read_bytes()
    if sha256(source).hexdigest() != SUMS:
        raise SystemExit("wrong source manifest")
    tests = invoke("-m", "unittest", "discover")
    registration = invoke("freeze.py", "check")
    verification = invoke("verify.py")
    actual = invoke("-c", "import verify; print(verify.checksums(), end='')")
    if actual["returncode"] != 0:
        raise RuntimeError(actual["stderr"])
    expected = source.decode().splitlines()
    got = actual["stdout"].splitlines()
    first = next((dict(line=i, archived=a, calculated=b)
                  for i, (a, b) in enumerate(zip(expected, got), 1) if a != b), None)
    same = Counter(expected) == Counter(got)
    result = dict(environment=environment(), commit=SOURCE, manifest_sha256=SUMS,
                  tests=tests, registration=registration, verification=verification,
                  expected=len(expected), calculated=len(got), multiset_equal=same,
                  first_difference=first, original_positions=positions(expected),
                  calculated_positions=positions(got))
    print(json.dumps(result, indent=2, sort_keys=True))
    # A nonzero original exit is evidence only for the documented final assertion.
    assert tests["returncode"] == 0 and re.search(r"Ran 17 tests ", tests["stderr"])
    assert registration["returncode"] == 0 and same and len(expected) == 104
    if first:
        assert verification["returncode"] == 1
        assert 'line 107' in verification["stderr"] and 'AssertionError' in verification["stderr"]
    else:
        assert verification["returncode"] == 0


if __name__ == "__main__":
    record()
