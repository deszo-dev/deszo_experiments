"""Exercise the actual CLI, changing evidence only inside disposable copies."""
from contextlib import contextmanager
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import random
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import reproduce
import verify

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "wda-02"
SCRIPT = HERE / "verify.py"
TABLE = "09e95498c284137ca9f9558cfcafc92d44a3b709e85ed431b67039da1c9228f6"
OBJECT = "results/objects/" + TABLE
EVIDENCE = {"rejected": {}}


def snapshot(root):
    return {p.relative_to(root).as_posix(): verify.digest(p.read_bytes()) if p.is_file() else None
            for p in root.rglob("*")}


@contextmanager
def sandbox():
    # Use exact, authenticated input names. Do not follow untrusted references.
    files, _, _, _ = verify.authenticate()
    with TemporaryDirectory(prefix="WDA-02R архив ") as t:
        root = Path(t) / "Копия данных"
        old = root / OLD.name
        shutil.copytree(OLD, old)
        for name, file in files.items():
            if name.startswith("../"):
                target = old / name
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(file, target)
        script = root / HERE.name / SCRIPT.name
        script.parent.mkdir()
        shutil.copyfile(SCRIPT, script)
        other = Path(t) / "Внешний каталог"
        other.mkdir()
        yield old, script, other


def cli(script, cwd, *options):
    p = subprocess.run([sys.executable, "-I", "-B", "-S", *options, str(script)],
                       capture_output=True, cwd=cwd, text=True, timeout=30)
    result = json.loads(p.stderr if p.returncode else p.stdout)
    return {"returncode": p.returncode, **result}


def flip(path):
    data = path.read_bytes()
    path.write_bytes(bytes([data[0] ^ 1]) + data[1:])


def lf(path):
    original = path.read_bytes()
    normalized = original.replace(b"\r\n", b"\n")
    if normalized == original:
        raise ValueError("test requires CRLF")
    path.write_bytes(normalized)


def different_case(path):
    temp = path.with_name("temporary-name")
    path.rename(temp)
    temp.rename(path.with_name(path.name.swapcase()))


def link(path):
    outside = path.parents[1] / ("copy-" + path.name)
    path.rename(outside)
    path.symlink_to(outside, target_is_directory=outside.is_dir())


def change_both(old):
    flip(old / OBJECT)
    sums = old / "SHA256SUMS"
    new = verify.digest((old / OBJECT).read_bytes()).encode()
    # Keep the path unchanged and replace only the checksum on this line.
    before = TABLE.encode() + b"  " + OBJECT.encode()
    after = new + b"  " + OBJECT.encode()
    sums.write_bytes(sums.read_bytes().replace(before, after))


class Verification(unittest.TestCase):
    def reject(self, key, change, reason, *options):
        with self.subTest(case=key), sandbox() as (old, script, cwd):
            change(old)
            before = snapshot(old.parent)
            answer = cli(script, cwd, *options)
            self.assertEqual(snapshot(old.parent), before)
            self.assertEqual(answer["returncode"], 1)
            self.assertEqual(answer["status"], "FAIL")
            self.assertIn(reason, answer["reason"])
            EVIDENCE["rejected"][key] = answer

    def test_original_and_other_cwd(self):
        first = cli(SCRIPT, HERE)
        self.assertEqual((first["returncode"], first["status"]), (0, "PASS"))
        self.assertEqual(first["historical"], verify.EXPECTED)
        self.assertEqual(first["canonical_sha256"], verify.CANONICAL)
        self.assertEqual(first["manifest_raw_sha256"], verify.MANIFEST)
        self.assertEqual(first["entries"], 104)
        self.assertEqual(first["inputs"], 33)
        self.assertTrue(first["multiset_equal"])
        self.assertEqual(first["new_gets"], 0)
        with sandbox() as (old, script, cwd):
            root = old.parent
            before = snapshot(root)
            self.assertEqual(first, cli(script, cwd))
            self.assertEqual(snapshot(root), before)
            EVIDENCE["other_cwd_unchanged"] = True
            for path in ("audit.py", "v020/README.md", "../reports/WDA-02.csv", "inputs.json"):
                p = old / path
                p.write_bytes(verify.read(p).replace(b"\n", b"\r\n"))
            self.assertNotEqual(snapshot(root), before)
            self.assertEqual(first, cli(script, cwd))
            EVIDENCE["text_crlf"] = "PASS"
        EVIDENCE["verification"] = first

    def test_sort_order(self):
        records = verify.parse(verify.read(OLD / "SHA256SUMS"))
        rng = random.Random(20261218)
        hashes = {}
        for kind in (PureWindowsPath, PurePosixPath):
            paths = sorted(kind(path) for path in records)
            entries = [(path.as_posix(), records[path.as_posix()]) for path in paths]
            for _ in range(10):
                self.assertEqual(verify.digest(verify.canonical(entries)), verify.CANONICAL)
                rng.shuffle(entries)
            hashes[kind.__name__] = verify.digest(verify.canonical(entries))
        original = Path.iterdir

        def unordered(path):
            items = list(original(path))
            rng.shuffle(items)
            return iter(items)

        with patch.object(Path, "iterdir", unordered):
            for _ in range(3):
                _, _, _, summary = verify.authenticate()
                self.assertEqual(summary["canonical_sha256"], verify.CANONICAL)
        hashes["shuffled_filesystem"] = summary["canonical_sha256"]
        self.assertEqual(verify.canonical([("ё", "1"), ("я", "2"), ("A", "3"), ("a", "4")]),
                         "3  A\n4  a\n2  я\n1  ё\n".encode())
        EVIDENCE["ordering"] = hashes

    def test_manifest(self):
        bad = "invalid SHA256SUMS line 1"
        rows = (OLD / "SHA256SUMS").read_bytes().splitlines(keepends=True)
        first = rows[0]
        for key, replacement, reason in (
            ("duplicate", first * 2, "duplicate path .dockerignore"),
            ("duplicate_new_hash", first + b"0" * 64 + first[64:], "duplicate path .dockerignore"),
            ("short_digest", first[1:], bad),
            ("non_hex_digest", b"g" + first[1:], bad),
            ("uppercase_digest", first.upper(), bad),
            ("wrong_separator", first.replace(b"  ", b" "), bad),
            ("wrong_case", first.replace(b".dockerignore", b".Dockerignore"), "inventory missing"),
            ("traversal", first[:66] + b"../wda-01/robots_policy.py\n", "forbidden path"),
            ("unlisted_report", first[:66] + b"../reports/other.md\n", "forbidden path"),
            ("absolute", first[:66] + b"/tmp/stale\n", "forbidden path"),
            ("drive", first[:66] + b"C:/temp/x\n", bad),
            ("backslash", first[:66] + b"results\\file\n", bad),
            ("dot", first[:66] + b"results/./file\n", "forbidden path"),
            ("double_slash", first[:66] + b"results//file\n", "forbidden path"),
            ("omitted_line", b"", "inventory missing"),
            ("changed_digest", b"0" * 64 + first[64:], "checksum mismatch .dockerignore"),
        ):
            data = replacement + b"".join(rows[1:])
            self.reject(key, lambda old: (old / "SHA256SUMS").write_bytes(data), reason)
        self.reject("missing_lf", lambda old: (old / "SHA256SUMS").write_bytes(b"".join(rows)[:-1]),
                    "missing final LF")
        self.reject("reordered_manifest", lambda old: (old / "SHA256SUMS").write_bytes(b"".join(rows[::-1])),
                    "untrusted SHA256SUMS")
        self.reject("coordinated", change_both, "untrusted SHA256SUMS")

    def test_files(self):
        for path in (OBJECT, "v020/" + OBJECT, "results/measure.jsonl", "results/wda-03.jsonl",
                     "../reports/WDA-02.csv", "freeze.py", "inputs.json", "inputs-registered.json",
                     "verify.py", "report.py"):
            self.reject("flip " + path, lambda old: flip(old / path), "checksum mismatch " + path)
        self.reject("absent", lambda old: (old / OBJECT).unlink(), "inventory missing")
        self.reject("extra", lambda old: (old / "results/objects/extra").write_bytes(b"x"), "extra=")
        self.reject("new_directory", lambda old: (old / "unknown").mkdir(), "extra directory")
        self.reject("case_renamed", lambda old: different_case(old / "audit.py"), "inventory missing")
        self.reject("case_report", lambda old: different_case(old / "../reports/WDA-02.csv"), "wrong case")
        self.reject("object_eol", lambda old: lf(old / OBJECT), "checksum mismatch " + OBJECT)
        self.reject("fixture_eol", lambda old: lf(old / "../wda-01/fixtures/table.dat"),
                    "registered input mismatch")
        self.reject("dependency", lambda old: flip(old / "../wda-01/robots_policy.py"),
                    "registered input mismatch")
        self.reject("ignore", lambda old: flip(old / ".gitignore"), "changed .gitignore")

    def test_file_link(self):
        self.reject("file_link", lambda old: link(old / "audit.py"), "link or reparse point")

    def test_directory_link(self):
        self.reject("directory_link", lambda old: link(old / "results"), "link or reparse point")

    def test_assertions(self):
        # Breaking the archive confirms that the optimizer check runs first.
        for option in ("-O", "-OO"):
            self.reject(option, lambda old: (old / "SHA256SUMS").unlink(), "assertions required", option)

    def test_offline_guard(self):
        # A nonexistent executable cannot start even if the guard regresses.
        probe = """
import json, runpy, socket, subprocess, sys
verifier = runpy.run_path(sys.argv[1])
verifier['verify']()
denied = []
for operation in (socket.socket, lambda: subprocess.Popen(['no-such-wda02r-command']),
                  lambda: sys.audit('os.system'), lambda: sys.audit('os.fork')):
    try:
        operation()
    except PermissionError as exc:
        denied.append(str(exc))
print(json.dumps(denied))
"""
        out = subprocess.check_output([sys.executable, "-I", "-B", "-S", "-c", probe, str(SCRIPT)],
                                      timeout=30)
        blocked = json.loads(out)
        self.assertEqual(blocked, ["offline verification forbids " + event for event in (
            "socket.__new__", "subprocess.Popen", "os.system", "os.fork")])
        EVIDENCE["blocked_probes"] = blocked


if __name__ == "__main__":
    if sys.argv[1:] == ["--receipt"]:
        result = unittest.main(argv=[sys.argv[0]], exit=False).result
        if not result.wasSuccessful() or result.skipped:
            sys.exit(1)
        print(json.dumps(dict(EVIDENCE, environment=reproduce.environment(), tests=result.testsRun,
                              verifier_sha256=verify.digest(SCRIPT.read_bytes())), indent=2, sort_keys=True))
    else:
        unittest.main()
