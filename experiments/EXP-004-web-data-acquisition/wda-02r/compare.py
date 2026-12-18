"""Compare the two published R1 receipts without invoking either interpreter."""
from pathlib import Path
import json
import sys

import verify

HERE = Path(__file__).resolve().parent


def check(host):
    before = json.loads((HERE / f"before-{host}.json").read_bytes())
    after = json.loads((HERE / f"after-{host}.json").read_bytes())
    env = after.pop("environment")
    assert env == before["environment"] and env["system"].lower() == host and not env["optimize"]
    assert before["commit"] == verify.COMMIT and before["manifest_sha256"] == verify.MANIFEST
    assert before["tests"]["returncode"] == 0 and "Ran 17 tests " in before["tests"]["stderr"]
    assert before["registration"]["returncode"] == 0
    assert before["expected"] == before["calculated"] == 104 and before["multiset_equal"]
    names = ("audit.py", "Dockerfile", "v020/inputs.json", "v020/README.md")
    assert [before["original_positions"][p] for p in names] == [3, 6, 75, 76]
    if host == "windows":
        assert before["verification"]["returncode"] == 0
        assert before["original_positions"] == before["calculated_positions"]
        assert before["first_difference"] is None
    else:
        assert before["verification"]["returncode"] == 1
        assert "line 107" in before["verification"]["stderr"]
        assert [before["calculated_positions"][p] for p in names] == [6, 3, 76, 75]
        assert before["first_difference"]["line"] == 3
    assert after["verifier_sha256"] == verify.digest((HERE / "verify.py").read_bytes())
    assert after["tests"] == 8 and after["other_cwd_unchanged"] and after["text_crlf"] == "PASS"
    assert len(after["ordering"]) == 3 and set(after["ordering"].values()) == {verify.CANONICAL}
    assert len(after["blocked_probes"]) == 4 and len(after["rejected"]) == 42
    assert all(r["status"] == "FAIL" and r["returncode"] == 1 and r["reason"]
               for r in after["rejected"].values())
    r = after["verification"]
    assert r["status"] == "PASS" and r["returncode"] == r["new_gets"] == 0
    assert r["commit"] == verify.COMMIT and r["historical"] == verify.EXPECTED
    assert r["entries"] == 104 and r["multiset_equal"] and r["inputs"] == 33
    assert r["manifest_raw_sha256"] == r["manifest_lf_sha256"] == verify.MANIFEST
    assert r["canonical_sha256"] == verify.CANONICAL
    return after


if __name__ == "__main__":
    if not __debug__:
        sys.exit("assertions required")
    names = ("PROTOCOL.md", "README.md", "verify.py", "reproduce.py", "test_verify.py",
             "compare.py", "before-linux.json", "before-windows.json", "after-linux.json",
             "after-windows.json", "../reports/WDA-02R-plan.md", "../reports/WDA-02R.md")
    current = verify.canonical((name, verify.digest(verify.read(HERE / name))) for name in names)
    assert verify.read(HERE / "SHA256SUMS") == current, "WDA-02R checksums"
    assert check("windows") == check("linux")
    print("WDA-02R receipts match: 2 systems, 104 entries, 42 rejections per system")
