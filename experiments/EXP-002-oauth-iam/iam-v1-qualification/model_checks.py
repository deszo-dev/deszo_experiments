import hashlib
import json
import pathlib
import platform
import sys
import unittest
from datetime import datetime, timezone

here = pathlib.Path(__file__).resolve().parent


class Cases(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.names = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.names.append(test.id())


def digest(name):
    return hashlib.sha256(
        (here / name).read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()


if __name__ == "__main__":
    tests = unittest.defaultTestLoader.discover(str(here), pattern="test_*.py")
    results = Cases()
    tests.run(results)
    if (
        not results.wasSuccessful()
        or len(results.names) != results.testsRun
        or results.testsRun < 11
    ):
        sys.exit("Model suite failed or incomplete")
    print(
        json.dumps(
            dict(
                type="LOCAL MODEL ONLY, without AS or real credentials",
                timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                python=platform.python_version(),
                files={
                    n: digest(n)
                    for n in (
                        "test_local.py",
                        "test_client.py",
                        "accounts.py",
                        "model_checks.py",
                        "../harness/checks.py",
                        "../iam-02/transport.py",
                    )
                },
                passed=sorted(results.names),
            ),
            indent=2,
        )
    )
