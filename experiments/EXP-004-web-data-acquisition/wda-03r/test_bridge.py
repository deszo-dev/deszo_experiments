"""Negative controls on in-memory copies of authenticated historical evidence."""

import unittest

from bridge import BRIDGE, ROOT, project, read_logs
from local import load, sha


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.runs, self.rows = read_logs(None, load(ROOT / "freeze.json"))
        self.objects = {p.name: p.read_bytes() for p in (BRIDGE / "objects").iterdir()}
        self.ready = next(r for r in self.rows if r["ready"])
        self.child = next(r for r in self.rows if r["parent"])
        self.redirect = next(r for r in self.rows if len(r["http_chain"]) > 1)

    def reject(self, message):
        with self.assertRaisesRegex(ValueError, message):
            project(self.runs, self.rows, self.objects)

    def test_revocation(self):
        self.child["reuse"] = False
        self.reject("rights")

    def test_redirect(self):
        self.redirect["http_chain"].pop(0)
        self.reject("chain")

    def test_discovery(self):
        self.child["parent"]["representation"] = "0" * 64
        self.reject("parent")

    def test_ready(self):
        self.ready["ready"]["us"] -= 1
        self.reject("dom")

    def test_resource_hash(self):
        script = self.ready["resources"][0]["sha256"]
        self.objects[script] = b"x" + self.objects[script][1:]
        self.reject("object")

    def test_dom_length(self):
        self.ready["dom"]["bytes"] += 1
        self.reject("object")

    def test_extra_body(self):
        self.objects[sha(b"extra")] = b"extra"
        self.reject("scope_join")

    def test_missing_operation(self):
        self.rows.pop()
        self.reject("scope")

    def test_no_answer_in_parser_metadata(self):
        manifest, _ = project(self.runs, self.rows, self.objects)
        self.assertEqual(44, len(manifest))
        for m in manifest.values():
            self.assertEqual(
                set(m),
                {
                    "id",
                    "kind",
                    "sha256",
                    "bytes",
                    "rights",
                    "document_id",
                    "ref",
                    "source",
                },
            )
            self.assertFalse(
                set(m["source"])
                & {"status", "requirement", "reopened", "accepted", "split", "gold"}
            )
        self.assertEqual(
            2,
            len(
                {
                    m["sha256"]
                    for m in manifest.values()
                    if m["kind"] == "html" and m["source"]["final"].endswith("/version")
                }
            ),
        )


if __name__ == "__main__":
    unittest.main()
