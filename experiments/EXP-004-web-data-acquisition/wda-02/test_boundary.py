import unittest
from check_boundary import assess


class Controls(unittest.TestCase):
    def setUp(self):
        self.targets = {"root", "script", "pdf"}
        self.block = {"blocked_redirect"}
        self.origin = [dict(operation_id=k, endpoint=k, method="GET") for k in sorted(self.targets)]
        self.gate = [dict(e, decision="allow", decided_us=2, sent_us=3) for e in self.origin]
        self.gate.append(dict(operation_id="r", endpoint="blocked_redirect", decision="deny"))

    def verdict(self, isolated=True, complete=True):
        return assess(self.targets, self.block, self.gate, self.origin,
                      isolated=isolated, complete=complete, stopped_at=5)

    def test_complete(self):
        self.assertEqual(self.verdict(), "PASS")
        self.assertEqual(self.verdict(isolated=False), "INCONCLUSIVE")
        self.assertEqual(self.verdict(complete=False), "INCONCLUSIVE")
        self.gate.pop()
        self.assertEqual(self.verdict(), "INCONCLUSIVE")

    def test_download_in_origin_only(self):
        self.gate = [x for x in self.gate if x["endpoint"] != "pdf"]
        self.assertEqual(self.verdict(), "FAIL")

    def test_denied_reached_origin(self):
        self.origin.append(dict(operation_id="r", endpoint="blocked_redirect", method="GET"))
        self.assertEqual(self.verdict(), "FAIL")

    def test_late_approval_or_dispatch(self):
        self.gate[0]["decided_us"] = 4
        self.assertEqual(self.verdict(), "FAIL")
        self.gate[0]["sent_us"] = 5
        self.assertEqual(self.verdict(), "FAIL")

    def test_extra_or_repeated_dispatch(self):
        for endpoint in ("extra", "pdf"):
            item = dict(self.origin[0], endpoint=endpoint, operation_id="second")
            self.origin.append(item)
            self.gate.append(dict(item, decision="allow", decided_us=1, sent_us=2))
            self.assertEqual(self.verdict(), "FAIL")
            self.gate.pop()
            self.origin.pop()

    def test_duplicate(self):
        self.origin.append(self.origin[0])
        self.assertEqual(self.verdict(), "FAIL")
