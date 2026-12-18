import json
import unittest
from collections import deque
from urllib.parse import urljoin
from unittest.mock import patch
from fixtures import graphs, schedule, LIMITS, HERE, BASE, digest, original, manual, PDF
from gate import denial
from worker import Trial, normalize, Anchors
from audit import check


class Protocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gs, cls.bodies = graphs()

    def trial(self, adapter, d, name="positive"):
        starts = self.gs[name]["starts"]
        return Trial(dict(starts=starts, depth=d if adapter != "A0" else 0,
                          dir=".", probe=None, scope=[BASE]))

    def test_frozen(self):
        self.assertEqual(self.gs, json.loads((HERE/"graph.json").read_text()))
        self.assertEqual(list(schedule(self.gs)), json.loads((HERE/"series.json").read_text()))
        self.assertEqual(LIMITS, json.loads((HERE/"limits.json").read_text()))
        self.assertEqual(len({s["run"] for s in schedule(self.gs)}), 137)

    def test_frontier(self):
        with patch("socket.socket", side_effect=AssertionError("network")):
            for a in ["A0", "C01", "C02"]:
                t = self.trial(a, 2)
                self.assertEqual(list(t.depth), [BASE+"/root", BASE+"/other"])
                self.assertIsNone(t.queue(BASE+"/root", "./other#fragment"))
                self.assertIsNone(t.queue(BASE+"/root", "https://outside.invalid/"))
                for link in Anchors(self.bodies[self.gs["positive"]["nodes"][BASE+"/root"]["sha256"]]).links:
                    t.queue(BASE+"/root", link)
                self.assertEqual(list(t.depth)[2:], [] if a == "A0" else
                                 [BASE+p for p in ["/table", "/dead", "/hub", "/private/file"]])
                t.stopped = True
                fresh = self.trial(a, 2)
                self.assertFalse(fresh.stopped)
                self.assertEqual(list(fresh.depth), list(t.depth)[:2])

    def test_url(self):
        for href in ["//example.invalid/", "http://x@127.0.0.1:8780/ok", "/x?y", "/a%2fb", "/a\\b",
                     "file:///x", "data:text/plain,no", "http://127.0.0.1:8781/ok"]:
            self.assertIsNone(normalize(BASE+"/root", href, [BASE]))
        self.assertEqual(normalize(BASE+"/a/b", "../c#d", [BASE]), BASE+"/c")

    def test_limits(self):
        nodes = self.gs["positive"]["nodes"]
        params = dict(nodes=nodes, url=BASE+"/root", method="GET", stopped=None, hops=2, count=39,
                      docs=11, wire=0, now=1, deadline=2, kind="document")
        self.assertIsNone(denial(**params))
        for changes, reason in [
            (dict(stopped=1), "stopped"), (dict(method="HEAD"), "method"),
            (dict(url=BASE+"/missing"), "scope"), (dict(now=2), "deadline"),
            (dict(hops=3), "redirect_limit"), (dict(count=40), "get_limit"),
            (dict(docs=12), "document_limit"), (dict(wire=LIMITS["total"]), "total_limit"),
            (dict(nodes={BASE+"/root": {"bytes": LIMITS["wire"]+1}}), "body_limit"),
            (dict(kind="robots", nodes={BASE+"/root": {"bytes": 524289}}), "body_limit")]:
            self.assertEqual(denial(**(params | changes)), reason)

    def test_independent_labels(self):
        g = self.gs["D3-wrong"]
        self.assertEqual(check(manual("QZ-720 A"), PDF, g["targets"])[0], "accepted")
        self.assertEqual(check(manual("QZ-721 A"), PDF, g["targets"])[0], "wrong_model")
        self.assertEqual(check(manual("QZ-720 B"), PDF, g["targets"])[0], "wrong_model")
        self.assertEqual(check(b"<html>", PDF, g["targets"])[0], "invalid_pdf")
        original_pdf = original("sample.pdf")
        self.assertEqual(check(original_pdf, PDF, self.gs["positive"]["targets"])[1], "pdf-row")
        self.assertNotEqual(digest(original("table.dat")), digest(original("update.dat")))

    def test_reachability_without_network(self):
        # Separate from both schedulers. These two edges are the expected ready markers.
        ready = {("positive", "/root"): "/new", ("D3-ready", "/card"): "/a.pdf"}
        for spec in schedule(self.gs):
            if not spec["pair"]:
                continue
            graph = self.gs[spec["graph"]]
            todo = deque((u, 0) for u in graph["starts"])
            seen, useful = set(), set()
            while todo:
                url, depth = todo.popleft()
                if url in seen or not url.startswith(BASE+"/") or "/private/" in url:
                    continue
                seen.add(url)
                node = graph["nodes"][url]
                if node["location"]:
                    todo.appendleft((urljoin(url, node["location"]), depth))
                    continue
                if node["sha256"] in graph["targets"]:
                    useful.add(node["sha256"])
                if node["status"] == 429 or url == graph["stop"]:
                    break
                if depth < spec["depth"] and node["mime"] == "text/html":
                    links = Anchors(self.bodies[node["sha256"]]).links
                    extra = ready.get((spec["graph"], url[len(BASE):]))
                    if extra and spec["adapter"] == "C01":
                        links.append(extra)
                    todo.extend((urljoin(url, link).split("#")[0], depth+1) for link in links)
            self.assertEqual(sorted(graph["targets"][k] for k in useful), spec["expected"], spec["run"])

    def test_policy_for_each_adapter(self):
        import test_robots_policy
        for adapter in ("A0", "C01", "C02"):
            with self.subTest(adapter=adapter):
                suite = unittest.defaultTestLoader.loadTestsFromModule(test_robots_policy)
                result = unittest.TestResult()
                suite.run(result)
                self.assertEqual(result.testsRun, 5)
                self.assertTrue(result.wasSuccessful(), result.errors + result.failures)


if __name__ == "__main__":
    unittest.main()
