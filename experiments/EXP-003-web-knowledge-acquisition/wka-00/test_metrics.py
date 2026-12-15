from unittest import TestCase
from metrics import state, count, usage


class Metrics(TestCase):
    def test_presence(self):
        self.assertEqual([state(e) for e in [{}, {"results": None}, {"results": []},
                          {"results": [{}]}, {"results": "text"}]],
                         ["absent", "null", "empty", "array", "unexpected"])

    def test_counters(self):
        actions = [dict(type="search", query="x", queries=["x", "y"]),
                   dict(type="open_page", url="u"), dict(type="findInPage", url="u"),
                   None]
        events = [dict(phase=p, id=str(i), web={"action": a if p == "end" else None})
                  for i, a in enumerate(actions) for p in ["begin", "end"]]
        c = count(events)
        self.assertEqual([c[k] for k in ("web", "search", "queries", "open", "find", "unknown_action")],
                         [4, 1, 2, 1, 1, 1])
        self.assertEqual(c["results"]["end"], {"absent": 4})

    def test_missing_ids(self):
        r = count([dict(phase="begin", web={})])
        self.assertEqual(r["web"], 0)
        self.assertEqual(r["missing_id_events"], 1)

    def test_missing_usage_is_unknown(self):
        self.assertIsNone(usage(None)["input_tokens"])
        self.assertEqual(usage({"cachedInputTokens": 0})["cached_input_tokens"], 0)
