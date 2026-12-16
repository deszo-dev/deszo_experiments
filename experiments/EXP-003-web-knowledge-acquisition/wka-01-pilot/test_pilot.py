import copy
import unittest

from common import dump, parse, sha, packet
from controls import case, run
from evaluate import locate, representation, outcome, adjudicate
from schedule import authorize, request_for
from transport import Capture, IsolationError, classify


class Tests(unittest.TestCase):
    def setUp(self):
        self.req, self.a, self.g = case()
        self.req["tasks"] = self.req["tasks"][:1]
        self.r = dict(
            version=self.req["version"],
            as_of=self.req["as_of"],
            answers=[self.a],
            extras=[],
        )

    def test_controls(self):
        run()

    def test_packet(self):
        self.assertEqual(packet(dump(self.req)), self.req)
        self.assertRaises(ValueError, packet, dump(dict(self.req, extra=True)))
        self.assertRaises(ValueError, packet, b" " + dump(self.req))

    def test_utf8(self):
        b = self.req["blocks"][0]
        b["text"] = "два\r\nново-\nго три три аааб"
        self.a["evidence"] = [
            dict(block=b["id"], quote=q)
            for q in ("ново-\nго", "нового", "три", "аа", "")
        ]
        hits = locate(self.req, self.r, sha(representation(self.req)))[self.a["id"]]
        self.assertEqual(
            [h["match"] for h in hits],
            ["exact", "absent", "ambiguous", "ambiguous", "absent"],
        )
        self.assertEqual(hits[0]["source"], [8, 22])
        self.assertEqual(hits[0]["local"], hits[0]["source"])

    def test_ids(self):
        parse(dump(self.r), self.req)
        for rows in (
            [],
            [self.a, self.a],
            [dict(self.a, id="wrong")],
            [dict(self.a, unused=True)],
        ):
            self.assertRaises(
                ValueError, parse, dump(dict(self.r, answers=rows)), self.req
            )
        self.assertRaises(
            ValueError,
            parse,
            dump(self.r).replace(b'"extras":[]', b'"extras":[],"extras":[]'),
            self.req,
        )

    def test_eligibility(self):
        g = dict(access="pilot-dev", tasks=["x", "y"], version="v")
        d = dict(id="v", series="F", split="dev")
        jobs = {"x": dict(series="F"), "y": dict(series="F")}
        authorize(g, jobs, d)
        for z in [dict(g, access="audit-only"), dict(g, version="w")]:
            self.assertRaises(ValueError, authorize, z, jobs, d)
        self.assertRaises(ValueError, authorize, g, jobs, dict(d, split="closed"))
        for s in ("K", "L", "I"):
            self.assertRaises(ValueError, authorize, g, dict(jobs, y=dict(series=s)), d)
        self.assertRaises(ValueError, request_for, dict(name="fake", mode="A"), {})

    def test_events(self):
        cap = Capture({}, dump(self.req))
        for typ in (
            "webSearch",
            "commandExecution",
            "mcpToolCall",
            "fileChange",
            "contextCompaction",
        ):
            self.assertRaises(
                IsolationError,
                cap.event,
                dict(method="item/started", params=dict(item=dict(type=typ))),
            )
        self.assertRaises(
            IsolationError,
            cap.event,
            dict(
                method="item/completed",
                params=dict(
                    item=dict(
                        type="userMessage", content=[dict(type="text", text="wrong")]
                    )
                ),
            ),
        )

    def test_missing(self):
        missing = outcome(None, self.g, ["technical"])
        self.assertFalse(missing["proved"])
        self.assertEqual(missing["prediction"], "technical")
        self.assertFalse(outcome(self.a, self.g, ["context"])["proved"])
        self.assertTrue(outcome(self.a, self.g, ["context"])["semantic"])

    def test_review(self):
        dec = dict(
            answer=sha(dump(self.a)),
            reason="synthetic",
            raw=["context"],
            errors=[],
            alternative=[1],
        )
        self.assertRaises(
            ValueError,
            adjudicate,
            ["context"],
            dec,
            self.a,
            [dict(match="exact")],
            self.g,
        )
        dec["alternative"] = [0]
        self.assertEqual(
            adjudicate(["context"], dec, self.a, [dict(match="exact")], self.g), []
        )
        self.assertRaises(
            ValueError,
            adjudicate,
            ["quote"],
            dict(dec, raw=["quote"]),
            self.a,
            [],
            self.g,
        )

    def test_group_failure(self):
        r = copy.deepcopy(self.r)
        r["answers"].append(self.a)
        log = dict(failure=None, completed=True, usage=None)
        self.assertEqual(classify(log, dump(self.req), dump(r)), "schema")
        self.assertEqual(classify(log, dump(self.req), b"{"), "json")
        self.assertEqual(
            classify(dict(log, failure="timeout"), dump(self.req), dump(self.r)),
            "timeout",
        )


if __name__ == "__main__":
    unittest.main()
