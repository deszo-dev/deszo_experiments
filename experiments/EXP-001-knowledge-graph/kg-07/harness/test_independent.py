"""Synthetic unit tests for the offline KG-07D verifier, no worker or database."""

from copy import deepcopy
import unittest

import independent as oracle
import source


def fixture(indices, arm="A4", **options):
    # Re-index controlled receipts when exercising a short trajectory.
    items = [TASKS[i] for i in indices]
    receipts = [source.fake(step, i) for i, step in enumerate(items)]
    return source.timeline(items, receipts, **options) | {"arm": arm}


TASKS = source.tasks()
USAGE = {"cpu_us": None, "current_bytes": None, "peak_bytes": None}


def incomplete(arm, old=False):
    """No external files. The envelope matches source.actual() without real identifiers."""
    items = [TASKS[i] for i in (0, 180, 0)]
    receipts = []
    for i, (time, status) in enumerate(
        (("00:00", "FAILED"), ("00:15", "PARTIAL"), ("02:30", "PARTIAL"))
    ):
        receipts.append(
            dict(
                request=source.h(["request", i]),
                response=source.h(["response", i]),
                status=status,
                query=items[i]["term"],
                version=None,
                start=f"2026-12-15T{time}:00Z",
                finish=f"2026-12-15T{time}:05Z",
                available=i + 2,
                document=None,
                complete=False,
            )
        )
    return source.timeline(items, receipts, old=old, live=True) | {"arm": arm}, receipts


def _frames(spec, live_receipts=None):
    """In-memory oracle frames for mutation tests only, never measured output."""
    trace = oracle._Trace(spec, live_receipts)
    rows = []
    for i, step in enumerate(spec["steps"]):
        prior = trace.evaluate(step["q"])
        record, added = trace.publish(step, i, prior)
        rows.append(
            dict(
                event="step",
                seq=i,
                record=record,
                added=added,
                read_us=1,
                write_us=2,
                elapsed_us=4,
            )
        )
    space = {"bytes": 100, "index_bytes": 50}
    rows.append(trace.summary() | dict(before=space, space=space, wal=5, usage=USAGE))
    return rows


class WatchWrite(dict):
    """Any read of an unsent response is a test failure."""

    def __getitem__(self, key):
        if key in {"write", "receipt"}:
            raise AssertionError("counterfactual response accessed")
        return super().__getitem__(key)

    def get(self, key, default=None):
        return self[key] if key in self else default


class IndependentTests(unittest.TestCase):
    def test_incomplete_unknown_cost_and_time_projection(self):
        for arm in source.ARMS:
            for old in (False, True):
                with self.subTest(arm=arm, old=old):
                    spec, receipts = incomplete(arm, old)
                    rows = _frames(spec, receipts)
                    count = oracle.verify(spec, rows, live_receipts=receipts)
                    cache = arm not in ("A0", "A3-no-attempts")
                    self.assertEqual(count["deliveries"], 2 if cache else 3)
                    self.assertEqual(
                        rows[1]["record"]["prior"]["dispatch"],
                        "DEFER_RETRY" if cache else "SEND_A",
                    )
                    self.assertEqual(rows[2]["record"]["prior"]["dispatch"], "SEND_A")
                    self.assertEqual(
                        rows[2]["record"]["prior"]["as_of"],
                        "2027-03-25T00:00:00Z" if old else "2026-12-15T00:00:00Z",
                    )
                    self.assertEqual(
                        spec["policy"]["snapshots"]["K1"], receipts[0]["start"]
                    )
                    self.assertTrue(all(not e["record"]["facts"] for e in rows[:-1]))
                    self.assertEqual(rows[-1]["records"]["observations"]["count"], 0)
                    if cache:
                        # Accessing the hidden counterfactual would now fail.
                        receipts[1] = None
                        spec["steps"][1] = WatchWrite(spec["steps"][1])
                        self.assertEqual(oracle.verify(spec, rows, receipts), count)

    def test_incomplete_rejects_misbound_references_and_zero_cost(self):
        spec, refs = incomplete("A4")
        rows = _frames(spec, refs)
        for changes in (
            dict(response="f" * 64),
            dict(complete=True),
            dict(status="FOUND"),
            dict(version="v1"),
            dict(query="do-not-echo"),
            dict(available=99),
        ):
            with self.subTest(fields=list(changes)):
                modified = [refs[0] | changes, *refs[1:]]
                with self.assertRaisesRegex(
                    ValueError, r"seq=0 field=receipt"
                ) as rejected:
                    oracle.verify(spec, rows, modified)
                self.assertNotIn("do-not-echo", str(rejected.exception))
        spec["steps"][0]["write"]["attempts"][0]["cost"] = 0
        with self.assertRaisesRegex(ValueError, r"seq=0 field=write.attempt.cost"):
            oracle.verify(spec, rows, refs)

    def test_all_arms(self):
        for arm in source.ARMS:
            with self.subTest(arm=arm):
                spec = fixture([0, 1, 21, 42, 161, 180, 201], arm)
                before = deepcopy(spec)
                rows = _frames(spec)
                records = [e["record"] for e in rows[:-1]]
                self.assertEqual(oracle.verify(spec, rows)["steps"], 7)
                self.assertEqual(spec, before)
                self.assertEqual(records[0]["prior"]["status"], "MISSING")
                self.assertEqual(
                    records[0]["after"]["status"] == "SATISFIED", arm == "A4"
                )
                self.assertEqual(
                    records[1]["prior"]["ontology"] == "O_growth/2", arm == "A4"
                )
                self.assertEqual(
                    records[2]["prior"]["status"] == "SATISFIED",
                    arm not in ("A0", "A1"),
                )
                self.assertEqual(
                    records[3]["prior"]["status"] == "SATISFIED", arm in oracle.GRAPH
                )
                self.assertEqual(records[6]["prior"]["status"], "MISSING")
                if arm in oracle.GRAPH:
                    self.assertEqual(
                        records[3]["prior"]["rules"],
                        [dict(id=f"R{i}", version=1) for i in range(1, 4)],
                    )
                    self.assertEqual(records[4]["after"]["fact_reason"], "ORIGINS")
                if arm == "A0":
                    self.assertEqual(
                        records[4]["after"]["status"], "INSUFFICIENT_EVIDENCE"
                    )
                    self.assertTrue(
                        all(r["prior"]["dispatch"] == "SEND_A" for r in records)
                    )

    def test_attempts_and_freshness(self):
        for indices, arm, options, reason in [
            ([0, 10, 190], "A1", {}, "REUSE_ATTEMPT"),
            ([0, 12, 192], "A1", {}, "VERSION_CHANGED"),
            ([*range(11), 190], "A1", {"unknown": 1}, "VERSION_UNKNOWN"),
            ([0, 10, 190], "A3-no-attempts", {}, "NO_MATCH"),
            ([0, 16, 196], "A2", {}, "BACKOFF"),
            ([0, 18, 198], "A2", {}, "INCOMPLETE_ATTEMPT"),
            ([0, 1, 21], "A3", {"old": True}, "EXPIRED_OBSERVATION"),
            ([0, 10, 30], "A2", {}, "QUERY_MISMATCH"),
        ]:
            with self.subTest(reason=reason):
                spec = fixture(indices, arm, **options)
                rows = _frames(spec)
                self.assertEqual(rows[-2]["record"]["prior"]["reason"], reason)
                oracle.verify(spec, rows + [dict(event="complete", usage=USAGE)])

    def test_hidden_packet_never_read(self):
        spec = fixture([0, 10, 190, 180], "A4")
        rows = _frames(spec)
        for i in (2, 3):
            self.assertIsNone(rows[i]["record"]["delivery"])
            spec["steps"][i] = WatchWrite(spec["steps"][i])
        self.assertEqual(oracle.verify(spec, rows)["deliveries"], 2)
        rows[2]["record"]["prior"]["dispatch"] = "SEND_A"
        with self.assertRaisesRegex(ValueError, r"seq=2 field=prior.dispatch"):
            oracle.verify(spec, rows)

    def test_missing_response_and_new_only(self):
        spec = fixture([0, 8, 188], "A0")
        spec["steps"][-1]["write"] = None
        rows = _frames(spec)
        self.assertTrue(rows[2]["record"]["missing_response"])
        self.assertEqual(rows[2]["record"]["after"]["status"], "MISSING")
        result = oracle.verify(spec, {"steps": rows[:-1], "trajectory": rows[-1]})
        self.assertEqual((result["deliveries"], result["missing_responses"]), (2, 1))

    def test_mutations_and_redaction(self):
        spec = fixture([0, 10, 190])
        original = _frames(spec)
        for path in [
            (0, "seq"),
            (0, "read_us"),
            (0, "added", 0, 1),
            (0, "record", "prior", "id"),
            (0, "record", "prior", "gap", "reason"),
            (0, "record", "after", "proof", 0, "evidence"),
            (0, "record", "after", "rules", 0, "version"),
            (0, "record", "after", "edges", 0, "id"),
            (0, "record", "facts", 0, "source"),
            (0, "record", "delivery", "changes"),
            (1, "record", "delivery", "payload"),
            (1, "record", "delivery", "position"),
            (2, "record", "prior", "parts", 0, "attempt"),
            (2, "record", "missing_response"),
            (2, "record", "delivery"),
            (3, "records", "relations", "count"),
            (3, "records", "attempts", "sha256"),
            (3, "historical"),
            (3, "decisions"),
            (3, "deliveries"),
            (3, "wal"),
            (3, "usage", "cpu_us"),
        ]:
            with self.subTest(path=path):
                rows = deepcopy(original)
                row = rows
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = "never-echo-this"
                with self.assertRaises(ValueError) as raised:
                    oracle.verify(spec, rows)
                msg = str(raised.exception)
                self.assertIn(f"seq={path[0]} field=", msg)
                self.assertNotIn("never-echo-this", msg)
                self.assertNotIn("fixture:", msg)

    def test_same_second_order_and_trailing_guards(self):
        items = [TASKS[0], TASKS[180], TASKS[0]]
        now = "2026-12-15T01:00:00Z"
        refs = [
            dict(
                request=source.h(["request", i]),
                response=source.h(["response", i]),
                status="PARTIAL",
                query=item["term"],
                version=None,
                start=now,
                finish=now,
                available=i + 2,
                document=None,
                complete=False,
            )
            for i, item in enumerate(items)
        ]
        spec = source.timeline(items, refs, live=True) | dict(arm="A2")
        events = _frames(spec, refs)
        self.assertEqual(
            events[2]["record"]["prior"]["parts"][0]["attempt"], "attempt:kg07:0000"
        )
        guards = dict(
            partial_revokes=0,
            unsealed_entity_hidden=True,
            closed_identity_sqlstate="23514",
        )
        events.append(dict(event="complete", usage=USAGE, guards=guards))
        self.assertEqual(oracle.verify(spec, events, refs)["deliveries"], 3)
        guards["unsealed_entity_hidden"] = False
        with self.assertRaisesRegex(ValueError, "complete.guards"):
            oracle.verify(spec, events, refs)

    def test_rejects_invalid_inputs_and_event_count(self):
        spec = fixture([0, 8])
        rows = _frames(spec)
        for mutate in (
            lambda s: s["write"]["versions"][0].update(content="tampered"),
            lambda s: s["write"]["sources"][0].update(access="another"),
            lambda s: s["write"]["assertions"][0].update(at=3),
            lambda s: s["write"]["attempts"][0].update(bounds=[0, 50]),
            lambda s: s["write"]["relations"][0].update(state="proposed"),
            lambda s: s.update(receipt="wrong"),
            lambda s: s["next"].update(id="wrong"),
        ):
            bad = deepcopy(spec)
            mutate(bad["steps"][0])
            with self.assertRaisesRegex(ValueError, "seq=0 field="):
                oracle.verify(bad, rows)
        with self.assertRaisesRegex(ValueError, "events.length"):
            oracle.verify(spec, rows[:-1])


if __name__ == "__main__":
    unittest.main()
