"""Protocol denominators, including mutations that the full verifier rejects."""

import unittest
from copy import deepcopy

from economics import rate
from independent import verify
from quality import score
from test_independent import _frames, fixture


class ProtocolMetrics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = fixture([0, 8, 10, 16, 18, 188, 190, 196, 198], arm="A1")
        events = _frames(spec)
        cls.counts, cls.expected = verify(spec, events, with_reference=True)
        cls.answers = [event["record"] for event in events[:-1]]

    def test_eligibility_and_dispatch_have_distinct_denominators(self):
        q = score(self.expected, self.answers)
        self.assertEqual(self.counts["steps"], 9)
        self.assertEqual(q["prior"]["false_closure"], rate(0, 8))
        self.assertEqual(q["prior_holds"], 1)
        self.assertEqual(q["prior_deferred"], 1)
        self.assertEqual(q["unsafe_suppression"], rate(0, 6))
        self.assertEqual(q["prior"]["invalid_proofs"], rate(0, 1))

    def test_false_claim_does_not_change_gold(self):
        altered = deepcopy(self.answers)
        row = altered[0]["prior"]
        row.update(need_search=False, status="SATISFIED", dispatch="NONE")
        q = score(self.expected, altered)
        self.assertEqual(q["prior"]["false_closure"], rate(1, 8))
        self.assertEqual(q["prior"]["invalid_proofs"], rate(1, 2))
        self.assertEqual(q["prior"]["precision"], rate(1, 2))
        self.assertEqual(q["unsafe_suppression"], rate(1, 6))

    def test_all_missing_and_all_satisfied(self):
        one = self.expected[1:2]
        q = score(one, self.answers[1:2])
        self.assertEqual(q["prior"]["false_closure"], rate(0, 1))
        self.assertIsNone(q["prior"]["proof_validity"]["rate"])
        self.assertIsNone(q["after"]["false_closure"]["wilson95"])
        self.assertEqual(q["after"]["proof_validity"], rate(1, 1))

    def test_multiple_links_count_once(self):
        gold = deepcopy(self.expected[1:2])
        gold[0]["after"]["proof"] *= 2
        altered = deepcopy(gold)
        altered[0]["after"]["proof"].pop()
        q = score(gold, altered)["after"]
        self.assertEqual(q["invalid_proofs"], rate(1, 1))
        self.assertEqual(q["proof_validity"], rate(0, 1))

    def test_trial_alignment(self):
        with self.assertRaisesRegex(ValueError, "alignment"):
            score(self.expected, list(reversed(self.answers)))
        with self.assertRaises(ValueError):
            score(self.expected, self.answers[1:])
