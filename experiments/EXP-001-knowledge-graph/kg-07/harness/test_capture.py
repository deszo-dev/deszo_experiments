"""No network. Use temporary receipts, never the approved private web capture."""

from copy import deepcopy
from datetime import timedelta
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from common import digest, encode, read, save, now
import controlled
import fetch
import live
from record import validate
import source


class AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items, cls.receipts = source.synthetic()
        cls.steps = source.timeline(cls.items, cls.receipts)["steps"]

    def test_document_modes(self):
        raw = self.receipts[0]["document"]
        claim = source.extract(raw)
        source.approve_proposal(self.items[0], raw, claim)
        for key, wrong in [
            ("modality", m) for m in ("sale", "intent", "vacancy", "historical")
        ] + [
            ("subject", "fixture:lab-01"),
            ("predicate", "has_production"),
            ("date", "2027-01-01T00:00:00Z"),
            ("scope", "sales_department"),
            ("polarity", "negative"),
            ("origin", ""),
            ("object", "unregistered"),
        ]:
            changed = {**claim, key: wrong}
            with self.subTest(key=key), self.assertRaises(ValueError):
                source.approve_proposal(
                    self.items[0],
                    "Синтетический документ. " + source.encode(changed).decode(),
                    changed,
                )
        with self.assertRaises(ValueError):
            source.approve_proposal(self.items[0], raw + " appendix", claim)

    def test_replay_conditions(self):
        for changed in (
            dict(available=1),
            dict(query="drift"),
            dict(origin="different"),
        ):
            with self.assertRaises(ValueError):
                source.timeline(self.items[:1], [dict(self.receipts[0], **changed)])
        with self.assertRaises(ValueError):
            source.packet(
                self.steps[0]["q"],
                self.items[0],
                self.receipts[0],
                0,
                source.DAY,
                source.DAY,
                True,
            )
        for status in [source.EMPTY, "FAILED", "PARTIAL", "CANCELLED"]:
            with self.assertRaises(ValueError):
                source.timeline(self.items[:1], [dict(self.receipts[0], status=status)])
        for i in (16, 17, 18):
            self.assertEqual(self.steps[i]["write"].keys(), {"attempts"})

    def test_failure_proposals(self):
        for fault in ("fetch", "llm"):
            result = controlled.trace(
                self.items[0], self.receipts[0], self.steps[0], fault
            )
            self.assertFalse(result["admitted"])
            self.assertIsNone(result["proposal"])
            self.assertIsNone(result["assertion"])
            self.assertEqual(result["error"], fault.upper() + "_FAILED")
        hit = controlled.trace(self.items[0], self.receipts[0], self.steps[0])
        self.assertTrue(hit["admitted"])
        self.assertFalse(hit["stale"])
        self.assertTrue(
            controlled.trace(self.items[19], self.receipts[19], self.steps[19])["stale"]
        )

    def test_deliberate_new_check(self):
        # C1 declares the same fact at setup and repeat in the controlled feed.
        first = self.steps[1]["write"]
        ix = next(
            i
            for i, s in enumerate(self.items)
            if s["group"] == "repeat" and s["cohort"] == 1
        )
        again = self.steps[ix]["write"]
        self.assertEqual(first["assertions"][0]["id"], again["assertions"][0]["id"])
        self.assertNotEqual(
            first["observations"][0]["check_id"], again["observations"][0]["check_id"]
        )
        self.assertNotEqual(
            first["observations"][0]["id"], again["observations"][0]["id"]
        )
        self.assertEqual(digest(first), digest(deepcopy(first)))

    def test_unknown_time_and_modified_status(self):
        mask = source.timeline(self.items, self.receipts, unknown=1, old=True)
        self.assertTrue(all(s["q"]["versions"]["A"] is None for s in mask["steps"]))
        self.assertTrue(
            all(s["q"]["as_of"] == "2027-03-25T00:00:00Z" for s in mask["steps"])
        )
        self.assertEqual(
            [s["receipt"] for s in mask["steps"]], [s["receipt"] for s in self.steps]
        )
        for i in (12, 13):
            versions = [
                self.steps[j]["q"]["versions"]["A"]
                for j, s in enumerate(self.items)
                if s["cohort"] == i and s["group"] in ("setup", "repeat")
            ]
            self.assertEqual(versions, ["v1", "v2"])

    def test_closed_approval_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for operation in [
                live.prepare,
                lambda: live.reserve(Path(tmp), 0),
                lambda: fetch.reserve(Path(tmp), 0),
            ]:
                with self.assertRaisesRegex(ValueError, "already closed"):
                    operation()
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_inflight_across_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            live.quota(d, "search")
            save(d / "active-search-000.request", {})
            with self.assertRaisesRegex(ValueError, "in-flight"):
                live.quota(d, "fetch")

    def test_access_and_urls(self):
        for v in (
            "http://demo.test/",
            "https://user@demo.test/",
            "https://demo.test/auth/login",
            "https://demo.test/%2e%2e/admin",
            "https://demo.test:8080",
            "https://127.0.0.1/",
            "https://demo.test/?id=1234",
            "https://demo.test/login",
            "https://demo.test/%40me",
            "https://demo.test/private/",
            "https://demo.test/admin",
            "https://demo.test/a.pdf",
        ):
            self.assertFalse(fetch.eligible(v), v)
        self.assertTrue(fetch.eligible("https://demo.test/production/"))
        for value in ("inn-1234567890", "ООО контакт", "https://login.test/"):
            with self.assertRaises(ValueError):
                live.public_title(value)

    def test_budget_deadline_and_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            live.quota(d, "search")
            request = {"query": "public demonstration"}
            request["id"] = digest(request)
            save(d / "active-search-000.request", request)
            with self.assertRaises(ValueError):
                live.quota(d, "search")
            body = {"items": [], "id": request["id"], "error": "TIMEOUT"}
            with self.assertRaises(ValueError):
                live.receive(d, 0, dict(body, id="wrong"))
            live.receive(d, 0, body)
            self.assertEqual(
                fetch.sealed(d / "active-search-000.response")["status"], "FAILED"
            )
            with self.assertRaises(FileExistsError):
                live.receive(d, 0, body)
            with patch.object(
                live,
                "now",
                return_value=(live.stamp(now()) + timedelta(seconds=7201)).isoformat(),
            ):
                with self.assertRaises(ValueError):
                    live.quota(d, "search")
            for i in range(1, 240):
                save(d / f"active-search-{i:03}.request", {})
                save(d / f"active-search-{i:03}.response", {})
            with self.assertRaises(ValueError):
                live.quota(d, "search")
            live.quota(d, "search", shadow=True)
            save(d / "stop.json", {})
            with self.assertRaises(ValueError):
                live.quota(d, "fetch")

    def test_untrusted_fragments(self):
        samples = [
            ("Собственное производство применяет ЧПУ.", "https://demo.test/", True),
            ("Вакансия ERP, тел. +7 999 123 45 67", "https://demo.test/", False),
            ("ERP", "https://foreign.test/", False),
            ("Нет подходящего фрагмента", "https://demo.test/", False),
        ]
        for fragment, url, kept in samples:
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                live.quota(d, "fetch")
                req = dict(url="https://demo.test/", cohort=0, response=digest(1))
                req["id"] = digest(req)
                save(d / "active-fetch-000.request", req)
                fetch.receive(d, 0, dict(id=req["id"], fragment=fragment, final=url))
                receipt = fetch.sealed(d / "active-fetch-000.response")
                decision = fetch.proposal(d, req, receipt)
                self.assertEqual(bool(decision), kept)
                if kept:
                    self.assertEqual(validate(decision)["decision"], "PENDING")
                    (d / receipt["local_bytes"]).write_text("modified")
                    with self.assertRaises(ValueError):
                        fetch.proposal(d, req, receipt)
                else:
                    self.assertFalse(list(d.glob("excerpt-*")))
                path = d / "active-fetch-000.response"
                path.write_bytes(encode(dict(read(path), status="FOUND")))
                with self.assertRaises(ValueError):
                    fetch.sealed(path)


if __name__ == "__main__":
    unittest.main()
