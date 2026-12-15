"""Offline checks. No installed runner, Docker or company data required."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import search


class SearchTests(unittest.TestCase):
    def test_page(self):
        page = search.candidates(
            '2,"0012345678",77,"25.62",0,"Тест, ""А"""\n3,"0012345679",,,,\n', 1
        )
        self.assertTrue(page["has_more"])
        self.assertEqual(len(page["companies"]), 1)
        first = page["companies"][0]
        self.assertEqual((first["inn"], first["name"]), ("0012345678", 'Тест, "А"'))
        self.assertEqual(first["revenue_krub"], 0)
        last = search.candidates('3,"0012345679",,,,\n', 1)
        self.assertFalse(last["has_more"])
        self.assertIsNone(last["companies"][0]["revenue_krub"])
        self.assertEqual(search.candidates("", 1), {"has_more": False, "companies": []})

    def test_bad_page(self):
        for row in ('3,"0012345678",,,,', '1,"0012345679",,,,', "incomplete"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                search.candidates('2,"0012345678",,,,\n' + row, 2)

    def test_requires_local_pinned_service(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "config.toml"
            pins = (
                'expected_epoch = "00000000-0000-4000-8000-000000000001"\n'
                'expected_revision = "00000000-0000-4000-8000-000000000002"\n'
            )
            local = 'endpoint = "127.0.0.1:8080"\n'
            config.write_text(local + pins)
            self.assertTrue(search.binding(config)["data_revision"].endswith("02"))
            for invalid in (
                local,
                local.replace("8080", "17981") + pins,
                local + pins + 'search_version = "company-search/2"',
            ):
                config.write_text(invalid)
                with self.assertRaises(ValueError):
                    search.binding(config)

    @patch.object(search, "binding", return_value={})
    @patch.object(subprocess, "run")
    def test_reject_partial_results(self, run, _binding):
        ok = dict(
            version="agent-exec/1.1",
            status="complete",
            guest_stdout="1\n",
            error=None,
            guest_exit_code=0,
            compiler_exit_code=0,
            output_complete=True,
        )
        for field, value in (
            ("status", "timed_out"),
            ("guest_exit_code", 1),
            ("compiler_exit_code", None),
            ("output_complete", False),
            ("error", {"code": "output_limit"}),
            ("exit", 7),
        ):
            reply = {**ok, field: value}
            run.return_value = subprocess.CompletedProcess(
                [], reply.get("exit", 0), json.dumps(reply).encode()
            )
            with self.subTest(field=field), self.assertRaises(ValueError):
                search.execute(Path(__file__), None)


if __name__ == "__main__":
    unittest.main()
