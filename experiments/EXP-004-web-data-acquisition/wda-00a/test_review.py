"""Offline tests for projection, evidence boundaries and independent checking."""

import unittest
from unittest.mock import patch

from checktext import locate, tool_check, window
from export import hook_match, summarize
from lab import CASES, codex_item, dump, fp, select
from observations import allowed, hooked, marker


class Review(unittest.TestCase):
    def test_safe_mapping(self):
        text = "Я: ab-\ncd   ef\n漢"
        x = locate(text, "abcd ef")
        self.assertEqual(x["match"], "normalized")
        a, b = x["range"]
        self.assertEqual(text.encode()[a:b].decode(), "ab-\ncd   ef")
        self.assertEqual(locate("x x", "x")["match"], "ambiguous")
        self.assertEqual(locate("абв", "абв")["match"], "exact")
        self.assertEqual(locate("абв", "АБВ")["match"], "mismatch")

    def test_full_window(self):
        t = "раз два три четыре пять шесть семь"
        hit = locate(t, "четыре")
        self.assertTrue(window(t, hit, "два три четыре пять шесть"))
        self.assertFalse(window(t, hit, "три четыре пять"))

    def test_hook_binding(self):
        op = {"name": "search_web", "step": 2, "results": [], "payload": None}
        h = {
            "step": 2,
            "name": "search_web",
            "state": "present",
            "error": False,
            "payload": fp("abc"),
            "urls": ["https://owen.ru/"],
            "truncated": False,
        }
        r = {"calls": {"a": op}, "hooks": [h]}
        self.assertIsNone(hook_match(r, op)["same_payload"])
        self.assertEqual(hooked(r)["calls"]["a"]["results"][0]["url"], "https://owen.ru/")
        self.assertFalse(op["results"])
        r["hooks"].append(h.copy())
        self.assertIsNone(marker(r, op))
        self.assertEqual(hooked(r)["calls"]["a"]["state"], "unpaired")

    def test_pool_precedes_allowlist(self):
        op = codex_item(
            {
                "action": {"type": "search"},
                "results": [
                    {"url": "https://example.org/x#1"},
                    {"url": "https://example.org/x#2"},
                    {"url": "https://other.example.org"},
                    {"url": "https://third.example.org"},
                    {"url": "https://owen.ru"},
                ],
            }
        )
        chosen = select(dict(calls={"op": op}, answer="https://owen.ru"))
        self.assertEqual(len(chosen), 3)
        self.assertFalse(any(allowed("A5", u) for u, x in chosen))

    def test_model_text_is_not_a_source(self):
        url = CASES["C1"]["url"]
        r = dict(
            calls={
                "op1": codex_item(
                    {
                        "action": {"type": "openPage", "url": url},
                        "results": [{"url": url, "snippet": "Total lines: 120", "title": "claim"}],
                    }
                )
            },
            answer=dump(
                dict(status="found", urls=[url], quote="claim", context="abc claim xyz", locator="1.3")
            ),
            case_id="C1",
        )
        x = tool_check(r)
        self.assertFalse(x["quote"] or x["locator"] or x["context"] or x["handoff"])
        r["calls"]["op1"]["results"][0]["text"] = "abc claim xyz"
        x = tool_check(r)
        self.assertTrue(x["quote"] and x["context"])
        self.assertFalse(x["locator"] or x["handoff"])

    def test_no_unknown_url_or_body(self):
        raw = codex_item(
            {
                "action": {"type": "search"},
                "results": [
                    {
                        "url": "https://example.org/opaque?x=priv",
                        "title": "secret_title",
                        "snippet": "secret_snippet",
                    }
                ],
            }
        )
        s = dump(summarize(raw, "A1"))
        for word in ("example.org", "priv", "secret_title", "secret_snippet"):
            self.assertNotIn(word, s)

    def test_redirect_rejected_before_connect(self):
        from fetch import Batch

        seen = []

        def get(u, kind):
            seen.append(u)
            if kind == "robots":
                return {"operation_id": "r", "status": "http_error", "http": 404}, b"", None
            return (
                {"operation_id": "f", "status": "redirect", "http": 302},
                b"",
                "https://target.example.org/a",
            )

        b = Batch()
        with patch.object(b, "get", side_effect=get):
            row = b.check("https://www.debian.org/a", ["B1"])
        self.assertEqual(row["status"], "blocked_redirect")
        self.assertEqual(seen, ["https://www.debian.org/robots.txt", "https://www.debian.org/a"])

    def test_robots_denied(self):
        from fetch import Batch

        reply = {"operation_id": "r", "status": "ok", "http": 200}
        with patch.object(Batch, "get", return_value=(reply, b"User-agent: *\nDisallow: /a\n", None)) as f:
            row = Batch().check("https://www.debian.org/a", ["B1"])
            self.assertEqual(row["status"], "robots_denied")
            f.assert_called_once()

    def test_mime_qualification(self):
        from fetch import qualify

        text = "ТРМ202 Руководство  по эксплуатации"
        self.assertTrue(qualify("A5", "application/pdf", text)["relevant"])
        self.assertFalse(qualify("A5", "text/html", text)["relevant"])
        self.assertFalse(qualify("A5", "application/pdf", "ТРМ202")["relevant"])


if __name__ == "__main__":
    unittest.main()
