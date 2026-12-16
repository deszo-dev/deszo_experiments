import unittest
from robots_policy import check_once, decide, UNAVAILABLE

URL = "https://example.org/public"
RULES = b"User-agent: *\nAllow: /\n"
AGENT = "WDA00B"


class RulesTest(unittest.TestCase):
    def test_unusable(self):
        for body in (b"", b"no policy", b"\xff", b"User-agent: *", b"%PDF-1.5",
                     b"<!DOCTYPE html>\n" + RULES, b"<html></html>", b"\0" + RULES,
                     RULES + b"#" * 524288):
            self.assertEqual(decide(URL, AGENT, 200, "text/plain", body, complete=True), UNAVAILABLE)
        for mime in ("text/html; charset=utf-8", "application/pdf", None):
            self.assertEqual(decide(URL, AGENT, 200, mime, RULES, complete=True), UNAVAILABLE)
        for code in (200, 404, 410):
            self.assertEqual(decide(URL, AGENT, code, "text/plain", RULES, complete=False), UNAVAILABLE)
        for code in (301, 401, 403, 429, 500, None):
            self.assertEqual(decide(URL, AGENT, code, "text/plain", RULES, complete=True), UNAVAILABLE)
        for code in (404, 410):
            self.assertEqual(decide(URL, AGENT, code, "text/html", b"", complete=True), "ok")

    def test_owen_shape_stops_before_document(self):
        calls = []
        def get(url, kind):
            calls.append((url, kind))
            return dict(operation_id="g1", url=url, status="ok", http=200, mime="text/html"), b"<html>".ljust(13602), None
        cache = {}
        for url in (URL, URL + "/doc.pdf"):
            state, trace = check_once(url, AGENT, get, cache)
            self.assertEqual((state, trace), (UNAVAILABLE, ["g1"]))
        self.assertEqual(calls, [("https://example.org/robots.txt", "robots")])

    def test_per_path_and_origin(self):
        cache = {}
        def get(url, kind):
            return dict(operation_id=url, url=url, status="ok", http=200, mime="text/plain"), b"User-agent: *\nDisallow: /private", None
        for url, expected in [(URL, "ok"), ("https://example.org/private", "robots_denied"),
                              ("https://other.example.org/private", "robots_denied")]:
            self.assertEqual(check_once(url, AGENT, get, cache)[0], expected)
        self.assertEqual(len(cache), 2)

    def test_unsupported_rules(self):
        for rule in (b"Disallow: /*.pdf", b"Disallow: /public$", b"Disallow: private"):
            self.assertEqual(decide(URL, AGENT, 200, "text/plain", RULES + rule, complete=True), UNAVAILABLE)

    def test_rate_limit(self):
        for line in (b"Crawl-delay: 2", b"Request-rate: 1/20", b"Crawl-delay: bad"):
            self.assertEqual(decide(URL, AGENT, 200, "text/plain", RULES + line, complete=True), "robots_rate")
