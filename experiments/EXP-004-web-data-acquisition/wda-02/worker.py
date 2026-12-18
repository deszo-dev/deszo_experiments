"""Long-lived interpreter per adapter. The only inputs to a scored pass are
starts, allowed origins, requirement, depth and an empty output directory."""
import asyncio
import json
import sys
import time
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urldefrag, urljoin, urlsplit

UA = "WDA02"


def us():
    return time.monotonic_ns() // 1000


def normalize(source, link, scope):
    url = urldefrag(urljoin(source, link)).url
    p = urlsplit(url)
    if (p.scheme + "://" + p.netloc not in scope or p.query or "%" in p.path or
            "\\" in p.path or any(c.isspace() for c in p.path)):
        return None
    return url


class Anchors(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.links = []
        self.feed(body.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        if tag == "a" and dict(attrs).get("href"):
            self.links.append(dict(attrs)["href"])


class Trial:
    def __init__(self, q):
        self.q, self.out, self.probe = q, Path(q["dir"]), q["probe"]
        self.edges, self.pages, self.states = [], [], []
        self.depth, self.parent = {}, {}
        self.stopped = False
        for u in q["starts"]:
            assert self.queue(None, u) == u

    def queue(self, source, link):
        d = self.depth[source]+1 if source else 0
        u = normalize(source or link, link, self.q["scope"])
        action = ("scope" if not u else "depth" if d > self.q["depth"]
                  else "visited" if u in self.depth else "queue")
        self.edges.append(dict(parent=source, href=link, url=u, depth=d, action=action, us=us()))
        if action == "queue":
            self.depth[u], self.parent[u] = d, source
            return u

    def store(self, b):
        key = sha256(b).hexdigest()
        (self.out/key).write_bytes(b)
        return key

    def accept(self, url, status, head, body, *, dom=None, ready=None):
        page = dict(url=url, status=status, depth=self.depth[url], parent=self.parent[url],
                    step=head["x-step"], us=us(), original=None, dom=None, ready=ready)
        self.pages.append(page)
        if "x-stop" in head:
            self.stopped = True
        if status != 200:
            return []
        page["original"] = self.store(body)
        if dom is not None:
            page["dom"] = self.store(dom)
        if self.probe or not head["content-type"].startswith("text/html"):
            return []
        links = Anchors(dom if dom is not None else body).links
        return [n for href in links if (n := self.queue(url, href))]

    def result(self):
        return dict(pages=self.pages, edges=self.edges, states=self.states,
                    pending=[u for u in self.depth if not any(p["url"] == u for p in self.pages)])


def baseline(t):
    import httpx
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=12,
                      headers={"User-Agent": UA, "Accept-Encoding": "identity"}) as client:
        for url in t.q["starts"]:
            u = url
            for _ in range(3):
                with client.stream("GET", u) as res:
                    data = b"".join(res.iter_raw())
                    if res.is_redirect:
                        u = normalize(u, res.headers["location"], t.q["scope"])
                        assert u and t.probe == "P1"
                        continue
                    t.accept(url, res.status_code, res.headers, data)
                    break
            if t.stopped and not t.probe:
                break


async def scrapy_bfs(t):
    import scrapy
    from scrapy.crawler import AsyncCrawlerRunner
    from scrapy.exceptions import CloseSpider

    class Spider(scrapy.Spider):
        name = "controlled"

        def request_for(self, u, *, initial=None, hops=0):
            return scrapy.Request(u, priority=100-t.depth[initial or u]+hops,
                                  cb_kwargs=dict(initial=initial or u, hops=hops),
                                  meta={"handle_httpstatus_all": True},
                                  dont_filter=bool(t.probe))

        async def start(self):
            for u in t.q["starts"]:
                yield self.request_for(u)

        async def parse(self, response, initial, hops):
            if response.status == 302:
                u = normalize(response.url, response.headers["Location"].decode(), t.q["scope"])
                assert u and hops < 2 and t.probe == "P1"
                yield self.request_for(u, initial=initial, hops=hops+1)
                return
            headers = {k.decode().lower(): response.headers[k].decode() for k in response.headers}
            links = t.accept(initial, response.status, headers, response.body)
            if t.stopped and not t.probe:
                raise CloseSpider("controlled_stop")
            for url in links:
                yield self.request_for(url)

    runner = AsyncCrawlerRunner(dict(
        TWISTED_REACTOR_ENABLED=False, TELNETCONSOLE_ENABLED=False, USER_AGENT=UA,
        DOWNLOAD_HANDLERS={"http": "scrapy.core.downloader.handlers._aiohttp.AiohttpDownloadHandler"},
        DOWNLOAD_TIMEOUT=12, DOWNLOAD_MAXSIZE=12 << 20, LOG_ENABLED=False, RETRY_ENABLED=False,
        CONCURRENT_REQUESTS=1, CONCURRENT_REQUESTS_PER_DOMAIN=1, COMPRESSION_ENABLED=False,
        METAREFRESH_ENABLED=False, COOKIES_ENABLED=False, REDIRECT_ENABLED=False,
        ROBOTSTXT_OBEY=False, HTTPPROXY_ENABLED=False, SCHEDULER_START_MEMORY_QUEUE=None,
        SCHEDULER_MEMORY_QUEUE="scrapy.squeues.FifoMemoryQueue",
        SCHEDULER_PRIORITY_QUEUE="scrapy.pqueues.ScrapyPriorityQueue",
        WARN_ON_GENERATOR_RETURN_VALUE=False))
    crawler = runner.create_crawler(Spider)
    await runner.crawl(crawler)
    stats = crawler.stats.get_stats()
    t.states.append({k: v for k, v in stats.items() if k.startswith(("scheduler/", "finish_reason",
                                                                     "spider_exceptions/", "downloader/request_count"))})
    assert stats["finish_reason"] in ("finished", "controlled_stop"), stats
    assert not any(k.startswith("spider_exceptions/") for k in stats), stats


FLAGS = ["--disable-background-networking", "--disable-sync", "--disable-component-update",
         "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]


async def browser_probes(t):
    from playwright.async_api import async_playwright
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True, args=FLAGS)
        context = await browser.new_context(user_agent=UA, accept_downloads=True, service_workers="block")
        page = await context.new_page()
        starts = t.q["starts"]
        if t.probe != "R1":
            res = await page.goto(starts[0], wait_until="load")
            t.accept(starts[0], res.status, res.headers, await res.body())
        if t.probe == "P1":
            async with page.expect_download(timeout=8000) as dl:
                await page.locator("#file").click()
            download = await dl.value
            data = (await download.path()).read_bytes()
            t.states.append(dict(download=download.url, sha256=t.store(data), us=us()))
            await page.locator("#jump").click()
            await page.wait_for_timeout(500)
        else:
            for u in (starts if t.probe == "R1" else starts[2:]):
                res = await context.request.get(u, max_redirects=0, timeout=12000)
                t.accept(u, res.status, res.headers, await res.body())
        await context.close()
        await browser.close()


async def crawl4ai_bfs(t):
    from crawl4ai import AsyncWebCrawler, BrowserConfig, CacheMode, CrawlerRunConfig
    from crawl4ai.deep_crawling import BFSDeepCrawlStrategy

    cfg = BrowserConfig(headless=True, verbose=False, user_agent=UA, extra_args=FLAGS)
    cfg.chrome_channel = ""
    run = CrawlerRunConfig(cache_mode=CacheMode.BYPASS, verbose=False, page_timeout=12000,
                           delay_before_return_html=0, max_retries=0, wait_until="load")
    responses, captured = {}, {}

    async def context_created(page, context, **kwargs):
        def collect(response):
            if response.request.resource_type == "document":
                responses[response.url] = response
        page.on("response", collect)
        return page

    async def before_snapshot(page, **kwargs):
        if await page.locator("script[src]").count():
            await page.wait_for_selector("#ready", timeout=4000)
            captured[page.url] = dict(us=us(), marker="#ready",
                                      href=await page.locator("#ready").get_attribute("href"))
        return page

    async def snapshot(page, html, **kwargs):
        r = responses[page.url]
        captured[(page.url, "body")] = (r.status, r.headers, await r.body() if r.status == 200 else b"",
                                        html.encode())
        return page

    async def save_state(state):
        t.states.append(dict(pending=state["pending"], pages=state["pages_crawled"],
                             cancelled=state["cancelled"], us=us()))

    seeds = t.q["starts"]
    bfs = BFSDeepCrawlStrategy(max_depth=t.q["depth"], max_pages=12,
        resume_state=dict(visited=seeds, pending=[dict(url=u, parent_url=None) for u in seeds],
                          depths={u: 0 for u in seeds}), on_state_change=save_state)
    async with AsyncWebCrawler(config=cfg, base_directory=str(t.out/"browser")) as crawler:
        hooks = crawler.crawler_strategy
        hooks.set_hook("on_page_context_created", context_created)
        hooks.set_hook("before_retrieve_html", before_snapshot)
        hooks.set_hook("before_return_html", snapshot)

        class Serial:
            # BFSDeepCrawlStrategy owns levels and deduplication. One navigation at a time.
            async def arun_many(self, urls, config):
                batch = []
                for u in urls:
                    if t.stopped:
                        break
                    if u.endswith(".pdf"):
                        api = await hooks.browser_manager.playwright.request.new_context(user_agent=UA)
                        try:
                            r = await api.get(u, max_redirects=0, timeout=12000)
                            links = t.accept(u, r.status, r.headers, await r.body())
                        finally:
                            await api.dispose()
                    else:
                        result = await crawler.arun(url=u, config=config)
                        if (u, "body") not in captured:
                            raise RuntimeError((u, str(result.error_message)[:1000]))
                        status, headers, body, dom = captured.pop((u, "body"))
                        if status == 200 and not result.success:
                            raise RuntimeError(str(result.error_message)[:1000])
                        links = t.accept(u, status, headers, body, dom=dom, ready=captured.get(u))
                    batch.append(SimpleNamespace(url=u, success=True, metadata={},
                                                 links={"internal": [{"href": x} for x in links]}))
                    if t.stopped:
                        bfs.cancel()
                return batch

        results = await bfs.arun(start_url=seeds[0], crawler=Serial(), config=run)
        for r in results:
            assert (r.metadata["depth"], r.metadata["parent_url"]) == (t.depth[r.url], t.parent[r.url])


async def main(adapter):
    import resource
    def cpu_us():
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        return time.process_time_ns()//1000 + round((child.ru_utime+child.ru_stime)*1e6)

    if adapter == "A0":
        import httpx
    elif adapter == "C02":
        import scrapy.crawler
    else:
        import crawl4ai
    print("READY", file=sys.__stdout__, flush=True)
    for line in sys.stdin:
        start_cpu = cpu_us()
        t = Trial(json.loads(line))
        if adapter == "A0":
            baseline(t)
        elif adapter == "C02":
            await scrapy_bfs(t)
        elif t.probe:
            await browser_probes(t)
        else:
            await crawl4ai_bfs(t)
        print(json.dumps(dict(t.result(), cpu_us=cpu_us()-start_cpu)), file=sys.__stdout__, flush=True)


if __name__ == "__main__":
    sys.stdout = sys.stderr
    asyncio.run(main(sys.argv[1]))
