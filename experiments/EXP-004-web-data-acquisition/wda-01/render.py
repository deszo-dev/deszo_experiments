"""Only synthetic origin URLs in an ephemeral, sandboxed browser."""

import asyncio, json, sys, time
from pathlib import Path

q = json.load(sys.stdin)
home = Path(q["home"])
base = q["base"]
out = home / "result.json"
result = {"routes": [], "blocked": 0}


def save():
    out.write_text(json.dumps(result), encoding="utf8")


async def main():
    from crawl4ai import AsyncWebCrawler, BrowserConfig, CrawlerRunConfig, CacheMode

    start = time.monotonic()
    cfg = BrowserConfig(
        headless=True,
        verbose=False,
        accept_downloads=True,
        downloads_path=str(home / "files"),
        use_persistent_context=False,
        extra_args=[
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--no-proxy-server",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        ],
    )
    wait = CrawlerRunConfig(
        cache_mode=CacheMode.BYPASS,
        verbose=False,
        wait_for="css:#ready",
        page_timeout=12000,
        delay_before_return_html=0.1,
    )
    urls = {base + p for p in ("/root", "/row.js", "/download")}
    root = []

    async def setup(page, context, **kwargs):
        result["version"] = context.browser.version

        async def route(r):
            url = r.request.url
            if url not in urls or r.request.method != "GET":
                result["blocked"] += 1
                return await r.abort()
            urls.remove(url)
            result["routes"].append(url[len(base) :])
            await r.continue_()

        await context.route("**/*", route)
        page.on(
            "response", lambda r: root.append(r) if r.url == base + "/root" else None
        )
        return page

    async def done(page, html, **kwargs):
        result["ready_ms"] = round((time.monotonic() - start) * 1000, 2)
        result["row"] = await page.locator("#ready").inner_text()
        (home / "dom").write_bytes(html.encode())
        if len(root) == 1:
            (home / "root").write_bytes(await root[0].body())
            result["http"] = root[0].status
        save()
        async with page.expect_download(timeout=6000) as event:
            await page.locator("#file").click(timeout=4000)
        d = await event.value
        await d.save_as(home / "pdf")
        result["download_ok"] = (await d.failure()) is None
        return page

    async with AsyncWebCrawler(config=cfg, base_directory=str(home)) as crawler:
        crawler.crawler_strategy.set_hook("on_page_context_created", setup)
        crawler.crawler_strategy.set_hook("before_return_html", done)
        r = await crawler.arun(url=base + "/root", config=wait)
        result.update(
            success=r.success, reported_downloads=len(r.downloaded_files or [])
        )
        if r.success:
            (home / "returned").write_bytes(r.html.encode())
        save()


try:
    asyncio.run(main())
except Exception as exc:
    result["error"] = type(exc).__name__
    save()
    raise
