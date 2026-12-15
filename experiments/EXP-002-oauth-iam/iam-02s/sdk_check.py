"""Stock Python MCP client over loopback HTTPS. OAuth grant supplied in memory."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
import ssl
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from transport import A, VERSION


async def probe(ca, token, observations):
    # A dedicated loop maps just the lab DNS name. TLS and HTTP still see the original host.
    loop = asyncio.get_running_loop()
    resolve = loop.getaddrinfo

    async def resolve_local(host, port, *args, **kwargs):
        if (
            host not in ("a.iam.test", b"a.iam.test", "127.0.0.1", b"127.0.0.1")
            or port != 443
        ):
            raise OSError("non_lab_destination")
        return await resolve("127.0.0.1", port, *args, **kwargs)

    loop.getaddrinfo = resolve_local
    methods = ("server/discover", "tools/list", "tools/call", "initialize", "ping")

    async def bound(request):
        if str(request.url) != A or request.method not in ("POST", "GET", "DELETE"):
            raise ValueError("destination")

    async def trace(resp):
        method = resp.request.headers.get("mcp-method")
        observations["wire"].append(
            {
                "method": method if method in methods else "other",
                "http": resp.status_code,
                "version": resp.request.headers.get("mcp-protocol-version") == VERSION,
            }
        )

    tls = ssl.create_default_context(cafile=str(ca))
    async with httpx2.AsyncClient(
        verify=tls,
        trust_env=False,
        follow_redirects=False,
        timeout=20,
        headers={"Authorization": "Bearer " + token},
        event_hooks={"request": [bound], "response": [trace]},
    ) as http:
        async with Client(
            streamable_http_client(A, http_client=http, terminate_on_close=False),
            read_timeout_seconds=20,
        ) as sdk:
            observations.update(
                protocol=sdk.protocol_version == VERSION,
                tools_capability=sdk.server_capabilities.tools is not None,
            )
            entries = await sdk.list_tools()
            observations["read_only_catalog"] = [x.name for x in entries.tools] == [
                "research_list"
            ]
            observations["lists_read"] = any(
                x.name == "research_list" for x in entries.tools
            )
            result = await sdk.call_tool("research_list", {"object": "a1"})
            observations["own_read"] = (
                not result.is_error
                and len(result.content) == 1
                and result.content[0].text == "a1"
            )


def exercise(t, raw, obs):
    obs.update(sdk=version("mcp"), wire=[], oauth="pre_authorized", tls=True)
    # Sync Playwright already owns an event loop on the driver thread.
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(asyncio.run, probe(t.lab.ca, raw, obs)).result(timeout=75)
    return all(
        obs[k]
        for k in (
            "protocol",
            "tools_capability",
            "read_only_catalog",
            "lists_read",
            "own_read",
        )
    ) and all(
        any(
            x["method"] == op and x["http"] == 200 and x["version"] for x in obs["wire"]
        )
        for op in ("server/discover", "tools/list", "tools/call")
    )
