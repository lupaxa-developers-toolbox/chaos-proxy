"""WebSocket relay. Message bodies go through the same fault rules as HTTP bodies."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from aiohttp import WSMsgType, web

if TYPE_CHECKING:
    from lupaxa.chaos_proxy.proxy import ChaosProxy


async def relay_websocket(proxy: ChaosProxy, request: web.Request) -> web.WebSocketResponse:
    """Accept a client WebSocket and relay messages to the upstream WebSocket."""
    client = web.WebSocketResponse()
    await client.prepare(request)
    if proxy._session is None:
        await client.close()
        return client
    upstream_url = _ws_url(proxy, request.path_qs)
    async with proxy._session.ws_connect(upstream_url) as upstream:

        async def client_to_upstream() -> None:
            async for message in client:
                if message.type != WSMsgType.TEXT and message.type != WSMsgType.BINARY:
                    break
                payload = message.data.encode() if isinstance(message.data, str) else message.data
                mutated = await proxy.mutate_async("request", payload, path=request.path)
                if mutated is None:
                    await upstream.close()
                    return
                if isinstance(message.data, str):
                    await upstream.send_str(mutated.decode("utf-8", errors="replace"))
                else:
                    await upstream.send_bytes(mutated)

        async def upstream_to_client() -> None:
            async for message in upstream:
                if message.type != WSMsgType.TEXT and message.type != WSMsgType.BINARY:
                    break
                payload = message.data.encode() if isinstance(message.data, str) else message.data
                mutated = await proxy.mutate_async("response", payload, path=request.path)
                if mutated is None:
                    await client.close()
                    return
                if isinstance(message.data, str):
                    await client.send_str(mutated.decode("utf-8", errors="replace"))
                else:
                    await client.send_bytes(mutated)

        tasks = {asyncio.create_task(client_to_upstream()), asyncio.create_task(upstream_to_client())}
        _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    return client


def _ws_url(proxy: ChaosProxy, path: str) -> str:
    base = proxy.config.upstream.url.rstrip("/")
    if base.startswith("https://"):
        base = "wss://" + base.removeprefix("https://")
    elif base.startswith("http://"):
        base = "ws://" + base.removeprefix("http://")
    suffix = path if path.startswith("/") else f"/{path}"
    return f"{base}{suffix}"
