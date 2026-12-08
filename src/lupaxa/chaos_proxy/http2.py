"""Cleartext HTTP/2 (h2c) listener. Each stream is forwarded like an HTTP/1 request."""

from __future__ import annotations

import asyncio
import socket
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded

if TYPE_CHECKING:
    from lupaxa.chaos_proxy.proxy import ChaosProxy


async def serve_http2(proxy: ChaosProxy) -> asyncio.Server:
    """Bind an h2c server on an ephemeral port and record that port on the proxy."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connection = H2Connection(config=H2Configuration(client_side=False))
        connection.initiate_connection()
        writer.write(connection.data_to_send())
        await writer.drain()
        streams: dict[int, dict[str, object]] = {}
        try:
            while True:
                incoming = await reader.read(65535)
                if not incoming:
                    break
                for event in connection.receive_data(incoming):
                    if isinstance(event, RequestReceived):
                        streams[event.stream_id] = {"headers": _headers(event.headers), "body": b"", "done": event.stream_ended}
                    elif isinstance(event, DataReceived):
                        state = streams.setdefault(event.stream_id, {"headers": {}, "body": b"", "done": False})
                        body = state.get("body", b"")
                        state["body"] = (body if isinstance(body, bytes) else b"") + event.data
                        state["done"] = event.stream_ended
                        connection.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, StreamEnded):
                        state = streams.setdefault(event.stream_id, {"headers": {}, "body": b"", "done": True})
                        state["done"] = True
                    if isinstance(event, (RequestReceived, DataReceived, StreamEnded)):
                        ready = streams.get(event.stream_id)
                        if isinstance(ready, dict) and ready.get("done") and not ready.get("sent"):
                            ready["sent"] = True
                            await _respond(proxy, connection, event.stream_id, ready)
                outgoing = connection.data_to_send()
                if outgoing:
                    writer.write(outgoing)
                    await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, proxy.config.listen.host, 0)
    sockets: list[socket.socket] = list(server.sockets or [])
    proxy.http2_port = int(sockets[0].getsockname()[1]) if sockets else 0
    return server


async def _respond(proxy: ChaosProxy, connection: H2Connection, stream_id: int, state: dict[str, object]) -> None:
    headers = state.get("headers")
    header_map = headers if isinstance(headers, dict) else {}
    method = str(header_map.get(":method", "GET"))
    path = str(header_map.get(":path", "/"))
    parsed = urlsplit(path)
    body = state.get("body")
    payload = body if isinstance(body, bytes) else b""
    upstream = proxy.config.upstream.url.rstrip("/") + (parsed.path or "/")
    if parsed.query:
        upstream = f"{upstream}?{parsed.query}"
    query = dict(pair.split("=", 1) for pair in parsed.query.split("&") if "=" in pair)
    forwarded = {key: value for key, value in header_map.items() if not str(key).startswith(":")}
    status, response_headers, response_body = await proxy.execute(method=method, url=upstream, headers=forwarded, body=payload, path=parsed.path or "/", query=query)
    response = [(":status", str(status))]
    response.extend((key.lower(), value) for key, value in response_headers.items() if key.lower() not in {"transfer-encoding", "connection"})
    connection.send_headers(stream_id, response)
    connection.send_data(stream_id, response_body, end_stream=True)


def _headers(pairs: list[tuple[bytes, bytes]]) -> dict[str, str]:
    return {name.decode(): value.decode() for name, value in pairs}
