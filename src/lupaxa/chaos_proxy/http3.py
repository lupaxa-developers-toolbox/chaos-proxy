"""HTTP/3 listener. Each request is forwarded through the same fault path as HTTP/1."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent

from lupaxa.chaos_proxy.authority import LocalAuthority

if TYPE_CHECKING:
    from lupaxa.chaos_proxy.proxy import ChaosProxy


async def serve_http3(proxy: ChaosProxy) -> object:
    """Bind an HTTP/3 server on an ephemeral UDP port."""
    authority = LocalAuthority(_ca_dir(proxy))
    certificate, key = authority.issue_files("localhost")
    configuration = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False)
    configuration.load_cert_chain(certificate, key)

    def create_protocol(quic: object, stream_handler: object = None) -> Http3Protocol:
        return Http3Protocol(quic, stream_handler, proxy=proxy)

    server = await serve(proxy.config.listen.host, 0, configuration=configuration, create_protocol=create_protocol)
    transport = getattr(server, "_transport", None)
    sockname = transport.get_extra_info("sockname") if transport is not None else None
    proxy.http3_port = int(sockname[1]) if isinstance(sockname, tuple) else 0
    return server


class Http3Protocol(QuicConnectionProtocol):
    """Serve one HTTP/3 connection and forward its request streams."""

    def __init__(self, quic: object, stream_handler: object, *, proxy: ChaosProxy) -> None:
        super().__init__(quic, stream_handler)  # type: ignore[arg-type]
        self.proxy = proxy
        self._http = H3Connection(self._quic)
        self._streams: dict[int, dict[str, object]] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        for http_event in self._http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                self._streams[http_event.stream_id] = {"headers": http_event.headers, "body": b"", "done": http_event.stream_ended}
            elif isinstance(http_event, DataReceived):
                state = self._streams.setdefault(http_event.stream_id, {"headers": [], "body": b"", "done": False})
                body = state.get("body", b"")
                state["body"] = (body if isinstance(body, bytes) else b"") + http_event.data
                state["done"] = http_event.stream_ended
            if isinstance(http_event, (HeadersReceived, DataReceived)):
                ready = self._streams.get(http_event.stream_id)
                if isinstance(ready, dict) and ready.get("done") and not ready.get("sent"):
                    ready["sent"] = True
                    asyncio.get_running_loop().create_task(self._respond(http_event.stream_id, ready))

    async def _respond(self, stream_id: int, state: dict[str, object]) -> None:
        raw_headers = state.get("headers")
        pairs = raw_headers if isinstance(raw_headers, list) else []
        headers = {name.decode(): value.decode() for name, value in pairs if isinstance(name, bytes) and isinstance(value, bytes)}
        path = headers.get(":path", "/")
        parsed = urlsplit(path)
        body = state.get("body")
        payload = body if isinstance(body, bytes) else b""
        upstream = self.proxy.config.upstream.url.rstrip("/") + (parsed.path or "/")
        if parsed.query:
            upstream = f"{upstream}?{parsed.query}"
        query = dict(item.split("=", 1) for item in parsed.query.split("&") if "=" in item)
        status, response_headers, response_body = await self.proxy.execute(
            method=headers.get(":method", "GET"),
            url=upstream,
            headers={key: value for key, value in headers.items() if not key.startswith(":")},
            body=payload,
            path=parsed.path or "/",
            query=query,
        )
        response = [(":status", str(status))]
        response.extend((key.lower(), value) for key, value in response_headers.items())
        self._http.send_headers(stream_id, [(name.encode(), value.encode()) for name, value in response])
        self._http.send_data(stream_id, response_body, end_stream=True)
        self.transmit()


def _ca_dir(proxy: ChaosProxy) -> Path:
    if proxy.config.ca_dir:
        return Path(proxy.config.ca_dir)
    return Path.home() / ".local" / "state" / "chaos-proxy" / "ca"
