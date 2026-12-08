"""Forward, stream, HTTP/2, HTTP/3, recording, capture, and scoring."""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from aiohttp import WSMsgType, web
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, StreamEnded
from typer.testing import CliRunner

from lupaxa.chaos_proxy.authority import LocalAuthority
from lupaxa.chaos_proxy.cli import app
from lupaxa.chaos_proxy.config import ConfigError, FaultSpec, ProxyConfig, RuleSpec
from lupaxa.chaos_proxy.journal import resilience_score
from lupaxa.chaos_proxy.proxy import ChaosProxy


def _proxy(upstream: str, **overrides: object) -> ChaosProxy:
    verify = overrides.pop("verify_tls", True)
    data: dict[str, object] = {
        "upstream": {"url": upstream, "timeout": "2s", "verify_tls": verify},
        "listen": {"host": "127.0.0.1", "port": 0},
        "seed": 7,
        "limits": {"max_connections": 20, "max_body_bytes": 1_000_000},
    }
    data.update(overrides)
    return ChaosProxy(ProxyConfig.model_validate(data))


def test_forward_beyond_loopback_requires_an_allow_list() -> None:
    with pytest.raises(ConfigError, match="allow list"):
        ProxyConfig.model_validate({"mode": "forward", "listen": {"host": "0.0.0.0", "port": 8080}, "upstream": {"url": "http://127.0.0.1:9"}})


async def test_forward_absolute_form_reaches_the_local_upstream(upstream: dict[str, object]) -> None:
    port = _port(upstream)
    proxy = _proxy(f"http://127.0.0.1:{port}", mode="forward")
    async with proxy:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        writer.write(f"GET http://127.0.0.1:{port}/api HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        payload = await reader.read()
        writer.close()
    assert b"200" in payload
    assert b"ok" in payload


async def test_connect_tunnel_echoes_bytes() -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(await reader.read(1024))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    sockets: list[socket.socket] = list(server.sockets or [])
    target = int(sockets[0].getsockname()[1])
    proxy = _proxy("http://127.0.0.1:9", mode="forward")
    try:
        async with proxy:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
            writer.write(f"CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n".encode())
            await writer.drain()
            established = await reader.readuntil(b"\r\n\r\n")
            writer.write(b"hello")
            await writer.drain()
            echoed = await asyncio.wait_for(reader.read(16), 2)
            writer.close()
    finally:
        server.close()
        await server.wait_closed()
    assert b"200" in established
    assert echoed == b"hello"


async def test_intercept_returns_the_upstream_body(tmp_path: Path) -> None:
    authority = LocalAuthority(tmp_path / "upstream-ca")
    context = authority.server_context("127.0.0.1")

    async def page(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(4096)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(page, "127.0.0.1", 0, ssl=context)
    sockets: list[socket.socket] = list(server.sockets or [])
    target = int(sockets[0].getsockname()[1])
    proxy = _proxy("https://127.0.0.1:9", mode="forward", intercept=True, ca_dir=str(tmp_path / "proxy-ca"), verify_tls=False)
    try:
        async with proxy:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
            writer.write(f"CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n".encode())
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            client = ssl.create_default_context(cafile=str(tmp_path / "proxy-ca" / "ca.pem"))
            await writer.start_tls(client, server_hostname="127.0.0.1")
            writer.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            await writer.drain()
            payload = await asyncio.wait_for(reader.read(), 3)
            writer.close()
    finally:
        server.close()
        await server.wait_closed()
    assert b"secret" in payload


async def test_tcp_corruption_changes_a_byte() -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(await reader.read(1024))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    sockets: list[socket.socket] = list(server.sockets or [])
    target = int(sockets[0].getsockname()[1])
    rule = RuleSpec(name="flip", faults=[FaultSpec(type="corruption", probability=1)])
    proxy = _proxy(f"tcp://127.0.0.1:{target}", mode="tcp", rules=[rule])
    try:
        async with proxy:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
            writer.write(b"hello")
            await writer.drain()
            echoed = await asyncio.wait_for(reader.read(16), 2)
            writer.close()
    finally:
        server.close()
        await server.wait_closed()
    assert len(echoed) == 5
    assert echoed != b"hello"


async def test_udp_forwards_one_datagram_and_can_drop_it() -> None:
    class Echo(asyncio.DatagramProtocol):
        transport: asyncio.DatagramTransport

        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            if isinstance(transport, asyncio.DatagramTransport):
                self.transport = transport

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.transport.sendto(data, addr)

    loop = asyncio.get_running_loop()
    echo_transport, _echo = await loop.create_datagram_endpoint(lambda: Echo(), local_addr=("127.0.0.1", 0))
    sockname = echo_transport.get_extra_info("sockname")
    assert isinstance(sockname, tuple)
    proxy = _proxy(f"udp://127.0.0.1:{sockname[1]}", mode="udp")
    dropping = _proxy(f"udp://127.0.0.1:{sockname[1]}", mode="udp", rules=[RuleSpec(name="drop", faults=[FaultSpec(type="disconnect", probability=1)])])
    try:
        async with proxy:
            received = await _udp_roundtrip(proxy.bound_port, b"ping")
        async with dropping:
            with pytest.raises(TimeoutError):
                await _udp_roundtrip(dropping.bound_port, b"gone")
    finally:
        echo_transport.close()
    assert received == b"ping"


async def test_websocket_relays_and_corrupts_a_message(upstream: dict[str, object]) -> None:
    del upstream

    async def socket(request: web.Request) -> web.WebSocketResponse:
        client = web.WebSocketResponse()
        await client.prepare(request)
        async for message in client:
            if message.type == WSMsgType.TEXT:
                await client.send_str(f"echo:{message.data}")
        return client

    application = web.Application()
    application.router.add_get("/ws", socket)
    runner = web.AppRunner(application)
    await runner.setup()
    bound = _listen()
    await web.SockSite(runner, bound).start()
    port = int(bound.getsockname()[1])
    rule = RuleSpec(name="flip", faults=[FaultSpec(type="corruption", probability=1)])
    proxy = _proxy(f"http://127.0.0.1:{port}", rules=[rule])
    try:
        async with proxy:
            import aiohttp

            async with aiohttp.ClientSession() as session, session.ws_connect(f"http://127.0.0.1:{proxy.bound_port}/ws") as client:
                await client.send_str("hi")
                message = await asyncio.wait_for(client.receive(), 2)
    finally:
        await runner.cleanup()
        bound.close()
    assert message.type == WSMsgType.TEXT
    assert message.data != "echo:hi"
    assert len(message.data) == len("echo:hi")


async def test_http2_returns_the_upstream_body(upstream: dict[str, object]) -> None:
    proxy = _proxy(f"http://127.0.0.1:{_port(upstream)}", http2=True)
    async with proxy:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.http2_port)
        connection = H2Connection(config=H2Configuration(client_side=True))
        connection.initiate_connection()
        connection.send_headers(1, [(":method", "GET"), (":path", "/"), (":scheme", "http"), (":authority", "127.0.0.1")], end_stream=True)
        writer.write(connection.data_to_send())
        await writer.drain()
        body = b""
        while True:
            incoming = await asyncio.wait_for(reader.read(65535), 2)
            if not incoming:
                break
            for event in connection.receive_data(incoming):
                if isinstance(event, DataReceived):
                    body += event.data
                if isinstance(event, StreamEnded):
                    incoming = b""
                    break
            if not incoming:
                break
            outgoing = connection.data_to_send()
            if outgoing:
                writer.write(outgoing)
                await writer.drain()
        writer.close()
    assert body == b"ok"


async def test_http3_returns_the_upstream_body(upstream: dict[str, object], tmp_path: Path) -> None:
    from aioquic.asyncio.client import connect
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived as H3Data
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import QuicEvent

    proxy = _proxy(f"http://127.0.0.1:{_port(upstream)}", http3=True, ca_dir=str(tmp_path / "ca"))
    from aioquic.asyncio import QuicConnectionProtocol

    class HttpClient(QuicConnectionProtocol):
        def __init__(self, quic: object, stream_handler: object = None) -> None:
            super().__init__(quic, stream_handler)  # type: ignore[arg-type]
            self.http = H3Connection(self._quic)
            self.body = b""
            self.done: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

        def quic_event_received(self, event: QuicEvent) -> None:
            for http_event in self.http.handle_event(event):
                if isinstance(http_event, H3Data):
                    self.body += http_event.data
                if isinstance(http_event, (H3Data, HeadersReceived)) and http_event.stream_ended and not self.done.done():
                    self.done.set_result(self.body)

        def send_get(self) -> None:
            stream_id = self._quic.get_next_available_stream_id()
            self.http.send_headers(stream_id, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/")], end_stream=True)
            self.transmit()

    configuration = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=True, server_name="localhost")
    async with proxy:
        configuration.load_verify_locations(cafile=str(tmp_path / "ca" / "ca.pem"))
        async with connect("127.0.0.1", proxy.http3_port, configuration=configuration, create_protocol=HttpClient) as protocol:
            assert isinstance(protocol, HttpClient)
            protocol.send_get()
            body = await asyncio.wait_for(protocol.done, 3)
    assert body == b"ok"


async def test_record_then_replay_repeats_the_decision(upstream: dict[str, object], tmp_path: Path) -> None:
    record = tmp_path / "decisions.jsonl"
    rule = RuleSpec(name="down", faults=[FaultSpec(type="http-error", status=503, probability=1)])
    proxy = _proxy(f"http://127.0.0.1:{_port(upstream)}", rules=[rule], record=str(record))
    async with proxy:
        status, _body, _headers = await _fetch(proxy, "/x")
    assert status == 503
    replay = _proxy(f"http://127.0.0.1:{_port(upstream)}", replay=str(record))
    async with replay:
        status, _body, _headers = await _fetch(replay, "/x")
    assert status == 503
    saved = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert saved[0]["method"] == "GET"
    assert saved[0]["path"] == "/x"


async def test_capture_redacts_authorization_and_replay_sends_it(upstream: dict[str, object], tmp_path: Path) -> None:
    capture = tmp_path / "traffic.jsonl"
    proxy = _proxy(f"http://127.0.0.1:{_port(upstream)}", capture=str(capture), capture_bodies=True)
    async with proxy:
        await _fetch(proxy, "/saved", method="POST", body=b"payload", headers={"Authorization": "secret-token"})
    text = capture.read_text(encoding="utf-8")
    assert "secret-token" not in text
    assert "***" in text
    hits = upstream["hits"]
    assert isinstance(hits, list)
    before = len(hits)
    result = await asyncio.to_thread(CliRunner().invoke, app, ["replay-traffic", str(capture)])
    assert result.exit_code == 0
    assert len(hits) == before + 1
    assert hits[-1]["body"] == b"payload"


def test_resilience_score_uses_the_documented_weights() -> None:
    perfect = resilience_score({"total_requests": 10, "statuses": {200: 10}, "forwarded": 10, "upstream_failures": 0, "p95_response_time": 0.2})
    assert perfect["score"] == 100
    degraded = resilience_score({"total_requests": 10, "statuses": {200: 5}, "forwarded": 4, "upstream_failures": 4, "p95_response_time": 3})
    assert degraded["availability"] == 0.5
    assert degraded["upstream_health"] == 0.5
    assert degraded["latency"] == 0.5
    assert degraded["score"] == 50


@pytest.fixture
async def upstream() -> AsyncIterator[dict[str, object]]:
    box: dict[str, object] = {"hits": []}

    async def handler(request: web.Request) -> web.Response:
        hits = box["hits"]
        assert isinstance(hits, list)
        hits.append({"method": request.method, "path": request.path, "body": await request.read()})
        return web.Response(text="ok")

    application = web.Application()
    application.router.add_route("*", "/{tail:.*}", handler)
    application.router.add_route("*", "/", handler)
    runner = web.AppRunner(application)
    await runner.setup()
    bound = _listen()
    await web.SockSite(runner, bound).start()
    box["port"] = int(bound.getsockname()[1])
    try:
        yield box
    finally:
        await runner.cleanup()
        bound.close()


def _listen() -> socket.socket:
    bound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bound.bind(("127.0.0.1", 0))
    bound.listen(128)
    bound.setblocking(False)
    return bound


def _port(box: dict[str, object]) -> int:
    port = box["port"]
    if not isinstance(port, int):
        raise AssertionError(port)
    return port


async def _fetch(proxy: ChaosProxy, path: str, *, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    import aiohttp

    timeout = aiohttp.ClientTimeout(total=3)
    async with aiohttp.ClientSession(timeout=timeout) as session, session.request(method, f"http://127.0.0.1:{proxy.bound_port}{path}", data=body, headers=headers) as response:
        return response.status, await response.read(), {key: value for key, value in response.headers.items()}


async def _udp_roundtrip(port: int, payload: bytes) -> bytes:
    loop = asyncio.get_running_loop()

    class Client(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.got: asyncio.Future[bytes] = loop.create_future()

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            del addr
            if not self.got.done():
                self.got.set_result(data)

    transport, protocol = await loop.create_datagram_endpoint(lambda: Client(), local_addr=("127.0.0.1", 0))
    try:
        transport.sendto(payload, ("127.0.0.1", port))
        return await asyncio.wait_for(protocol.got, 0.4)
    finally:
        transport.close()
