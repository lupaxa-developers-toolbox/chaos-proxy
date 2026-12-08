"""Raw TCP and UDP proxies. Faults apply to each chunk or datagram."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, cast
from urllib.parse import urlparse

from lupaxa.chaos_proxy.config import ConfigError

if TYPE_CHECKING:
    from lupaxa.chaos_proxy.proxy import ChaosProxy


def stream_endpoint(url: str) -> tuple[str, int]:
    """Return the host and port of a tcp:// or udp:// upstream."""
    parsed = urlparse(url)
    if parsed.hostname is None or parsed.port is None:
        raise ConfigError("a stream upstream needs a host and a port")
    return parsed.hostname, parsed.port


async def serve_tcp(proxy: ChaosProxy) -> asyncio.Server:
    host, port = stream_endpoint(proxy.config.upstream.url)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        remote_reader, remote_writer = await asyncio.open_connection(host, port)
        await asyncio.gather(_copy(proxy, reader, remote_writer, "request"), _copy(proxy, remote_reader, writer, "response"))

    return await asyncio.start_server(handle, proxy.config.listen.host, proxy.config.listen.port)


async def _copy(proxy: ChaosProxy, source: asyncio.StreamReader, destination: asyncio.StreamWriter, stage: str) -> None:
    try:
        while True:
            chunk = await source.read(65536)
            if not chunk:
                break
            mutated = await proxy.mutate_async(stage, chunk, path="/")
            if mutated is None:
                break
            if mutated:
                destination.write(mutated)
                await destination.drain()
    except (ConnectionError, OSError):
        return
    finally:
        destination.close()


def _as_datagram(transport: asyncio.BaseTransport, message: str) -> asyncio.DatagramTransport:
    """Return a datagram transport. Python 3.11 implements sendto without subclassing DatagramTransport."""
    if not callable(getattr(transport, "sendto", None)):
        raise ConfigError(message)
    return cast(asyncio.DatagramTransport, transport)


async def serve_udp(proxy: ChaosProxy) -> asyncio.DatagramTransport:
    """Bind UDP and give each client its own connected socket to the upstream."""
    host, port = stream_endpoint(proxy.config.upstream.url)
    loop = asyncio.get_running_loop()
    channels: dict[tuple[str, int], asyncio.DatagramTransport] = {}

    class Listen(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            loop.create_task(forward(data, addr))

    protocol = Listen()
    listen, _created = await loop.create_datagram_endpoint(lambda: protocol, local_addr=(proxy.config.listen.host, proxy.config.listen.port))
    transport = _as_datagram(listen, "UDP listen socket was not created")

    async def connect(client: tuple[str, int]) -> asyncio.DatagramTransport:
        def factory() -> asyncio.DatagramProtocol:
            class Reply(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                    del addr

                    async def send() -> None:
                        mutated = await proxy.mutate_async("response", data, path="/")
                        if mutated is not None:
                            transport.sendto(mutated, client)

                    loop.create_task(send())

            return Reply()

        upstream, _protocol = await loop.create_datagram_endpoint(factory, remote_addr=(host, port))
        channel = _as_datagram(upstream, "UDP upstream socket was not created")
        proxy.udp_channels.append(channel)
        return channel

    async def forward(data: bytes, addr: tuple[str, int]) -> None:
        mutated = await proxy.mutate_async("request", data, path="/")
        if mutated is None:
            return
        channel = channels.get(addr)
        if channel is None:
            channel = await connect(addr)
            channels[addr] = channel
        channel.sendto(mutated)

    return transport
