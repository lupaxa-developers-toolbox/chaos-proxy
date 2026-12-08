"""Forward proxy: the client chooses the target. Loopback is the default bind.

A listener that is not a loopback address must name an allow list. HTTPS
interception runs only when ``intercept`` is true, and only for CONNECT.
"""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from lupaxa.chaos_proxy.authority import LocalAuthority
from lupaxa.chaos_proxy.config import ConfigError

if TYPE_CHECKING:
    from lupaxa.chaos_proxy.proxy import ChaosProxy


@dataclass
class HttpMessage:
    method: str
    target: str
    headers: dict[str, str]
    body: bytes

    @property
    def host(self) -> str:
        return _host_of(self)

    @property
    def port(self) -> int:
        return _port_of(self)


async def serve_forward(proxy: ChaosProxy) -> asyncio.Server:
    """Listen for absolute-form HTTP requests and CONNECT tunnels."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await _client(proxy, reader, writer)
        except (asyncio.IncompleteReadError, ConnectionError, ConfigError):
            return
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                return

    return await asyncio.start_server(handle, proxy.config.listen.host, proxy.config.listen.port)


async def _client(proxy: ChaosProxy, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    message = await _read_message(reader)
    _require_allowed(proxy, message.host)
    if message.method.upper() == "CONNECT":
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        if proxy.config.intercept:
            await _intercept(proxy, reader, writer, message)
            return
        await _tunnel(reader, writer, message.host, message.port)
        return
    url = message.target if message.target.startswith("http") else f"http://{message.host}{message.target}"
    status, headers, body = await proxy.execute(method=message.method, url=url, headers=message.headers, body=message.body, path=urlsplit(url).path or "/", query=_query(url))
    writer.write(_encode_response(status, headers, body))
    await writer.drain()


async def _intercept(proxy: ChaosProxy, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, message: HttpMessage) -> None:
    authority = LocalAuthority(_ca_dir(proxy))
    context = authority.server_context(message.host)
    await writer.start_tls(context)
    inner = await _read_message(reader)
    path = inner.target if inner.target.startswith("/") else "/"
    remote_reader, remote_writer = await _open_upstream(proxy, message.host, message.port)
    try:
        request = _encode_request(inner.method, path, inner.headers, inner.body, message.host)
        remote_writer.write(request)
        await remote_writer.drain()
        response = await remote_reader.read(1_000_000)
    finally:
        remote_writer.close()
        await remote_writer.wait_closed()
    writer.write(response)
    await writer.drain()


async def _open_upstream(proxy: ChaosProxy, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if proxy.config.upstream.verify_tls:
        context: ssl.SSLContext | None = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return await asyncio.open_connection(host, port, ssl=context)


async def _tunnel(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int) -> None:
    remote_reader, remote_writer = await asyncio.open_connection(host, port)

    async def copy(source: asyncio.StreamReader, destination: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await source.read(65536)
                if not chunk:
                    break
                destination.write(chunk)
                await destination.drain()
        except (ConnectionError, OSError):
            return
        finally:
            destination.close()

    await asyncio.gather(copy(reader, remote_writer), copy(remote_reader, writer))


def _require_allowed(proxy: ChaosProxy, host: str) -> None:
    allowed = {item.lower() for item in proxy.config.allow}
    if allowed and host.lower() not in allowed:
        raise ConfigError(f"target {host} is not in the allow list")


def _ca_dir(proxy: ChaosProxy) -> Path:
    if proxy.config.ca_dir:
        return Path(proxy.config.ca_dir)
    return Path.home() / ".local" / "state" / "chaos-proxy" / "ca"


async def _read_message(reader: asyncio.StreamReader) -> HttpMessage:
    header = await reader.readuntil(b"\r\n\r\n")
    if len(header) > 65536:
        raise ConfigError("request headers are too large")
    text = header.decode("iso-8859-1")
    lines = text.split("\r\n")
    method, target, _version = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()
    length = int(headers.get("Content-Length", "0"))
    body = await reader.readexactly(length) if length else b""
    return HttpMessage(method=method, target=target, headers=headers, body=body)


def _encode_request(method: str, path: str, headers: dict[str, str], body: bytes, host: str) -> bytes:
    kept = {key: value for key, value in headers.items() if key.lower() not in {"proxy-connection", "proxy-authorization"}}
    kept["Host"] = host
    kept["Content-Length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1"]
    lines.extend(f"{key}: {value}" for key, value in kept.items())
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


def _encode_response(status: int, headers: dict[str, str], body: bytes) -> bytes:
    lines = [f"HTTP/1.1 {status} OK"]
    payload = dict(headers)
    payload["Content-Length"] = str(len(body))
    lines.extend(f"{key}: {value}" for key, value in payload.items())
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


def _host_of(message: HttpMessage) -> str:
    if message.method.upper() == "CONNECT":
        return message.target.rsplit(":", 1)[0]
    parts = urlsplit(message.target if "://" in message.target else f"http://{message.headers.get('Host', '')}{message.target}")
    return parts.hostname or ""


def _port_of(message: HttpMessage) -> int:
    if message.method.upper() == "CONNECT" and ":" in message.target:
        return int(message.target.rsplit(":", 1)[1])
    parts = urlsplit(message.target if "://" in message.target else "http://placeholder")
    if parts.port:
        return parts.port
    return 443 if parts.scheme == "https" else 80


def _query(url: str) -> dict[str, str]:
    parsed = urlsplit(url)
    pairs = {}
    for item in parsed.query.split("&"):
        if not item:
            continue
        key, _, value = item.partition("=")
        pairs[key] = value
    return pairs
