"""The reverse proxy and its runtime controls."""

from __future__ import annotations

import asyncio
import logging
import random
import re
import secrets
import socket
import ssl
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout, web

from lupaxa.chaos_proxy.config import (
    EXAMPLE_CONFIG,
    ConfigError,
    FaultSpec,
    MatchSpec,
    ProxyConfig,
    RuleSpec,
    ScenarioSpec,
    apply_environment,
    load_config,
    load_scenario,
)
from lupaxa.chaos_proxy.engine import Effect, RequestContext, RuleEngine
from lupaxa.chaos_proxy.forward import serve_forward as _serve_forward
from lupaxa.chaos_proxy.http2 import serve_http2 as _serve_http2
from lupaxa.chaos_proxy.http3 import serve_http3 as _serve_http3
from lupaxa.chaos_proxy.journal import CaptureLog, DecisionLog, ReplayLog, resilience_score
from lupaxa.chaos_proxy.metrics import Metrics, prometheus_text
from lupaxa.chaos_proxy.profiles import get_profile, profile_rules
from lupaxa.chaos_proxy.redact import redact_headers, redact_mapping
from lupaxa.chaos_proxy.scenario import ScenarioEngine
from lupaxa.chaos_proxy.streams import serve_tcp as _serve_tcp
from lupaxa.chaos_proxy.streams import serve_udp as _serve_udp
from lupaxa.chaos_proxy.websocket import relay_websocket


@dataclass
class _Outcome:
    status: int
    headers: dict[str, str]
    body: bytes
    disconnect: bool = False
    throttle_bps: float = 0


LOGGER = logging.getLogger("lupaxa.chaos_proxy")
LOGGER.addHandler(logging.NullHandler())
_UPSTREAM_PATH = r"/(?:[^/\r\n\x00][^\r\n\x00]*)?"


def _log_text(value: str) -> str:
    """Remove line breaks so a request value cannot forge another log line."""
    return value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _join_upstream(base: str, raw: str) -> str:
    """Append a request path to the configured upstream. A path that would change the host is dropped."""
    if re.fullmatch(_UPSTREAM_PATH, raw):
        joined = f"{base}{raw}"
        parsed = urlsplit(joined)
        expected = urlsplit(base)
        if parsed.scheme == expected.scheme and parsed.netloc == expected.netloc:
            return joined
    return base


HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
        "host",
    }
)
EventCallback = Callable[[dict[str, object]], Awaitable[None] | None]


class _ConnectionClosed(Exception):
    """The client socket was aborted to simulate a dropped connection."""


class ChaosProxy:
    """HTTP reverse proxy that can inject faults without stopping forwarding."""

    def __init__(self, config: ProxyConfig, *, seed: int | None = None) -> None:
        self.config = config
        self.seed = config.seed if seed is None else seed
        if self.seed is None:
            self.seed = secrets.randbits(32)
        self.engine = RuleEngine(random.Random(self.seed))
        self.metrics = Metrics(enabled=config.metrics.enabled)
        self.scenario = ScenarioEngine(self)
        self.faults_enabled = config.faults_enabled
        self.base_rules = list(config.rules)
        self.rules = list(config.rules)
        self.temporary: list[RuleSpec] = []
        self.profile_name: str | None = None
        self.token = secrets.token_urlsafe(24)
        self.config_path: str | None = None
        self.callbacks: list[EventCallback] = []
        self.events: list[dict[str, object]] = []
        self.decision_log: DecisionLog | None = None
        self.replay_log: ReplayLog | None = None
        self.capture_log: CaptureLog | None = None
        self.http2_port = 0
        self.http3_port = 0
        self.udp_channels: list[asyncio.DatagramTransport] = []
        self._servers: list[asyncio.Server] = []
        self._udp: asyncio.DatagramTransport | None = None
        self._http3: object | None = None
        self._data_port: int | None = None
        self._started = False
        self._proxy: web.AppRunner | None = None
        self._control: web.AppRunner | None = None
        self._session: ClientSession | None = None
        self._site: web.BaseSite | None = None
        self._control_site: web.BaseSite | None = None
        self._stopped = False
        self._temp_serial = 0
        self._proxy_socket: socket.socket | None = None
        self._control_socket: socket.socket | None = None

    @classmethod
    def from_file(
        cls,
        path: str,
        *,
        env: dict[str, str] | None = None,
        profile: str | None = None,
        upstream: str | None = None,
        seed: int | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> ChaosProxy:
        """Load a file, then apply environment and explicit command-line values."""
        config = load_config(path)
        if env:
            config = apply_environment(config, env)
        updates: dict[str, object] = {}
        listen = config.listen.model_dump()
        upstream_spec = config.upstream.model_dump()
        if host is not None:
            listen["host"] = host
        if port is not None:
            listen["port"] = port
        if upstream is not None:
            upstream_spec["url"] = upstream.rstrip("/")
        updates["listen"] = config.listen.model_validate(listen)
        updates["upstream"] = config.upstream.model_validate(upstream_spec)
        if seed is not None:
            updates["seed"] = seed
        if profile is not None:
            updates["rules"] = profile_rules(profile)
        config = config.model_copy(update=updates)
        proxy = cls(config, seed=seed)
        proxy.config_path = path
        if profile is not None:
            proxy.profile_name = profile
        return proxy

    @classmethod
    def from_upstream(cls, url: str, **overrides: object) -> ChaosProxy:
        """Build a proxy with defaults and one upstream URL."""
        data: dict[str, object] = {"upstream": {"url": url}}
        data.update(overrides)
        return cls(ProxyConfig.model_validate(data))

    def active_rules(self) -> list[RuleSpec]:
        return [*self.temporary, *self.rules]

    def restore_rules(self) -> None:
        self.rules = list(self.base_rules)
        self.temporary.clear()
        self.profile_name = None

    def replace_rules(self, rules: list[RuleSpec], *, profile: str | None) -> None:
        self.rules = list(rules)
        self.profile_name = profile
        self.engine.reset()

    def apply_profile(self, name: str) -> None:
        self.replace_rules(profile_rules(name), profile=name)
        self.record("config", f"profile {name} applied", profile=name)

    def inject(self, fault: FaultSpec, *, name: str | None = None, path: str | None = None, method: str | None = None) -> str:
        self._temp_serial += 1
        chosen = name or f"temp-{self._temp_serial}"
        match = MatchSpec(path=path, method=method)
        rule = RuleSpec(name=chosen, priority=10000, match=match, faults=[fault])
        self.temporary.append(rule)
        self.record("fault", f"injected {fault.type}", rule=chosen, fault=fault.type)
        return chosen

    def remove(self, name: str) -> None:
        before = len(self.temporary)
        self.temporary = [rule for rule in self.temporary if rule.name != name]
        if len(self.temporary) == before and not any(rule.name == name for rule in self.rules):
            raise ConfigError(f"unknown fault or rule {name!r}")
        if any(rule.name == name for rule in self.rules):
            self.rules = [rule.model_copy(update={"enabled": False}) if rule.name == name else rule for rule in self.rules]
        self.record("fault", f"removed {name}", rule=name)

    def reset(self) -> None:
        self.faults_enabled = True
        self.restore_rules()
        self.engine.reset()
        self.metrics.reset()
        self.record("config", "runtime state reset")

    def reload(self, path: str | None = None) -> None:
        source = path or self.config_path
        if source is None:
            raise ConfigError("reload needs a configuration file path")
        loaded = load_config(source)
        self.config = loaded
        self.base_rules = list(loaded.rules)
        self.rules = list(loaded.rules)
        self.temporary.clear()
        self.faults_enabled = loaded.faults_enabled
        self.profile_name = None
        self.config_path = source
        self.engine.reset()
        self.record("config", "configuration reloaded", path=source)

    def load_scenario(self, path: str) -> ScenarioSpec:
        return load_scenario(path)

    def record(self, kind: str, message: str, **fields: object) -> None:
        safe_message = _log_text(message)
        safe_fields = {key: _log_text(item) if isinstance(item, str) else item for key, item in fields.items()}
        event = {"kind": kind, "message": safe_message, "time": time.time(), **redact_mapping(safe_fields)}
        self.events.append(event)
        self.events = self.events[-200:]
        LOGGER.info("%s", safe_message, extra={"chaos": event})
        for callback in self.callbacks:
            result = callback(event)
            if asyncio.iscoroutine(result):
                try:
                    asyncio.get_running_loop().create_task(result)
                except RuntimeError:
                    return

    def status(self) -> dict[str, object]:
        return {
            "state": "stopped" if self._stopped else "running",
            "faults_enabled": self.faults_enabled,
            "listen": {"host": self.config.listen.host, "port": self.bound_port},
            "control": {"host": self.config.control.host, "port": self.control_port},
            "upstream": self.config.upstream.url,
            "verify_tls": self.config.upstream.verify_tls,
            "seed": self.seed,
            "profile": self.profile_name,
            "rules": [{"name": rule.name, "enabled": rule.enabled, "priority": rule.priority, "executions": self.engine.executions.get(rule.name, 0)} for rule in self.active_rules()],
            "scenario": self.scenario.status(),
            "metrics": self.metrics.snapshot(scenario=self.scenario.status()),
            "mode": self.config.mode,
            "http2_port": self.http2_port,
            "http3_port": self.http3_port,
            "intercept": self.config.intercept,
            "score": resilience_score(self.metrics.snapshot(scenario=self.scenario.status())),
        }

    @property
    def bound_port(self) -> int:
        if self._data_port is not None:
            return self._data_port
        if self._proxy_socket is not None:
            return int(self._proxy_socket.getsockname()[1])
        return self.config.listen.port

    @property
    def control_port(self) -> int:
        if self._control_socket is not None:
            return int(self._control_socket.getsockname()[1])
        return self.config.control.port

    async def start(self) -> None:
        """Bind the proxy and the authenticated control server."""
        if self._started:
            return
        self._started = True
        self._stopped = False
        self._open_journals()
        timeout = ClientTimeout(total=self.config.upstream.timeout_seconds())
        self._session = ClientSession(timeout=timeout)
        await self._start_control()
        if self.config.mode == "reverse":
            await self._start_http()
            if self.config.http2:
                self._servers.append(await _serve_http2(self))
            if self.config.http3:
                self._http3 = await _serve_http3(self)
        elif self.config.mode == "forward":
            server = await _serve_forward(self)
            self._remember_server(server)
        elif self.config.mode == "tcp":
            server = await _serve_tcp(self)
            self._remember_server(server)
        elif self.config.mode == "udp":
            self._udp = await _serve_udp(self)
            sockname = self._udp.get_extra_info("sockname")
            if isinstance(sockname, tuple):
                self._data_port = int(sockname[1])
        self.record("proxy", "proxy started", upstream=self.config.upstream.url, mode=self.config.mode)

    async def _start_http(self) -> None:
        proxy_app = web.Application(client_max_size=self.config.limits.max_body_bytes)
        proxy_app.router.add_route("*", "/{tail:.*}", self._handle)
        proxy_app.router.add_route("*", "/", self._handle)
        self._proxy = web.AppRunner(proxy_app, access_log=None)
        await self._proxy.setup()
        self._proxy_socket = _bind(self.config.listen.host, self.config.listen.port)
        self._site = web.SockSite(self._proxy, self._proxy_socket)
        await self._site.start()

    async def _start_control(self) -> None:
        control_app = web.Application()
        self._routes(control_app)
        self._control = web.AppRunner(control_app, access_log=None)
        await self._control.setup()
        self._control_socket = _bind(self.config.control.host, self.config.control.port)
        self._control_site = web.SockSite(self._control, self._control_socket)
        await self._control_site.start()

    def _remember_server(self, server: asyncio.Server) -> None:
        self._servers.append(server)
        sockets: list[socket.socket] = list(server.sockets or [])
        if sockets:
            self._data_port = int(sockets[0].getsockname()[1])

    def _open_journals(self) -> None:
        if self.config.replay:
            self.replay_log = ReplayLog(self.config.replay)
        elif self.config.record:
            self.decision_log = DecisionLog(self.config.record)
        if self.config.capture:
            self.capture_log = CaptureLog(self.config.capture, bodies=self.config.capture_bodies, secrets=self.config.capture_secrets)

    async def stop(self) -> None:
        """Stop accepting connections and close the upstream session."""
        if self._stopped:
            return
        self._stopped = True
        if self.scenario.state in {"running", "paused"}:
            await self.scenario.stop()
        if self._site is not None:
            await self._site.stop()
        if self._control_site is not None:
            await self._control_site.stop()
        if self._proxy is not None:
            await self._proxy.cleanup()
        if self._control is not None:
            await self._control.cleanup()
        for server in self._servers:
            server.close()
            await server.wait_closed()
        self._servers.clear()
        if self._udp is not None:
            self._udp.close()
            self._udp = None
        for channel in self.udp_channels:
            channel.close()
        self.udp_channels.clear()
        http3_transport = getattr(self._http3, "_transport", None)
        if http3_transport is not None:
            http3_transport.close()
        self._http3 = None
        if self._session is not None:
            await self._session.close()
        _close_socket(self._proxy_socket)
        _close_socket(self._control_socket)
        self._proxy_socket = None
        self._control_socket = None
        self._site = None
        self._control_site = None
        self.record("proxy", "proxy stopped")

    async def __aenter__(self) -> ChaosProxy:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    def _routes(self, app: web.Application) -> None:
        app.router.add_get("/status", self._guard(self._status_response))
        app.router.add_post("/pause", self._guard(self._pause_response))
        app.router.add_post("/resume", self._guard(self._resume_response))
        app.router.add_post("/inject", self._guard(self._inject_response))
        app.router.add_post("/remove", self._guard(self._remove_response))
        app.router.add_post("/reset", self._guard(self._reset_response))
        app.router.add_post("/reload", self._guard(self._reload_response))
        app.router.add_post("/profile", self._guard(self._profile_response))
        app.router.add_post("/scenario/run", self._guard(self._scenario_run))
        app.router.add_post("/scenario/pause", self._guard(self._scenario_pause))
        app.router.add_post("/scenario/resume", self._guard(self._scenario_resume))
        app.router.add_post("/scenario/stop", self._guard(self._scenario_stop))
        app.router.add_post("/scenario/advance", self._guard(self._scenario_advance))
        app.router.add_get("/scenario", self._guard(self._scenario_status))
        app.router.add_get("/metrics", self._guard(self._metrics_response))
        app.router.add_get("/logs", self._guard(self._logs_response))
        app.router.add_post("/shutdown", self._guard(self._shutdown_response))

    def _guard(self, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
        async def wrapped(request: web.Request) -> web.StreamResponse:
            expected = f"Bearer {self.token}"
            if request.headers.get("Authorization") != expected:
                return web.json_response({"error": "authentication required"}, status=401)
            try:
                return await handler(request)
            except ConfigError as exc:
                return web.json_response({"error": str(exc)}, status=400)
            except Exception:
                LOGGER.exception("control request failed")
                return web.json_response({"error": "internal error"}, status=500)

        return wrapped

    async def _status_response(self, _request: web.Request) -> web.StreamResponse:
        return web.json_response(self.status())

    async def _pause_response(self, _request: web.Request) -> web.StreamResponse:
        self.faults_enabled = False
        self.record("config", "fault injection paused")
        return web.json_response({"faults_enabled": False})

    async def _resume_response(self, _request: web.Request) -> web.StreamResponse:
        self.faults_enabled = True
        self.record("config", "fault injection resumed")
        return web.json_response({"faults_enabled": True})

    async def _inject_response(self, request: web.Request) -> web.StreamResponse:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ConfigError("inject body must be an object")
        fault = FaultSpec.model_validate(payload.get("fault", payload))
        name = self.inject(fault, name=_optional_str(payload.get("name")), path=_optional_str(payload.get("path")), method=_optional_str(payload.get("method")))
        return web.json_response({"name": name})

    async def _remove_response(self, request: web.Request) -> web.StreamResponse:
        payload = await request.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("name"), str):
            raise ConfigError("remove requires a name")
        self.remove(payload["name"])
        return web.json_response({"removed": payload["name"]})

    async def _reset_response(self, _request: web.Request) -> web.StreamResponse:
        self.reset()
        return web.json_response({"reset": True})

    async def _reload_response(self, request: web.Request) -> web.StreamResponse:
        payload: dict[str, Any] = {}
        if request.can_read_body:
            loaded = await request.json()
            if isinstance(loaded, dict):
                payload = loaded
        path = payload.get("path")
        self.reload(path if isinstance(path, str) else None)
        return web.json_response({"reloaded": True})

    async def _profile_response(self, request: web.Request) -> web.StreamResponse:
        payload = await request.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("name"), str):
            raise ConfigError("profile requires a name")
        get_profile(payload["name"])
        self.apply_profile(payload["name"])
        return web.json_response({"profile": payload["name"]})

    async def _scenario_run(self, request: web.Request) -> web.StreamResponse:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ConfigError("scenario body must be an object")
        raw_path = payload.get("path")
        scenario = load_scenario(raw_path) if isinstance(raw_path, str) else ScenarioSpec.model_validate(payload.get("scenario", payload))
        self.scenario.start(scenario)
        return web.json_response(self.scenario.status())

    async def _scenario_pause(self, _request: web.Request) -> web.StreamResponse:
        await self.scenario.pause()
        return web.json_response(self.scenario.status())

    async def _scenario_resume(self, _request: web.Request) -> web.StreamResponse:
        await self.scenario.resume()
        return web.json_response(self.scenario.status())

    async def _scenario_stop(self, _request: web.Request) -> web.StreamResponse:
        await self.scenario.stop()
        return web.json_response(self.scenario.status())

    async def _scenario_advance(self, _request: web.Request) -> web.StreamResponse:
        self.scenario.advance()
        return web.json_response(self.scenario.status())

    async def _scenario_status(self, _request: web.Request) -> web.StreamResponse:
        return web.json_response(self.scenario.status())

    async def _metrics_response(self, request: web.Request) -> web.StreamResponse:
        snapshot = self.metrics.snapshot(scenario=self.scenario.status())
        if request.query.get("format") == "prometheus":
            return web.Response(text=prometheus_text(snapshot), content_type="text/plain")
        return web.json_response(snapshot)

    async def _logs_response(self, _request: web.Request) -> web.StreamResponse:
        return web.json_response({"events": self.events})

    async def _shutdown_response(self, _request: web.Request) -> web.StreamResponse:
        asyncio.get_running_loop().call_soon(lambda: asyncio.create_task(self.stop()))
        return web.json_response({"stopping": True})

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        if request.headers.get("Upgrade", "").lower() == "websocket":
            self.metrics.active += 1
            self.metrics.total += 1
            try:
                return await relay_websocket(self, request)
            finally:
                self.metrics.active = max(0, self.metrics.active - 1)
        if request.method == "CONNECT":
            return web.Response(status=405, text="CONNECT is not supported")
        if self.metrics.active >= self.config.limits.max_connections:
            return web.Response(status=503, text="too many connections")
        self.metrics.active += 1
        self.metrics.total += 1
        started = time.monotonic()
        request_id = _log_text(request.headers.get("X-Request-Id") or "") or uuid.uuid4().hex
        try:
            return await self._exchange(request, request_id)
        except asyncio.CancelledError:
            raise
        except _ConnectionClosed:
            raise
        except web.HTTPException:
            raise
        except Exception:
            LOGGER.exception("request failed", extra={"chaos": {"request_id": request_id, "path": _log_text(request.path)}})
            self.metrics.note_status(502)
            return web.Response(status=502, text="upstream unavailable", headers={"X-Request-Id": request_id})
        finally:
            self.metrics.active = max(0, self.metrics.active - 1)
            self.metrics.note_duration(time.monotonic() - started)

    async def execute(self, *, method: str, url: str, headers: dict[str, str], body: bytes, path: str, query: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        """Run one request through the fault engine and the upstream. Used by forward, HTTP/2, and HTTP/3."""
        if self.metrics.active >= self.config.limits.max_connections:
            return 503, {}, b"too many connections"
        self.metrics.active += 1
        self.metrics.total += 1
        started = time.monotonic()
        request_id = _log_text(headers.get("X-Request-Id") or headers.get("x-request-id") or "") or uuid.uuid4().hex
        try:
            outcome = await self._decide(method, url, headers, body, path, query, request_id)
            if outcome.disconnect:
                return 502, {"X-Request-Id": request_id}, b""
            return outcome.status, {**outcome.headers, "X-Request-Id": request_id}, outcome.body
        except asyncio.CancelledError:
            raise
        except Exception:
            LOGGER.exception("request failed", extra={"chaos": {"request_id": request_id, "path": _log_text(path)}})
            self.metrics.note_status(502)
            return 502, {"X-Request-Id": request_id}, b"upstream unavailable"
        finally:
            self.metrics.active = max(0, self.metrics.active - 1)
            self.metrics.note_duration(time.monotonic() - started)

    def choose(self, ctx: RequestContext, stage: str) -> list[Effect]:
        """Select faults, or replay a recorded decision for this method, path, and stage."""
        if self.replay_log is not None:
            effects = self.replay_log.next_effects(ctx, stage)
        elif self.faults_enabled:
            effects = self.engine.select(self.active_rules(), ctx, stage)
        else:
            effects = []
        if self.decision_log is not None:
            self.decision_log.append(ctx, stage, effects)
        return effects

    async def mutate_async(self, stage: str, payload: bytes, path: str) -> bytes | None:
        """Apply stream faults. None means the proxy should drop the chunk."""
        ctx = RequestContext(method="STREAM", path=path, query={}, headers={}, body=payload, request_id=stage, status=200, response_body=payload)
        effects = self.choose(ctx, stage)
        delay = sum(effect.delay for effect in effects)
        if delay > 0:
            await asyncio.sleep(delay)
        if any(effect.disconnect for effect in effects):
            return None
        output = payload
        for effect in effects:
            if effect.corrupt:
                output = self.engine.corrupt(output)
            if effect.truncate_bytes is not None or effect.truncate_ratio is not None:
                keep = effect.truncate_bytes if effect.truncate_bytes is not None else int(len(output) * (effect.truncate_ratio or 1))
                output = output[: max(0, keep)]
        return output

    async def _exchange(self, request: web.Request, request_id: str) -> web.StreamResponse:
        body = await request.read()
        headers = {key: value for key, value in request.headers.items()}
        query = {key: value for key, value in request.query.items()}
        outcome = await self._decide(request.method, self._upstream_url(request), headers, body, request.path, query, request_id)
        if outcome.disconnect:
            _close_transport(request)
            raise _ConnectionClosed
        if outcome.throttle_bps > 0:
            return await self._throttled(request, outcome.status, outcome.headers, outcome.body, request_id, outcome.throttle_bps)
        return web.Response(status=outcome.status, body=outcome.body, headers={**outcome.headers, "X-Request-Id": request_id})

    async def _decide(self, method: str, url: str, headers: dict[str, str], body: bytes, path: str, query: dict[str, str], request_id: str) -> _Outcome:
        self.metrics.bytes_in += len(body)
        ctx = RequestContext(method=method, path=path, query=query, headers=headers, body=body, request_id=request_id)
        self.record("request", f"{method} {path}", request_id=request_id, method=method, path=path, headers=redact_headers(headers))
        request_effects = self.choose(ctx, "request")
        await self._delays(request_effects)
        terminal = _terminal(request_effects)
        if terminal is not None and terminal.disconnect:
            self._count(request_effects)
            self.record("fault", "connection closed", request_id=request_id, fault="disconnect")
            self._capture(method, url, headers, body, 0, {}, b"")
            return _Outcome(status=0, headers={}, body=b"", disconnect=True)
        if terminal is not None:
            response = self._synthetic(terminal, request_id)
            self._count(request_effects)
            payload = response.body if isinstance(response.body, bytes) else b""
            self.metrics.note_status(response.status)
            self.metrics.bytes_out += len(payload)
            stored = {key: value for key, value in response.headers.items()}
            self._capture(method, url, headers, body, response.status, stored, payload)
            return _Outcome(status=response.status, headers=stored, body=payload)
        upstream = await self._forward_url(method, url, headers, body, request_id)
        ctx.status = int(upstream["status"])
        ctx.response_headers = upstream["headers"]
        ctx.response_body = upstream["body"]
        response_effects = self.choose(ctx, "response")
        effects = [*request_effects, *response_effects]
        if any(effect.stale for effect in response_effects):
            captured = self.engine.stale.get(ctx.path)
            if captured is not None:
                self._count(effects)
                stale_headers = {**_filter_response(captured.headers), "X-Chaos-Stale": "1"}
                self.metrics.note_status(captured.status)
                self.metrics.bytes_out += len(captured.body)
                self._capture(method, url, headers, body, captured.status, stale_headers, captured.body)
                return _Outcome(status=captured.status, headers=stale_headers, body=captured.body)
        self.engine.remember(ctx)
        if any(effect.disconnect for effect in response_effects):
            self._count(effects)
            self._capture(method, url, headers, body, 0, {}, b"")
            return _Outcome(status=0, headers={}, body=b"", disconnect=True)
        body_out, status, headers_out = self._apply_response(upstream, response_effects)
        self._count(effects)
        self.metrics.forwarded += 1
        self.metrics.note_status(status)
        self.metrics.bytes_out += len(body_out)
        self._capture(method, url, headers, body, status, headers_out, body_out)
        throttle = max((effect.throttle_bps or 0) for effect in response_effects) if response_effects else 0
        return _Outcome(status=status, headers=headers_out, body=body_out, throttle_bps=throttle)

    def _capture(self, method: str, url: str, headers: dict[str, str], body: bytes, status: int, response_headers: dict[str, str], response_body: bytes) -> None:
        if self.capture_log is None:
            return
        self.capture_log.append(method=method, url=url, headers=headers, body=body, status=status, response_headers=response_headers, response_body=response_body)

    async def _forward_url(self, method: str, url: str, headers: dict[str, str], body: bytes, request_id: str) -> dict[str, Any]:
        if self._session is None:
            raise RuntimeError("proxy is not started")
        filtered = _filter_request(headers)
        try:
            async with self._session.request(method, url, data=body, headers=filtered, allow_redirects=False, ssl=self._ssl_param()) as upstream:
                payload = await upstream.read()
                response_headers = {key: value for key, value in upstream.headers.items()}
                return {"status": upstream.status, "headers": response_headers, "body": payload}
        except Exception as exc:
            self.metrics.upstream_failures += 1
            self.record("upstream", "upstream request failed", request_id=request_id, error=type(exc).__name__)
            raise

    def _upstream_url(self, request: web.Request) -> str:
        """Join the configured upstream with the request path. The host stays the configured host."""
        raw = request.path_qs if request.path_qs else request.path
        return _join_upstream(self.config.upstream.url, raw)

    def _ssl_param(self) -> ssl.SSLContext | bool:
        """TLS setting for the upstream request. Plain HTTP and verified HTTPS keep certificate checks on."""
        if self.config.upstream.url.startswith("https://") and not self.config.upstream.verify_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        return True

    def _apply_response(self, upstream: dict[str, Any], effects: list[Effect]) -> tuple[bytes, int, dict[str, str]]:
        status = int(upstream["status"])
        body = bytes(upstream["body"])
        headers = _filter_response(upstream["headers"])
        for effect in effects:
            if effect.remove_headers:
                headers = {key: value for key, value in headers.items() if key.lower() not in {name.lower() for name in effect.remove_headers}}
            for key, value in effect.set_headers:
                headers[key] = value
            if effect.corrupt:
                body = self.engine.corrupt(body)
            if effect.truncate_ratio is not None or effect.truncate_bytes is not None:
                keep = effect.truncate_bytes if effect.truncate_bytes is not None else int(len(body) * (effect.truncate_ratio or 1))
                body = body[: max(0, keep)]
            if effect.empty:
                body = b""
                status = effect.status or status
            if effect.invalid_json:
                body = effect.body or b'{"broken"'
                status = effect.status or status
                headers["Content-Type"] = effect.content_type or "application/json"
            if effect.status is not None and effect.terminal and not effect.empty and not effect.invalid_json:
                status = effect.status
                body = effect.body or b""
                if effect.content_type:
                    headers["Content-Type"] = effect.content_type
        headers.pop("Content-Length", None)
        headers.pop("content-length", None)
        return body, status, headers

    def _synthetic(self, effect: Effect, request_id: str) -> web.Response:
        body = effect.body or b""
        headers = {"X-Request-Id": request_id}
        if effect.content_type:
            headers["Content-Type"] = effect.content_type
        for key, value in effect.set_headers:
            headers[key] = value
        return web.Response(status=effect.status or 500, body=body, headers=headers)

    async def _throttled(self, request: web.Request, status: int, headers: dict[str, str], body: bytes, request_id: str, rate: float) -> web.StreamResponse:
        response = web.StreamResponse(status=status, headers={**headers, "X-Request-Id": request_id})
        await response.prepare(request)
        chunk = 1024
        for start in range(0, max(len(body), 1), chunk):
            piece = body[start : start + chunk]
            if piece:
                await response.write(piece)
            if rate > 0 and piece:
                await asyncio.sleep(len(piece) / rate)
        await response.write_eof()
        return response

    async def _delays(self, effects: list[Effect]) -> None:
        delay = sum(effect.delay for effect in effects)
        if delay > 0:
            await asyncio.sleep(delay)

    def _count(self, effects: list[Effect]) -> None:
        if not effects:
            return
        self.metrics.injected += 1
        for effect in effects:
            self.metrics.note_fault(effect.fault, effect.rule)
            self.record("fault", f"applied {effect.fault}", rule=effect.rule, fault=effect.fault)


def example_config() -> str:
    """Return the starter configuration document."""
    return EXAMPLE_CONFIG


def _terminal(effects: list[Effect]) -> Effect | None:
    for effect in effects:
        if effect.terminal:
            return effect
    return None


def _bind(host: str, port: int) -> socket.socket:
    """Bind a listening socket so the chosen port is visible without private attributes."""
    bound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        bound.bind((host, port))
        bound.listen(128)
        bound.setblocking(False)
    except OSError:
        bound.close()
        raise
    return bound


def _close_socket(bound: socket.socket | None) -> None:
    if bound is None:
        return
    try:
        bound.close()
    except OSError:
        return


def _close_transport(request: web.Request) -> None:
    transport = request.transport
    if transport is None:
        return
    abort = getattr(transport, "abort", None)
    if callable(abort):
        abort()
        return
    transport.close()


def _filter_request(headers: Any) -> dict[str, str]:
    connection = {part.strip().lower() for part in headers.get("Connection", "").split(",") if part.strip()}
    blocked = HOP_BY_HOP | connection
    return {key: value for key, value in headers.items() if key.lower() not in blocked}


def _filter_response(headers: dict[str, str]) -> dict[str, str]:
    connection = {part.strip().lower() for part in headers.get("Connection", "").split(",") if part.strip()}
    blocked = (HOP_BY_HOP - {"host"}) | connection | {"content-encoding"}
    return {key: value for key, value in headers.items() if key.lower() not in blocked}


def _body_length(body: object) -> int:
    if isinstance(body, (bytes, bytearray)):
        return len(body)
    return 0


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None
