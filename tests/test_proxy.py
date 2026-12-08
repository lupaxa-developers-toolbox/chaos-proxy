"""Proxy forwarding, faults, rules, and runtime controls."""

from __future__ import annotations

import asyncio
import random
import socket
import ssl
from collections.abc import AsyncIterator
from pathlib import Path

import aiohttp
import pytest
import yaml
from aiohttp import web

from lupaxa.chaos_proxy import ChaosProxy
from lupaxa.chaos_proxy.cli import app
from lupaxa.chaos_proxy.config import ConfigError, FaultSpec, MatchSpec, ProxyConfig, RuleSpec, ScenarioSpec, StageSpec, load_config
from lupaxa.chaos_proxy.dashboard import render_status
from lupaxa.chaos_proxy.engine import RequestContext, RuleEngine
from lupaxa.chaos_proxy.profiles import builtin_names, export_profile, get_profile, save_profile
from lupaxa.chaos_proxy.proxy import _join_upstream
from lupaxa.chaos_proxy.redact import redact_headers


@pytest.fixture
async def upstream() -> AsyncIterator[dict[str, object]]:
    """Local upstream. Tests never call a public service."""
    box: dict[str, object] = {"hits": [], "text": "ok"}

    async def handler(request: web.Request) -> web.Response:
        payload = await request.read()
        hits = box["hits"]
        assert isinstance(hits, list)
        hits.append({"method": request.method, "path": request.path_qs, "body": payload, "headers": {key: value for key, value in request.headers.items()}})
        if request.path == "/slow":
            await asyncio.sleep(1)
        if request.path == "/hold":
            gate = box["gate"]
            assert isinstance(gate, asyncio.Event)
            await gate.wait()
        text = box["text"]
        body = text() if callable(text) else str(text)
        return web.Response(text=body, headers={"Server": "demo", "X-Upstream": "yes"})

    box["gate"] = asyncio.Event()
    app_server = web.Application()
    app_server.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app_server)
    await runner.setup()
    bound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bound.bind(("127.0.0.1", 0))
    bound.listen(128)
    bound.setblocking(False)
    await web.SockSite(runner, bound).start()
    box["port"] = bound.getsockname()[1]
    box["socket"] = bound
    box["runner"] = runner
    try:
        yield box
    finally:
        await runner.cleanup()
        bound.close()


def _port(box: dict[str, object]) -> int:
    port = box["port"]
    if not isinstance(port, int):
        raise AssertionError(port)
    return port


def _proxy(upstream_port: int, rules: list[RuleSpec] | None = None, **overrides: object) -> ChaosProxy:
    data: dict[str, object] = {
        "upstream": {"url": f"http://127.0.0.1:{upstream_port}", "timeout": "1s"},
        "listen": {"host": "127.0.0.1", "port": 0},
        "rules": rules or [],
        "limits": {"max_connections": 20, "max_body_bytes": 1_000_000},
        "seed": 7,
    }
    data.update(overrides)
    return ChaosProxy(ProxyConfig.model_validate(data))


def _header(headers: dict[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    raise AssertionError(name)


async def _fetch(proxy: ChaosProxy, path: str, *, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    timeout = aiohttp.ClientTimeout(total=3)
    async with aiohttp.ClientSession(timeout=timeout) as session, session.request(method, f"http://127.0.0.1:{proxy.bound_port}{path}", data=body, headers=headers) as response:
        payload = await response.read()
        return response.status, payload, {key: value for key, value in response.headers.items()}


def _context(path: str = "/", *, method: str = "GET", query: dict[str, str] | None = None, headers: dict[str, str] | None = None, status: int | None = None) -> RequestContext:
    return RequestContext(method=method, path=path, query=query or {}, headers=headers or {}, body=b"", request_id="1", status=status, response_headers={})


async def test_forwards_method_path_query_headers_and_body(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    async with proxy:
        status, body, headers = await _fetch(proxy, "/api/items?q=1", method="POST", body=b"payload", headers={"X-Demo": "kept", "Connection": "close", "X-Request-Id": "abc"})
    assert status == 200
    assert body == b"ok"
    assert _header(headers, "X-Request-Id") == "abc"
    hits = upstream["hits"]
    assert isinstance(hits, list)
    seen = hits[0]
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/items?q=1"
    assert seen["body"] == b"payload"
    assert seen["headers"]["X-Demo"] == "kept"
    assert "Connection" not in seen["headers"]
    assert proxy.metrics.forwarded == 1
    assert proxy.metrics.injected == 0


async def test_each_fault_type(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    async with proxy:
        proxy.inject(FaultSpec(type="latency", duration="0.1s"), path="/latency")
        started = asyncio.get_running_loop().time()
        status, _, _ = await _fetch(proxy, "/latency")
        assert status == 200
        assert asyncio.get_running_loop().time() - started >= 0.08

        proxy.inject(FaultSpec(type="jitter", max="0.05s"), path="/jitter")
        assert (await _fetch(proxy, "/jitter"))[0] == 200

        proxy.inject(FaultSpec(type="timeout", duration="0.01s"), path="/timeout")
        status, body, _ = await _fetch(proxy, "/timeout")
        assert status == 504
        assert b"timeout" in body

        proxy.inject(FaultSpec(type="http-error", status=503, body="down"), path="/err")
        status, body, _ = await _fetch(proxy, "/err")
        assert status == 503
        assert body == b"down"

        proxy.inject(FaultSpec(type="outage"), path="/out")
        assert (await _fetch(proxy, "/out"))[0] == 503

        proxy.inject(FaultSpec(type="response-replacement", status=201, body="replaced"), path="/replace")
        status, body, _ = await _fetch(proxy, "/replace")
        assert status == 201
        assert body == b"replaced"

        proxy.inject(FaultSpec(type="empty-response"), path="/empty")
        assert (await _fetch(proxy, "/empty"))[1] == b""

        proxy.inject(FaultSpec(type="invalid-json"), path="/bad-json")
        status, body, headers = await _fetch(proxy, "/bad-json")
        assert status == 200
        assert body == b'{"broken"'
        assert "application/json" in _header(headers, "Content-Type")

        proxy.inject(FaultSpec(type="corruption"), path="/corrupt")
        _, body, _ = await _fetch(proxy, "/corrupt")
        assert body != b"ok"

        proxy.inject(FaultSpec(type="truncation", ratio=0.5), path="/cut")
        upstream["text"] = "abcdefghij"
        _, body, _ = await _fetch(proxy, "/cut")
        assert body == b"abcde"

        proxy.inject(FaultSpec(type="header-removal", remove=["x-upstream"]), path="/strip")
        _, _, headers = await _fetch(proxy, "/strip")
        assert "x-upstream" not in {key.lower() for key in headers}

        proxy.inject(FaultSpec(type="header-modification", set={"X-Chaos": "1"}), path="/mark")
        _, _, headers = await _fetch(proxy, "/mark")
        assert _header(headers, "X-Chaos") == "1"

        proxy.inject(FaultSpec(type="throttling", rate="100kb/s"), path="/slow-body")
        upstream["text"] = "x" * 1000
        _, body, _ = await _fetch(proxy, "/slow-body")
        assert body == b"x" * 1000

        proxy.inject(FaultSpec(type="rate-limiting", limit=1, window="10s"), path="/limited")
        assert (await _fetch(proxy, "/limited"))[0] == 200
        assert (await _fetch(proxy, "/limited"))[0] == 429

        upstream["text"] = "first"
        proxy.inject(FaultSpec(type="stale-response"), path="/stale")
        assert (await _fetch(proxy, "/stale"))[1] == b"first"
        upstream["text"] = "second"
        assert (await _fetch(proxy, "/stale"))[1] == b"first"

        proxy.inject(FaultSpec(type="disconnect"), path="/drop")
        timeout = aiohttp.ClientTimeout(total=2)
        with pytest.raises(aiohttp.ClientConnectionError):
            async with aiohttp.ClientSession(timeout=timeout) as session:
                await session.get(f"http://127.0.0.1:{proxy.bound_port}/drop")


async def test_rule_priority_stop_and_glob(upstream: dict[str, object]) -> None:
    rules = [
        RuleSpec(name="low", priority=1, faults=[FaultSpec(type="http-error", status=599)]),
        RuleSpec(name="high", priority=10, stop=True, match=MatchSpec(path="/api/users/*"), faults=[FaultSpec(type="latency", duration="0s")]),
    ]
    proxy = _proxy(_port(upstream), rules)
    async with proxy:
        assert (await _fetch(proxy, "/api/users/1"))[0] == 200
        assert (await _fetch(proxy, "/health"))[0] == 599


def test_probability_seed_and_limits() -> None:
    fault = FaultSpec(type="http-error", probability=0.3, status=500)
    rule = RuleSpec(name="coin", faults=[fault])

    def draw(seed: int, count: int, probability: float) -> list[bool]:
        engine = RuleEngine(random.Random(seed))
        chosen = RuleSpec(name="coin", faults=[FaultSpec(type="http-error", probability=probability, status=500)])
        return [bool(engine.select([chosen], _context(method="GET"), "request")) for _ in range(count)]

    assert draw(99, 30, 0.5) == draw(99, 30, 0.5)
    assert not any(draw(1, 20, 0.0))
    assert all(draw(1, 20, 1.0))
    hits = sum(draw(5, 2000, 0.3))
    assert 0.22 < hits / 2000 < 0.38

    limited = RuleSpec(name="twice", max_executions=2, faults=[FaultSpec(type="http-error", status=500)])
    engine = RuleEngine(random.Random(1))
    assert engine.select([limited], _context(), "request")
    assert engine.select([limited], _context(), "request")
    assert not engine.select([limited], _context(), "request")
    assert rule.name == "coin"


def test_sequence_every_and_first() -> None:
    engine = RuleEngine(random.Random(1))
    every = RuleSpec(name="every", match=MatchSpec(every=2), faults=[FaultSpec(type="http-error", status=500)])
    assert not engine.select([every], _context(), "request")
    assert engine.select([every], _context(), "request")

    engine.reset()
    first = RuleSpec(name="first", match=MatchSpec(first=1), faults=[FaultSpec(type="http-error", status=500)])
    assert engine.select([first], _context(), "request")
    assert not engine.select([first], _context(), "request")

    engine.reset()
    sequence = RuleSpec(name="sequence", match=MatchSpec(sequence=2), faults=[FaultSpec(type="http-error", status=500)])
    assert not engine.select([sequence], _context(), "request")
    assert engine.select([sequence], _context(), "request")


def test_config_validation_and_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ConfigError):
        FaultSpec.model_validate({"type": "not-a-fault"})
    with pytest.raises(ConfigError):
        RuleSpec.model_validate({"name": "bad", "match": {"regex": "["}, "faults": []})
    with pytest.raises(ConfigError):
        FaultSpec.model_validate({"type": "latency"})
    document = tmp_path / "proxy.yml"
    document.write_text("version: 1\nlisten:\n  host: 127.0.0.1\n  port: 8080\nupstream:\n  url: http://127.0.0.1:9000\n  timeout: 30s\n  verify-tls: true\nseed: 3\nrules: []\n", encoding="utf-8")
    loaded = load_config(document)
    assert loaded.upstream.verify_tls is True
    assert loaded.listen.host == "127.0.0.1"
    monkeypatch.setenv("CHAOS_PROXY_PORT", "9090")
    monkeypatch.setenv("CHAOS_PROXY_UPSTREAM", "http://127.0.0.1:9")
    proxy = ChaosProxy.from_file(str(document), env={"CHAOS_PROXY_PORT": "9090", "CHAOS_PROXY_UPSTREAM": "http://127.0.0.1:9"}, port=18080, upstream="http://127.0.0.1:8")
    assert proxy.config.listen.port == 18080
    assert proxy.config.upstream.url == "http://127.0.0.1:8"
    assert proxy.config.seed == 3


async def test_invalid_reload_keeps_the_previous_config(upstream: dict[str, object], tmp_path: Path) -> None:
    good = tmp_path / "good.yml"
    bad = tmp_path / "bad.yml"
    good.write_text(f"version: 1\nupstream:\n  url: http://127.0.0.1:{upstream['port']}\nlisten:\n  host: 127.0.0.1\n  port: 0\n", encoding="utf-8")
    bad.write_text("version: 1\nrules:\n  - name: broken\n    faults:\n      - type: made-up\nupstream:\n  url: http://127.0.0.1:1\n", encoding="utf-8")
    proxy = ChaosProxy.from_file(str(good))
    async with proxy:
        with pytest.raises(ConfigError):
            proxy.reload(str(bad))
        assert proxy.config.upstream.url == f"http://127.0.0.1:{upstream['port']}"
        assert (await _fetch(proxy, "/health"))[0] == 200


async def test_concurrent_requests_and_upstream_failure(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    async with proxy:
        results = await asyncio.gather(*[_fetch(proxy, f"/n/{index}") for index in range(8)])
        assert {status for status, _, _ in results} == {200}
    failed = ChaosProxy(ProxyConfig.model_validate({"upstream": {"url": f"http://127.0.0.1:{upstream['port']}", "timeout": "0.2s"}, "listen": {"host": "127.0.0.1", "port": 0}}))
    async with failed:
        assert (await _fetch(failed, "/slow"))[0] == 502
        assert (await _fetch(failed, "/after"))[0] == 200
        assert failed.metrics.upstream_failures >= 1


async def test_connection_limit(upstream: dict[str, object]) -> None:
    limits = {"max_connections": 1, "max_body_bytes": 1000}
    proxy = ChaosProxy(ProxyConfig.model_validate({"upstream": {"url": f"http://127.0.0.1:{upstream['port']}", "timeout": "2s"}, "listen": {"host": "127.0.0.1", "port": 0}, "limits": limits}))
    async with proxy:

        async def hold() -> int:
            status, _, _ = await _fetch(proxy, "/hold")
            return status

        task = asyncio.create_task(hold())
        for _ in range(50):
            if proxy.metrics.active >= 1:
                break
            await asyncio.sleep(0.01)
        status, _, _ = await _fetch(proxy, "/other")
        assert status == 503
        gate = upstream["gate"]
        assert isinstance(gate, asyncio.Event)
        gate.set()
        assert await task == 200


async def test_pause_resume_inject_and_reset(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    async with proxy:
        name = proxy.inject(FaultSpec(type="http-error", status=500), path="/x")
        assert (await _fetch(proxy, "/x"))[0] == 500
        proxy.faults_enabled = False
        assert (await _fetch(proxy, "/x"))[0] == 200
        proxy.faults_enabled = True
        proxy.remove(name)
        assert (await _fetch(proxy, "/x"))[0] == 200


async def test_scenario_advances_and_completes(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    outage = StageSpec(name="outage", duration="30s", faults=[FaultSpec(type="http-error", status=503)])
    calm = StageSpec(name="calm", duration="30s", profile="perfect-network")
    scenario = ScenarioSpec(name="gradual", repeat=1, on_complete="disable-faults", stages=[outage, calm])
    async with proxy:
        proxy.scenario.start(scenario)
        await asyncio.sleep(0.05)
        assert (await _fetch(proxy, "/"))[0] == 503
        proxy.scenario.advance()
        await asyncio.sleep(0.05)
        assert (await _fetch(proxy, "/"))[0] == 200
        proxy.scenario.advance()
        await asyncio.sleep(0.05)
        assert proxy.scenario.state == "complete"
        assert proxy.faults_enabled is False
        text = render_status(proxy.status())
        assert "gradual" in text
        assert "complete" in text or "calm" in text


async def test_redaction_and_generated_request_id(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    async with proxy:
        _, _, headers = await _fetch(proxy, "/secret?token=hidden", headers={"Authorization": "Bearer super-secret", "X-Api-Key": "key-1"})
    assert _header(headers, "X-Request-Id")
    dumped = str(proxy.events)
    assert "super-secret" not in dumped
    assert "key-1" not in dumped
    assert "hidden" not in dumped
    assert redact_headers({"Cookie": "a=b"})["Cookie"] == "***"


async def test_shutdown_releases_the_port(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    await proxy.start()
    port = proxy.bound_port
    assert (await _fetch(proxy, "/"))[0] == 200
    await proxy.stop()
    with pytest.raises(aiohttp.ClientConnectionError):
        await _fetch(proxy, "/")
    rebound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    rebound.bind(("127.0.0.1", port))
    rebound.close()


def test_tls_verification_defaults_on() -> None:
    proxy = ChaosProxy.from_upstream("https://127.0.0.1:9")
    assert proxy.config.upstream.verify_tls is True
    assert proxy._ssl_param() is True
    proxy.config = proxy.config.model_copy(update={"upstream": proxy.config.upstream.model_copy(update={"verify_tls": False})})
    assert isinstance(proxy._ssl_param(), ssl.SSLContext)
    plain = ChaosProxy.from_upstream("http://127.0.0.1:9")
    assert plain._ssl_param() is True


def test_upstream_url_keeps_the_configured_host() -> None:
    base = "http://127.0.0.1:9/api"
    assert _join_upstream(base, "/v1?x=1") == "http://127.0.0.1:9/api/v1?x=1"
    assert _join_upstream(base, "//evil.example/x") == base
    assert _join_upstream(base, "/ok\nHost: evil.example") == base


def test_record_strips_line_breaks() -> None:
    proxy = ChaosProxy.from_upstream("http://127.0.0.1:9")
    proxy.record("request", "GET /ok\r\nINFO forged", path="/ok\nmore")
    event = proxy.events[-1]
    assert event["message"] == "GET /ok INFO forged"
    assert event["path"] == "/ok more"


def test_profiles_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHAOS_PROXY_PROFILE_DIR", str(tmp_path))
    assert "perfect-network" in builtin_names()
    assert get_profile("perfect-network").rules == []
    assert len(builtin_names()) == 10
    for name in builtin_names():
        assert get_profile(name).name == name
    with pytest.raises(ConfigError):
        save_profile(get_profile("hotel-wifi"))
    custom = get_profile("slow-server").model_copy(update={"name": "my-slow"})
    destination = save_profile(custom)
    assert destination.is_file()
    assert "latency" in export_profile("my-slow")


def test_cli_config_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    monkeypatch.setenv("CHAOS_PROXY_PROFILE_DIR", str(tmp_path / "profiles"))
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    created = runner.invoke(app, ["config", "init", "--path", "chaos-proxy.yml"])
    assert created.exit_code == 0
    validated = runner.invoke(app, ["config", "validate", "chaos-proxy.yml"])
    assert validated.exit_code == 0
    shown = runner.invoke(app, ["profile", "show", "packet-nightmare"])
    assert shown.exit_code == 0
    assert "disconnect" in shown.output
    rejected = runner.invoke(app, ["profile", "edit", "hotel-wifi", "--file", "chaos-proxy.yml"])
    assert rejected.exit_code == 2
    missing = runner.invoke(app, ["start"])
    assert missing.exit_code == 2
    loaded = yaml.safe_load(Path("chaos-proxy.yml").read_text(encoding="utf-8"))
    assert loaded["listen"]["host"] == "127.0.0.1"


async def test_control_requires_a_token(upstream: dict[str, object]) -> None:
    proxy = _proxy(_port(upstream))
    async with proxy:
        timeout = aiohttp.ClientTimeout(total=2)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(f"http://127.0.0.1:{proxy.control_port}/status") as response:
                assert response.status == 401
            async with session.get(f"http://127.0.0.1:{proxy.control_port}/status", headers={"Authorization": f"Bearer {proxy.token}"}) as response:
                payload = await response.json()
                assert payload["upstream"].endswith(str(upstream["port"]))
            async with session.get(f"http://127.0.0.1:{proxy.control_port}/metrics?format=prometheus", headers={"Authorization": f"Bearer {proxy.token}"}) as response:
                text = await response.text()
                assert "chaos_proxy_requests" in text


def test_same_seed_on_two_engines_matches() -> None:
    left = draw_statuses(4)
    right = draw_statuses(4)
    assert left == right


def draw_statuses(seed: int) -> list[bool]:
    engine = RuleEngine(random.Random(seed))
    rule = RuleSpec(name="flip", probability=1, faults=[FaultSpec(type="http-error", probability=0.5, status=500)])
    return [bool(engine.select([rule], _context(), "request")) for _ in range(12)]
