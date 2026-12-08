"""Command line for the chaos proxy."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import signal
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Any

import typer
from rich.table import Table

from lupaxa.chaos_proxy.config import EXAMPLE_CONFIG, ConfigError, FaultSpec, ProxyConfig, load_config
from lupaxa.chaos_proxy.dashboard import DashboardApp
from lupaxa.chaos_proxy.instances import control_request, list_instances, pick_instance, remove_state, state_dir, write_state
from lupaxa.chaos_proxy.journal import load_capture, resilience_score
from lupaxa.chaos_proxy.profiles import export_profile, get_profile, list_profiles, save_profile
from lupaxa.chaos_proxy.proxy import ChaosProxy

app = typer.Typer(no_args_is_help=True, add_completion=False, help="HTTP reverse proxy that injects faults.")
profile_app = typer.Typer(no_args_is_help=True, help="List and activate failure profiles.")
scenario_app = typer.Typer(no_args_is_help=True, help="Run a timed failure scenario.")
config_app = typer.Typer(no_args_is_help=True, help="Create and check configuration files.")
app.add_typer(profile_app, name="profile")
app.add_typer(scenario_app, name="scenario")
app.add_typer(config_app, name="config")

_JSON = False


def _guarded(register: Callable[..., Callable[..., object]]) -> Callable[[Callable[..., object]], object]:
    """Register a command and turn configuration errors into exit code 2."""

    def decorate(func: Callable[..., object]) -> object:
        @wraps(func)
        def wrapper(*args: object, **kwargs: object) -> object:
            try:
                return func(*args, **kwargs)
            except ConfigError as exc:
                typer.echo(str(exc), err=True)
                raise typer.Exit(code=2) from exc

        return register(wrapper)

    return decorate


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {"level": record.levelname, "logger": record.name, "message": record.getMessage()}
        chaos = getattr(record, "chaos", None)
        if isinstance(chaos, dict):
            payload.update(chaos)
        return json.dumps(payload)


def main() -> None:
    """Console-script entry point."""
    try:
        app()
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise SystemExit(2) from exc


@app.callback()
def _global(json_output: bool = typer.Option(False, "--json", help="Print JSON instead of a table.")) -> None:
    """Share --json with every command."""
    global _JSON
    _JSON = json_output


def _emit(payload: object, human: str) -> None:
    typer.echo(json.dumps(payload) if _JSON else human)


def _instance(pid: int | None) -> dict[str, Any]:
    return pick_instance(pid)


def _call(pid: int | None, method: str, path: str, payload: dict[str, object] | None = None) -> Any:
    return control_request(_instance(pid), method, path, payload)


@_guarded(app.command())
def start(
    target: str | None = typer.Option(None, "--target", help="Upstream base URL."),
    config: Path | None = typer.Option(None, "--config", help="YAML or JSON configuration file."),
    profile: str | None = typer.Option(None, "--profile", help="Failure profile to activate."),
    host: str | None = typer.Option(None, "--host", help="Listen address."),
    port: int | None = typer.Option(None, "--port", help="Listen port."),
    seed: int | None = typer.Option(None, "--seed", help="Seed for fault decisions."),
    background: bool = typer.Option(False, "--background", help="Run in the background and return."),
    mode: str | None = typer.Option(None, "--mode", help="reverse, forward, tcp, or udp."),
    intercept: bool = typer.Option(False, "--intercept", help="Decrypt CONNECT tunnels with a local CA. Forward mode only."),
    http2: bool = typer.Option(False, "--http2", help="Also listen for cleartext HTTP/2."),
    http3: bool = typer.Option(False, "--http3", help="Also listen for HTTP/3."),
    allow: list[str] | None = typer.Option(None, "--allow", help="Host a forward proxy may contact. Repeat for more than one."),
    record: Path | None = typer.Option(None, "--record", help="Write fault decisions to this JSONL file."),
    replay: Path | None = typer.Option(None, "--replay", help="Replay fault decisions from this JSONL file."),
    capture: Path | None = typer.Option(None, "--capture", help="Write redacted traffic to this JSONL file."),
) -> None:
    """Start the proxy."""
    if background:
        _start_background()
        return
    try:
        proxy = _build_proxy(
            target=target,
            config=config,
            profile=profile,
            host=host,
            port=port,
            seed=seed,
            mode=mode,
            intercept=intercept,
            http2=http2,
            http3=http3,
            allow=allow,
            record=record,
            replay=replay,
            capture=capture,
        )
        asyncio.run(_serve(proxy))
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    except OSError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc


@_guarded(app.command())
def stop(pid: int | None = typer.Option(None, "--pid", help="Process id when more than one proxy is running.")) -> None:
    """Ask a running proxy to shut down."""
    _emit(_call(pid, "POST", "/shutdown", {}), "stopping")


@_guarded(app.command())
def status(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Show one proxy, or every running proxy when several are active."""
    if pid is None and len(list_instances()) != 1:
        rows = list_instances()
        _emit(rows, _instance_table(rows))
        return
    payload = _call(pid, "GET", "/status")
    _emit(payload, _status_table(payload))


@_guarded(app.command("list"))
def list_running() -> None:
    """List running proxies."""
    rows = list_instances()
    _emit(rows, _instance_table(rows))


@_guarded(app.command())
def pause(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Keep forwarding and turn fault injection off."""
    _emit(_call(pid, "POST", "/pause", {}), "fault injection paused")


@_guarded(app.command())
def resume(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Turn fault injection back on."""
    _emit(_call(pid, "POST", "/resume", {}), "fault injection resumed")


@_guarded(app.command())
def inject(
    fault_type: str = typer.Argument(...),
    pid: int | None = typer.Option(None, "--pid"),
    name: str | None = typer.Option(None, "--name"),
    path: str | None = typer.Option(None, "--path"),
    method: str | None = typer.Option(None, "--method"),
    probability: float = typer.Option(1.0, "--probability"),
    duration: str | None = typer.Option(None, "--duration"),
    minimum: str | None = typer.Option(None, "--min"),
    maximum: str | None = typer.Option(None, "--max"),
    status_code: int | None = typer.Option(None, "--status"),
    body: str | None = typer.Option(None, "--body"),
    rate: str | None = typer.Option(None, "--rate"),
    limit: int | None = typer.Option(None, "--limit"),
    window: str | None = typer.Option(None, "--window"),
    ratio: float | None = typer.Option(None, "--ratio"),
    header: str | None = typer.Option(None, "--header", help="Header name for removal, or Name:Value for modification."),
) -> None:
    """Add a temporary fault to a running proxy."""
    fault: dict[str, object] = {"type": fault_type, "probability": probability}
    if duration is not None:
        fault["duration"] = duration
    if minimum is not None:
        fault["min"] = minimum
    if maximum is not None:
        fault["max"] = maximum
    if status_code is not None:
        fault["status"] = status_code
    if body is not None:
        fault["body"] = body
    if rate is not None:
        fault["rate"] = rate
    if limit is not None:
        fault["limit"] = limit
    if window is not None:
        fault["window"] = window
    if ratio is not None:
        fault["ratio"] = ratio
    if header is not None and fault_type == "header-removal":
        fault["remove"] = [header]
    elif header is not None and ":" in header:
        key, value = header.split(":", 1)
        fault["set"] = {key: value}
    FaultSpec.model_validate(fault)
    payload = {"fault": fault, "name": name, "path": path, "method": method}
    _emit(_call(pid, "POST", "/inject", {key: value for key, value in payload.items() if value is not None}), f"injected {fault_type}")


@_guarded(app.command())
def remove(name: str = typer.Argument(...), pid: int | None = typer.Option(None, "--pid")) -> None:
    """Remove a temporary fault or disable a named rule."""
    _emit(_call(pid, "POST", "/remove", {"name": name}), f"removed {name}")


@_guarded(app.command())
def reset(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Clear temporary faults, counters, and scenario overrides."""
    _emit(_call(pid, "POST", "/reset", {}), "reset")


@_guarded(app.command())
def reload(path: Path | None = typer.Option(None, "--config"), pid: int | None = typer.Option(None, "--pid")) -> None:
    """Reload a configuration file after it validates."""
    payload: dict[str, object] = {} if path is None else {"path": str(path)}
    _emit(_call(pid, "POST", "/reload", payload), "reloaded")


@_guarded(app.command())
def metrics(pid: int | None = typer.Option(None, "--pid"), prometheus: bool = typer.Option(False, "--prometheus")) -> None:
    """Print traffic and fault counters."""
    if prometheus:
        instance = _instance(pid)
        text = control_request(instance, "GET", "/metrics?format=prometheus")
        typer.echo(text if isinstance(text, str) else json.dumps(text))
        return
    payload = _call(pid, "GET", "/metrics")
    _emit(payload, json.dumps(payload, indent=2))


@_guarded(app.command())
def score(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Score the running proxy from its metrics. 100 is a healthy run."""
    payload = _call(pid, "GET", "/metrics")
    if not isinstance(payload, dict):
        raise ConfigError("metrics response was not an object")
    result = resilience_score(payload)
    _emit(result, f"score {result['score']}")


@_guarded(app.command("replay-traffic"))
def replay_traffic(path: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Send the requests stored in a capture file."""
    sent = 0
    for row in load_capture(path):
        url = row.get("url")
        method = row.get("method")
        if not isinstance(url, str) or not isinstance(method, str):
            continue
        encoded = row.get("body")
        data = base64.b64decode(encoded) if isinstance(encoded, str) and encoded else None
        request = urllib.request.Request(url, data=data, method=method)
        headers = row.get("headers")
        if isinstance(headers, dict):
            for key, value in headers.items():
                if str(key).lower() in {"host", "content-length"}:
                    continue
                request.add_header(str(key), str(value))
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()
        sent += 1
    _emit({"sent": sent}, f"replayed {sent}")


@_guarded(app.command())
def logs(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Print recent proxy events."""
    payload = _call(pid, "GET", "/logs")
    _emit(payload, json.dumps(payload, indent=2))


@_guarded(app.command())
def dashboard(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Open the terminal dashboard."""
    DashboardApp(_instance(pid)).run()


@_guarded(profile_app.command("list"))
def profile_list() -> None:
    """List built-in and user profiles."""
    names = list_profiles()
    _emit(list(names), "\n".join(names))


@_guarded(profile_app.command("show"))
def profile_show(name: str = typer.Argument(...)) -> None:
    """Show one profile."""
    profile = get_profile(name)
    text = export_profile(name)
    _emit(profile.model_dump(), text)


@_guarded(profile_app.command("apply"))
def profile_apply(name: str = typer.Argument(...), pid: int | None = typer.Option(None, "--pid")) -> None:
    """Activate a profile on a running proxy."""
    get_profile(name)
    _emit(_call(pid, "POST", "/profile", {"name": name}), f"applied {name}")


@_guarded(profile_app.command("export"))
def profile_export(name: str = typer.Argument(...)) -> None:
    """Print a profile as YAML."""
    typer.echo(export_profile(name))


@_guarded(profile_app.command("import"))
def profile_import(file: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Copy a profile file into the user profile directory."""
    _save_profile_file(file)


@_guarded(profile_app.command("create"))
def profile_create(file: Path = typer.Option(..., "--file", exists=True, dir_okay=False)) -> None:
    """Create a user profile from a file. Built-in names are rejected."""
    _save_profile_file(file)


@_guarded(profile_app.command("edit"))
def profile_edit(name: str = typer.Argument(...), file: Path = typer.Option(..., "--file", exists=True, dir_okay=False)) -> None:
    """Replace a user profile. Built-in profiles stay unchanged."""
    if name in list_profiles() and name in _builtins():
        raise ConfigError(f"built-in profile {name!r} cannot be edited; import it under another name")
    _save_profile_file(file)


@_guarded(scenario_app.command("run"))
def scenario_run(file: Path = typer.Argument(..., exists=True, dir_okay=False), pid: int | None = typer.Option(None, "--pid")) -> None:
    """Start a scenario file."""
    _emit(_call(pid, "POST", "/scenario/run", {"path": str(file)}), f"scenario {file} started")


@_guarded(scenario_app.command("status"))
def scenario_status(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Show the running scenario."""
    payload = _call(pid, "GET", "/scenario")
    _emit(payload, json.dumps(payload, indent=2))


@_guarded(scenario_app.command("pause"))
def scenario_pause(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Pause the scenario clock. Faults from the current stage stay active."""
    _emit(_call(pid, "POST", "/scenario/pause", {}), "scenario paused")


@_guarded(scenario_app.command("resume"))
def scenario_resume(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Resume the scenario clock."""
    _emit(_call(pid, "POST", "/scenario/resume", {}), "scenario resumed")


@_guarded(scenario_app.command("stop"))
def scenario_stop(pid: int | None = typer.Option(None, "--pid")) -> None:
    """Cancel the running scenario."""
    _emit(_call(pid, "POST", "/scenario/stop", {}), "scenario stopped")


@_guarded(config_app.command("init"))
def config_init(path: Path = typer.Option(Path("chaos-proxy.yml"), "--path")) -> None:
    """Write an example configuration file."""
    if path.exists():
        raise ConfigError(f"{path} already exists")
    path.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    _emit({"path": str(path)}, f"wrote {path}")


@_guarded(config_app.command("validate"))
def config_validate(path: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Validate a configuration file without starting the proxy."""
    loaded = load_config(path)
    _emit({"valid": True, "upstream": loaded.upstream.url}, f"valid: {path}")


def _builtins() -> set[str]:
    from lupaxa.chaos_proxy.profiles import builtin_names

    return set(builtin_names())


def _save_profile_file(file: Path) -> None:
    from lupaxa.chaos_proxy.config import load_profile_document

    profile = load_profile_document(file)
    destination = save_profile(profile)
    _emit({"path": str(destination), "name": profile.name}, f"saved {destination}")


def _build_proxy(
    *,
    target: str | None,
    config: Path | None,
    profile: str | None,
    host: str | None,
    port: int | None,
    seed: int | None,
    mode: str | None = None,
    intercept: bool = False,
    http2: bool = False,
    http3: bool = False,
    allow: list[str] | None = None,
    record: Path | None = None,
    replay: Path | None = None,
    capture: Path | None = None,
) -> ChaosProxy:
    chosen_profile = profile if profile is not None else os.environ.get("CHAOS_PROXY_PROFILE")
    config_path = config
    if config_path is None and os.environ.get("CHAOS_PROXY_CONFIG"):
        config_path = Path(os.environ["CHAOS_PROXY_CONFIG"])
    if config_path is not None:
        proxy = ChaosProxy.from_file(str(config_path), env=dict(os.environ), profile=chosen_profile, upstream=target, seed=seed, host=host, port=port)
        _apply_runtime(proxy, mode=mode, intercept=intercept, http2=http2, http3=http3, allow=allow, record=record, replay=replay, capture=capture)
        _configure_logging(proxy.config.logging.level, proxy.config.logging.format)
        return proxy
    upstream = target or os.environ.get("CHAOS_PROXY_UPSTREAM")
    if upstream is None:
        raise ConfigError("start needs --target or --config")
    listen: dict[str, object] = {}
    if host is not None:
        listen["host"] = host
    elif os.environ.get("CHAOS_PROXY_HOST"):
        listen["host"] = os.environ["CHAOS_PROXY_HOST"]
    if port is not None:
        listen["port"] = port
    elif os.environ.get("CHAOS_PROXY_PORT"):
        listen["port"] = int(os.environ["CHAOS_PROXY_PORT"])
    overrides: dict[str, object] = {}
    if listen:
        overrides["listen"] = listen
    if seed is not None:
        overrides["seed"] = seed
    elif os.environ.get("CHAOS_PROXY_SEED"):
        overrides["seed"] = int(os.environ["CHAOS_PROXY_SEED"])
    proxy = ChaosProxy.from_upstream(upstream, **overrides)
    _apply_runtime(proxy, mode=mode, intercept=intercept, http2=http2, http3=http3, allow=allow, record=record, replay=replay, capture=capture)
    if chosen_profile is not None:
        proxy.apply_profile(chosen_profile)
        proxy.base_rules = list(proxy.rules)
    level = os.environ.get("CHAOS_PROXY_LOG_LEVEL", "info")
    _configure_logging(level, "text")
    return proxy


def _apply_runtime(proxy: ChaosProxy, *, mode: str | None, intercept: bool, http2: bool, http3: bool, allow: list[str] | None, record: Path | None, replay: Path | None, capture: Path | None) -> None:
    updates: dict[str, object] = {}
    if mode is not None:
        updates["mode"] = mode
    if intercept:
        updates["intercept"] = True
    if http2:
        updates["http2"] = True
    if http3:
        updates["http3"] = True
    if allow:
        updates["allow"] = list(allow)
    if record is not None:
        updates["record"] = str(record)
    if replay is not None:
        updates["replay"] = str(replay)
    if capture is not None:
        updates["capture"] = str(capture)
    if not updates:
        return
    proxy.config = ProxyConfig.model_validate(proxy.config.model_copy(update=updates).model_dump())


def _configure_logging(level: str, log_format: str) -> None:
    logger = logging.getLogger("lupaxa.chaos_proxy")
    logger.setLevel(level.upper())
    logger.propagate = False
    handler = logging.StreamHandler()
    handler.setFormatter(_JsonFormatter() if log_format == "json" else logging.Formatter("%(levelname)s %(message)s"))
    logger.handlers = [handler]


async def _serve(proxy: ChaosProxy) -> None:
    await proxy.start()
    state = {
        "pid": os.getpid(),
        "proxy": f"http://{proxy.config.listen.host}:{proxy.bound_port}",
        "control": f"http://{proxy.config.control.host}:{proxy.control_port}",
        "token": proxy.token,
        "upstream": proxy.config.upstream.url,
    }
    path = write_state(state)
    typer.echo(f"listening on http://{proxy.config.listen.host}:{proxy.bound_port} -> {proxy.config.upstream.url}")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop() -> None:
        stop.set()

    for signame in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signame, _request_stop)
        except NotImplementedError:
            signal.signal(signame, lambda *_args: _request_stop())
    try:
        await stop.wait()
    finally:
        await proxy.stop()
        remove_state(int(path.stem))


def _start_background() -> None:
    forwarded = [arg for arg in sys.argv[1:] if arg != "--background"]
    process = subprocess.Popen([sys.executable, "-m", "lupaxa.chaos_proxy", *forwarded], start_new_session=True)
    deadline = time.monotonic() + 10
    target = state_dir() / f"{process.pid}.json"
    while time.monotonic() < deadline:
        if target.is_file():
            payload = json.loads(target.read_text(encoding="utf-8"))
            _emit(payload, f"started pid {process.pid} on {payload.get('proxy')}")
            return
        if process.poll() is not None:
            raise ConfigError("background proxy exited before it started listening")
        time.sleep(0.05)
    process.terminate()
    raise ConfigError("timed out waiting for the background proxy")


def _instance_table(rows: list[dict[str, Any]]) -> str:
    table = Table(title="Proxies")
    table.add_column("PID")
    table.add_column("Listen")
    table.add_column("Upstream")
    for row in rows:
        table.add_row(str(row.get("pid", "")), str(row.get("proxy", "")), str(row.get("upstream", "")))
    return _render(table) if rows else "no running proxies"


def _status_table(payload: object) -> str:
    if not isinstance(payload, dict):
        return json.dumps(payload)
    table = Table(title="Chaos Proxy")
    table.add_column("Field")
    table.add_column("Value")
    for key in ("state", "faults_enabled", "upstream", "profile", "seed", "mode", "http2_port", "http3_port"):
        table.add_row(key, str(payload.get(key)))
    score = payload.get("score")
    if isinstance(score, dict):
        table.add_row("score", str(score.get("score")))
    listen = payload.get("listen")
    table.add_row("listen", json.dumps(listen))
    return _render(table)


def _render(table: Table) -> str:
    from rich.console import Console

    console = Console(record=True, width=100)
    console.print(table)
    return console.export_text()
