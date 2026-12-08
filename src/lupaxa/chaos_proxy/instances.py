"""Local state files for running proxy processes."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from lupaxa.chaos_proxy.config import ConfigError


def state_dir() -> Path:
    """Return the directory that holds one JSON file per live process."""
    override = os.environ.get("CHAOS_PROXY_STATE_DIR")
    path = Path(override) if override else Path.home() / ".local" / "state" / "chaos-proxy"
    path.mkdir(parents=True, exist_ok=True)
    return path


def write_state(payload: dict[str, object]) -> Path:
    """Atomically record one running proxy."""
    pid_value = payload["pid"]
    if isinstance(pid_value, bool) or not isinstance(pid_value, int):
        raise ConfigError("state file is missing an integer pid")
    pid = pid_value
    destination = state_dir() / f"{pid}.json"
    temporary = destination.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(payload), encoding="utf-8")
    temporary.replace(destination)
    return destination


def remove_state(pid: int) -> None:
    path = state_dir() / f"{pid}.json"
    path.unlink(missing_ok=True)


def list_instances() -> list[dict[str, Any]]:
    """Return state for processes that are still alive."""
    found: list[dict[str, Any]] = []
    for path in sorted(state_dir().glob("*.json")):
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(loaded, dict):
            continue
        pid = loaded.get("pid")
        if not isinstance(pid, int) or not _alive(pid):
            path.unlink(missing_ok=True)
            continue
        found.append(loaded)
    return found


def pick_instance(pid: int | None = None) -> dict[str, Any]:
    """Choose one live proxy. A pid is required when more than one is running."""
    instances = list_instances()
    if pid is not None:
        for instance in instances:
            if instance.get("pid") == pid:
                return instance
        raise ConfigError(f"no running proxy with pid {pid}")
    if len(instances) == 1:
        return instances[0]
    if not instances:
        raise ConfigError("no running proxy; start one with chaos-proxy start")
    raise ConfigError("more than one proxy is running; pass --pid")


def control_request(instance: dict[str, Any], method: str, path: str, payload: dict[str, object] | None = None) -> Any:
    """Call the authenticated control server."""
    base = str(instance["control"]).rstrip("/")
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(base + path, data=data, method=method, headers={"Authorization": f"Bearer {instance['token']}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read().decode()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise ConfigError(detail or str(exc.reason)) from exc
    except urllib.error.URLError as exc:
        raise ConfigError(f"control request failed: {exc.reason}") from exc
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def _alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True
