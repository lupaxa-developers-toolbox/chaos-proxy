"""Decision recording, traffic capture, and the resilience score."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from lupaxa.chaos_proxy.config import ConfigError
from lupaxa.chaos_proxy.engine import Effect, RequestContext
from lupaxa.chaos_proxy.redact import redact_headers


class DecisionLog:
    """Append-only record of fault decisions, in the order they were made."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch()

    def append(self, ctx: RequestContext, stage: str, effects: list[Effect]) -> None:
        line = {"stage": stage, "method": ctx.method, "path": ctx.path, "effects": [_effect_to_json(effect) for effect in effects]}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(line) + "\n")


class ReplayLog:
    """Play recorded decisions back in order."""

    def __init__(self, path: str | Path) -> None:
        source = Path(path)
        if not source.is_file():
            raise ConfigError(f"replay file does not exist: {source}")
        self._items = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]

    def next_effects(self, ctx: RequestContext, stage: str) -> list[Effect]:
        if not self._items:
            raise ConfigError("replay file has no decisions left")
        item = self._items.pop(0)
        if item.get("stage") != stage or item.get("method") != ctx.method or item.get("path") != ctx.path:
            raise ConfigError(f"replay expected {item.get('method')} {item.get('path')} at {item.get('stage')}")
        effects = item.get("effects", [])
        if not isinstance(effects, list):
            raise ConfigError("replay effects must be a list")
        return [_effect_from_json(raw) for raw in effects if isinstance(raw, dict)]


class CaptureLog:
    """JSONL capture of requests the proxy forwarded. Secrets are redacted unless asked for."""

    def __init__(self, path: str | Path, *, bodies: bool, secrets: bool) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.bodies = bodies
        self.secrets = secrets

    def append(self, *, method: str, url: str, headers: dict[str, str], body: bytes, status: int, response_headers: dict[str, str], response_body: bytes) -> None:
        stored_headers = dict(headers) if self.secrets else redact_headers(headers)
        stored_response = dict(response_headers) if self.secrets else redact_headers(response_headers)
        record = {
            "method": method,
            "url": url,
            "headers": stored_headers,
            "body": base64.b64encode(body).decode() if self.bodies else "",
            "status": status,
            "response_headers": stored_response,
            "response_body": base64.b64encode(response_body).decode() if self.bodies else "",
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")


def load_capture(path: str | Path) -> list[dict[str, object]]:
    """Read a capture file."""
    source = Path(path)
    if not source.is_file():
        raise ConfigError(f"capture file does not exist: {source}")
    rows: list[dict[str, object]] = []
    for line in source.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        loaded = json.loads(line)
        if isinstance(loaded, dict):
            rows.append(loaded)
    return rows


def resilience_score(snapshot: dict[str, object]) -> dict[str, object]:
    """Score the observed traffic from 0 to 100.

    Half of the score is how many requests received a response. Thirty percent
    is the share of forwarded attempts that did not fail at the upstream.
    Twenty percent is how close the 95th percentile latency stays to one second.
    """
    total = _number(snapshot.get("total_requests"))
    statuses = snapshot.get("statuses")
    answered = 0.0
    if isinstance(statuses, dict):
        answered = float(sum(int(value) for value in statuses.values() if isinstance(value, int)))
    availability = 1.0 if total == 0 else answered / total
    forwarded = _number(snapshot.get("forwarded"))
    upstream_failures = _number(snapshot.get("upstream_failures"))
    attempts = forwarded + upstream_failures
    upstream_health = 1.0 if attempts == 0 else 1.0 - (upstream_failures / attempts)
    p95 = snapshot.get("p95_response_time")
    latency = _latency_score(float(p95) if isinstance(p95, (int, float)) else 0.0)
    score = round(100 * (0.5 * availability + 0.3 * upstream_health + 0.2 * latency))
    return {"score": score, "availability": round(availability, 3), "upstream_health": round(upstream_health, 3), "latency": round(latency, 3)}


def _latency_score(p95: float) -> float:
    if p95 <= 1:
        return 1.0
    return max(0.0, 1.0 - ((p95 - 1.0) / 4.0))


def _number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value)


def _effect_to_json(effect: Effect) -> dict[str, object]:
    body = None if effect.body is None else base64.b64encode(effect.body).decode()
    return {
        "rule": effect.rule,
        "fault": effect.fault,
        "terminal": effect.terminal,
        "delay": effect.delay,
        "disconnect": effect.disconnect,
        "status": effect.status,
        "body": body,
        "content_type": effect.content_type,
        "remove_headers": list(effect.remove_headers),
        "set_headers": [list(item) for item in effect.set_headers],
        "corrupt": effect.corrupt,
        "truncate_bytes": effect.truncate_bytes,
        "truncate_ratio": effect.truncate_ratio,
        "throttle_bps": effect.throttle_bps,
        "empty": effect.empty,
        "invalid_json": effect.invalid_json,
        "stale": effect.stale,
    }


def _effect_from_json(raw: dict[str, object]) -> Effect:
    encoded = raw.get("body")
    body = None if not isinstance(encoded, str) else base64.b64decode(encoded)
    removed = raw.get("remove_headers")
    pairs = raw.get("set_headers")
    remove_headers = tuple(str(item) for item in removed) if isinstance(removed, list) else ()
    set_headers = tuple((str(item[0]), str(item[1])) for item in pairs if isinstance(item, list) and len(item) == 2) if isinstance(pairs, list) else ()
    status = raw.get("status")
    truncate_bytes = raw.get("truncate_bytes")
    truncate_ratio = raw.get("truncate_ratio")
    delay = raw.get("delay")
    throttle = raw.get("throttle_bps")
    return Effect(
        rule=str(raw.get("rule", "")),
        fault=str(raw.get("fault", "")),
        terminal=bool(raw.get("terminal")),
        delay=float(delay) if isinstance(delay, (int, float)) else 0.0,
        disconnect=bool(raw.get("disconnect")),
        status=int(status) if isinstance(status, int) and not isinstance(status, bool) else None,
        body=body,
        content_type=str(raw["content_type"]) if isinstance(raw.get("content_type"), str) else None,
        remove_headers=remove_headers,
        set_headers=set_headers,
        corrupt=bool(raw.get("corrupt")),
        truncate_bytes=int(truncate_bytes) if isinstance(truncate_bytes, int) and not isinstance(truncate_bytes, bool) else None,
        truncate_ratio=float(truncate_ratio) if isinstance(truncate_ratio, (int, float)) and not isinstance(truncate_ratio, bool) else None,
        throttle_bps=float(throttle) if isinstance(throttle, (int, float)) else None,
        empty=bool(raw.get("empty")),
        invalid_json=bool(raw.get("invalid_json")),
        stale=bool(raw.get("stale")),
    )
