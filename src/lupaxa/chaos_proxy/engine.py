"""Rule matching and fault selection.

Probabilistic draws use the caller-supplied random generator, in priority order.
The same seed, rules, and request order reproduce the same selections. Timing does not.
"""

from __future__ import annotations

import fnmatch
import random
import re
import time
from dataclasses import dataclass, field

from lupaxa.chaos_proxy.config import FAULT_TYPES, FaultSpec, RuleSpec

TERMINAL = frozenset(
    {
        "disconnect",
        "timeout",
        "http-error",
        "outage",
        "response-replacement",
        "empty-response",
        "invalid-json",
        "stale-response",
    }
)


@dataclass
class RequestContext:
    """The parts of one exchange that rules can see."""

    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    body: bytes
    request_id: str
    status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: bytes = b""
    seen: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Effect:
    """A fault that passed its probability draw."""

    rule: str
    fault: str
    terminal: bool
    delay: float = 0.0
    disconnect: bool = False
    status: int | None = None
    body: bytes | None = None
    content_type: str | None = None
    remove_headers: tuple[str, ...] = ()
    set_headers: tuple[tuple[str, str], ...] = ()
    corrupt: bool = False
    truncate_bytes: int | None = None
    truncate_ratio: float | None = None
    throttle_bps: float | None = None
    empty: bool = False
    invalid_json: bool = False
    stale: bool = False


@dataclass
class CapturedResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class RuleEngine:
    """Evaluate rules for one proxy. Counters live here so resets are explicit."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.executions: dict[str, int] = {}
        self.seen: dict[str, int] = {}
        self.windows: dict[str, list[float]] = {}
        self.rate_windows: dict[str, list[float]] = {}
        self.stale: dict[str, CapturedResponse] = {}

    def reset(self) -> None:
        self.executions.clear()
        self.seen.clear()
        self.windows.clear()
        self.rate_windows.clear()
        self.stale.clear()

    def select(self, rules: list[RuleSpec], ctx: RequestContext, stage: str) -> list[Effect]:
        """Return the faults to apply at this stage, in evaluation order."""
        selected: list[Effect] = []
        for rule in _ordered(rules):
            if not rule.enabled:
                continue
            if not any(_stage_applies(fault, stage) for fault in rule.faults):
                continue
            if not self._matches(rule, ctx, stage):
                continue
            if self.rng.random() >= rule.probability:
                continue
            executed = self.executions.get(rule.name, 0)
            if rule.max_executions is not None and executed >= rule.max_executions:
                continue
            fired = False
            stop_faults = False
            for fault in rule.faults:
                if not _stage_applies(fault, stage):
                    continue
                if self.rng.random() >= fault.probability:
                    continue
                effect = self._effect(rule, fault, ctx)
                if effect is None:
                    continue
                selected.append(effect)
                fired = True
                if effect.terminal:
                    stop_faults = True
                    break
            if fired:
                self.executions[rule.name] = executed + 1
            if stop_faults or rule.stop:
                break
        return selected

    def remember(self, ctx: RequestContext) -> None:
        """Keep a bounded copy of the latest upstream response for stale faults."""
        if ctx.status is None:
            return
        if len(self.stale) >= 32 and ctx.path not in self.stale:
            oldest = next(iter(self.stale))
            self.stale.pop(oldest, None)
        body = ctx.response_body[:1_000_000]
        self.stale[ctx.path] = CapturedResponse(status=ctx.status, headers=dict(ctx.response_headers), body=body)

    def _matches(self, rule: RuleSpec, ctx: RequestContext, stage: str) -> bool:
        match = rule.match
        if stage == "request" and match.has_response_conditions():
            return False
        if not _static_match(match, ctx, stage):
            return False
        count = self._observe(rule, ctx, stage)
        if match.sequence is not None and count != match.sequence:
            return False
        if match.every is not None and (count == 0 or count % match.every != 0):
            return False
        if match.first is not None and (count == 0 or count > match.first):
            return False
        if match.frequency is not None:
            window = match.frequency.window_seconds()
            now = time.monotonic()
            recent = [stamp for stamp in self.windows.get(rule.name, []) if now - stamp <= window]
            recent.append(now)
            self.windows[rule.name] = recent[-1000:]
            if len(recent) < match.frequency.count:
                return False
        return True

    def _observe(self, rule: RuleSpec, ctx: RequestContext, stage: str) -> int:
        del stage
        if rule.name in ctx.seen:
            return ctx.seen[rule.name]
        count = self.seen.get(rule.name, 0) + 1
        self.seen[rule.name] = count
        ctx.seen[rule.name] = count
        return count

    def _effect(self, rule: RuleSpec, fault: FaultSpec, ctx: RequestContext) -> Effect | None:
        name = fault.type
        if name in {"latency", "jitter"}:
            low, high = fault.delay_bounds()
            delay = low if low == high else self.rng.uniform(low, high)
            return Effect(rule=rule.name, fault=name, terminal=False, delay=delay)
        if name == "timeout":
            low, high = fault.delay_bounds()
            delay = low if low == high else self.rng.uniform(low, high)
            return Effect(rule=rule.name, fault=name, terminal=True, delay=delay, status=504, body=b"upstream timeout")
        if name == "disconnect":
            return Effect(rule=rule.name, fault=name, terminal=True, disconnect=True)
        if name == "http-error":
            body = (fault.body or "injected http error").encode()
            return Effect(rule=rule.name, fault=name, terminal=True, status=fault.status or 500, body=body, content_type=fault.content_type or "text/plain")
        if name == "outage":
            body = (fault.body or "outage").encode()
            return Effect(rule=rule.name, fault=name, terminal=True, status=fault.status or 503, body=body, content_type="text/plain")
        if name == "corruption":
            return Effect(rule=rule.name, fault=name, terminal=False, corrupt=True)
        if name == "truncation":
            return Effect(rule=rule.name, fault=name, terminal=False, truncate_bytes=fault.byte_count, truncate_ratio=fault.ratio if fault.ratio is not None else 0.5)
        if name == "throttling":
            return Effect(rule=rule.name, fault=name, terminal=False, throttle_bps=self._rate(fault))
        if name == "rate-limiting":
            if not self._limited(rule.name, fault):
                return None
            body = (fault.body or "rate limit exceeded").encode()
            return Effect(rule=rule.name, fault=name, terminal=True, status=429, body=body, content_type="text/plain")
        if name == "header-removal":
            return Effect(rule=rule.name, fault=name, terminal=False, remove_headers=tuple(fault.remove))
        if name == "header-modification":
            return Effect(rule=rule.name, fault=name, terminal=False, set_headers=tuple(fault.set_headers.items()))
        if name == "empty-response":
            return Effect(rule=rule.name, fault=name, terminal=True, empty=True, status=fault.status or 200, content_type=fault.content_type)
        if name == "invalid-json":
            return Effect(rule=rule.name, fault=name, terminal=True, invalid_json=True, status=fault.status or 200, body=b'{"broken"', content_type="application/json")
        if name == "stale-response":
            if ctx.path not in self.stale:
                return None
            return Effect(rule=rule.name, fault=name, terminal=True, stale=True)
        if name == "response-replacement":
            body = (fault.body or "").encode()
            return Effect(rule=rule.name, fault=name, terminal=True, status=fault.status or 200, body=body, content_type=fault.content_type or "text/plain")
        raise RuntimeError(f"unhandled fault type {name}")

    def _limited(self, rule_name: str, fault: FaultSpec) -> bool:
        window = _window(fault)
        now = time.monotonic()
        recent = [stamp for stamp in self.rate_windows.get(rule_name, []) if now - stamp <= window]
        recent.append(now)
        self.rate_windows[rule_name] = recent[-1000:]
        limit = fault.limit or 1
        return len(recent) > limit

    def _rate(self, fault: FaultSpec) -> float:
        from lupaxa.chaos_proxy.config import parse_rate

        return parse_rate(fault.rate)

    def corrupt(self, payload: bytes) -> bytes:
        if not payload:
            return b"X"
        buffer = bytearray(payload)
        index = self.rng.randrange(len(buffer))
        buffer[index] ^= 0xFF
        return bytes(buffer)


def _ordered(rules: list[RuleSpec]) -> list[RuleSpec]:
    return [rule for _, rule in sorted(enumerate(rules), key=lambda item: (-item[1].priority, item[0]))]


def _stage_applies(fault: FaultSpec, stage: str) -> bool:
    selected = fault.resolved_stage()
    return selected == "both" or selected == stage


def _request_conditions(match: object) -> bool:
    from lupaxa.chaos_proxy.config import MatchSpec

    if not isinstance(match, MatchSpec):
        return False
    fields = (match.method, match.path, match.regex, match.query, match.headers, match.every, match.first, match.sequence, match.frequency)
    return any(value is not None and value != {} and value != [] for value in fields)


def _static_match(match: object, ctx: RequestContext, stage: str) -> bool:
    from lupaxa.chaos_proxy.config import MatchSpec

    if not isinstance(match, MatchSpec):
        return False
    if match.method is not None and ctx.method.upper() != match.method.upper():
        return False
    if match.path is not None and not fnmatch.fnmatch(ctx.path, match.path):
        return False
    if match.regex is not None and re.search(match.regex, ctx.path) is None:
        return False
    for key, expected in match.query.items():
        if ctx.query.get(key) != expected:
            return False
    if not _headers_match(match.headers, ctx.headers):
        return False
    if stage == "response":
        if match.status and ctx.status not in match.status:
            return False
        if match.content_type is not None:
            content = _header(ctx.response_headers, "content-type") or ""
            if match.content_type.lower() not in content.lower():
                return False
        if match.response_headers and not _headers_match(match.response_headers, ctx.response_headers):
            return False
    elif match.has_response_conditions() and not _request_conditions(match):
        return False
    return True


def _headers_match(expected: dict[str, str], actual: dict[str, str]) -> bool:
    folded = {key.lower(): value for key, value in actual.items()}
    return all(folded.get(key.lower()) == value for key, value in expected.items())


def _header(headers: dict[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def _window(fault: FaultSpec) -> float:
    from lupaxa.chaos_proxy.config import parse_duration

    if fault.window is None:
        return 1.0
    return parse_duration(fault.window, field="window")


def known_faults() -> frozenset[str]:
    return FAULT_TYPES
