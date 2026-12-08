"""In-process traffic and fault counters."""

from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Metrics:
    """Bounded counters for one running proxy."""

    enabled: bool = True
    started_at: float = field(default_factory=time.monotonic)
    total: int = 0
    forwarded: int = 0
    upstream_failures: int = 0
    injected: int = 0
    active: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    faults_by_type: dict[str, int] = field(default_factory=dict)
    faults_by_rule: dict[str, int] = field(default_factory=dict)
    statuses: dict[str, int] = field(default_factory=dict)
    _durations: list[float] = field(default_factory=list)
    _timestamps: list[float] = field(default_factory=list)

    def reset(self) -> None:
        self.total = 0
        self.forwarded = 0
        self.upstream_failures = 0
        self.injected = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.faults_by_type.clear()
        self.faults_by_rule.clear()
        self.statuses.clear()
        self._durations.clear()
        self._timestamps.clear()
        self.started_at = time.monotonic()

    def note_fault(self, fault: str, rule: str) -> None:
        if not self.enabled:
            return
        self.faults_by_type[fault] = self.faults_by_type.get(fault, 0) + 1
        self.faults_by_rule[rule] = self.faults_by_rule.get(rule, 0) + 1

    def note_status(self, status: int) -> None:
        if not self.enabled:
            return
        key = str(status)
        self.statuses[key] = self.statuses.get(key, 0) + 1

    def note_duration(self, seconds: float) -> None:
        if not self.enabled:
            return
        now = time.monotonic()
        self._durations.append(seconds)
        self._timestamps.append(now)
        if len(self._durations) > 1024:
            self._durations = self._durations[-1024:]
            self._timestamps = self._timestamps[-1024:]

    def snapshot(self, *, scenario: dict[str, object] | None = None) -> dict[str, object]:
        durations = list(self._durations)
        now = time.monotonic()
        recent = [stamp for stamp in self._timestamps if now - stamp <= 1.0]
        return {
            "total_requests": self.total,
            "forwarded": self.forwarded,
            "upstream_failures": self.upstream_failures,
            "injected_failures": self.injected,
            "faults_by_type": dict(self.faults_by_type),
            "faults_by_rule": dict(self.faults_by_rule),
            "statuses": dict(self.statuses),
            "active_connections": self.active,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "request_rate": float(len(recent)),
            "average_response_time": _average(durations),
            "min_response_time": min(durations) if durations else None,
            "max_response_time": max(durations) if durations else None,
            "p50_response_time": _percentile(durations, 50),
            "p95_response_time": _percentile(durations, 95),
            "p99_response_time": _percentile(durations, 99),
            "uptime": now - self.started_at,
            "scenario": scenario,
        }


def prometheus_text(snapshot: dict[str, object]) -> str:
    """Render the snapshot as Prometheus exposition text."""
    lines: list[str] = []

    def gauge(name: str, value: object, help_text: str) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name} {value}")

    gauge("chaos_proxy_requests", snapshot.get("total_requests"), "Total requests received")
    gauge("chaos_proxy_forwarded", snapshot.get("forwarded"), "Requests forwarded without an injected fault")
    gauge("chaos_proxy_upstream_failures", snapshot.get("upstream_failures"), "Genuine upstream failures")
    gauge("chaos_proxy_injected", snapshot.get("injected_failures"), "Requests with an injected fault")
    gauge("chaos_proxy_active", snapshot.get("active_connections"), "Active connections")
    gauge("chaos_proxy_bytes_in", snapshot.get("bytes_in"), "Request bytes received")
    gauge("chaos_proxy_bytes_out", snapshot.get("bytes_out"), "Response bytes sent")
    gauge("chaos_proxy_request_rate", snapshot.get("request_rate"), "Requests in the last second")
    gauge("chaos_proxy_uptime_seconds", snapshot.get("uptime"), "Seconds since the proxy started")
    return "\n".join(lines) + "\n"


def _average(values: list[float]) -> float | None:
    if not values:
        return None
    return sum(values) / len(values)


def _percentile(values: list[float], percent: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((percent / 100) * (len(ordered) - 1)))))
    return ordered[index]
