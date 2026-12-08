"""Terminal status display."""

from __future__ import annotations

import asyncio
from typing import Any

from textual.app import App, ComposeResult
from textual.widgets import Footer, Header, Static

from lupaxa.chaos_proxy.instances import control_request


def render_status(status: dict[str, Any]) -> str:
    """Format a status payload as plain text. Tests use this instead of a TTY."""
    metrics_value = status.get("metrics")
    scenario_value = status.get("scenario")
    rules_value = status.get("rules")
    metrics: dict[str, Any] = metrics_value if isinstance(metrics_value, dict) else {}
    scenario: dict[str, Any] | None = scenario_value if isinstance(scenario_value, dict) else None
    rules: list[Any] = rules_value if isinstance(rules_value, list) else []
    lines = [
        f"state: {status.get('state', 'unknown')}",
        f"upstream: {status.get('upstream', '')}",
        f"profile: {status.get('profile') or '-'}",
        f"faults: {'on' if status.get('faults_enabled') else 'off'}",
        f"requests: {metrics.get('total_requests', 0)}  rate: {metrics.get('request_rate', 0)}/s",
        f"forwarded: {metrics.get('forwarded', 0)}  upstream failures: {metrics.get('upstream_failures', 0)}  injected: {metrics.get('injected_failures', 0)}",
        f"latency avg/min/max: {metrics.get('average_response_time')} / {metrics.get('min_response_time')} / {metrics.get('max_response_time')}",
        "rules:",
    ]
    if not rules:
        lines.append("  (none)")
    for rule in rules:
        if isinstance(rule, dict):
            lines.append(f"  {rule.get('name')}  enabled={rule.get('enabled')}  executions={rule.get('executions', 0)}")
    if scenario is None:
        lines.append("scenario: -")
    else:
        lines.append(f"scenario: {scenario.get('name')}  stage: {scenario.get('stage')}  state: {scenario.get('state')}")
    return "\n".join(lines)


class DashboardApp(App[None]):
    """Poll the control server and show the latest status."""

    BINDINGS = [("q", "quit", "Quit"), ("p", "pause_faults", "Pause"), ("r", "resume_faults", "Resume"), ("n", "advance_stage", "Advance")]

    def __init__(self, instance: dict[str, Any]) -> None:
        super().__init__()
        self.instance = instance
        self.panel = Static(id="status")

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield self.panel
        yield Footer()

    def on_mount(self) -> None:
        self.set_interval(0.5, self.refresh_status)

    async def refresh_status(self) -> None:
        try:
            payload = await asyncio.to_thread(control_request, self.instance, "GET", "/status", None)
        except Exception as exc:
            self.panel.update(f"control request failed: {exc}")
            return
        if isinstance(payload, dict):
            self.panel.update(render_status(payload))

    def action_pause_faults(self) -> None:
        self._post("/pause")

    def action_resume_faults(self) -> None:
        self._post("/resume")

    def action_advance_stage(self) -> None:
        self._post("/scenario/advance")

    def _post(self, path: str) -> None:
        try:
            control_request(self.instance, "POST", path, {})
        except Exception as exc:
            self.panel.update(f"control request failed: {exc}")
