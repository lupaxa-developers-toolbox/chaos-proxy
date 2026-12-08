"""Time-based failure sequences."""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING

from lupaxa.chaos_proxy.config import ConfigError, RuleSpec, ScenarioSpec, StageSpec

if TYPE_CHECKING:
    from lupaxa.chaos_proxy.proxy import ChaosProxy


class ScenarioEngine:
    """Advance stages on a timer. Pausing freezes the remaining time."""

    def __init__(self, proxy: ChaosProxy) -> None:
        self.proxy = proxy
        self.scenario: ScenarioSpec | None = None
        self.stage_index = 0
        self.cycle = 0
        self.state = "idle"
        self._task: asyncio.Task[None] | None = None
        self._pause = asyncio.Event()
        self._pause.set()
        self._advance = asyncio.Event()
        self._stop = asyncio.Event()

    def status(self) -> dict[str, object] | None:
        if self.scenario is None:
            return None
        stage = self.scenario.stages[self.stage_index] if self.scenario.stages else None
        stage_name = None if stage is None else stage.name
        return {"name": self.scenario.name, "state": self.state, "stage": stage_name, "stage_index": self.stage_index, "cycle": self.cycle, "stages": len(self.scenario.stages)}

    def start(self, scenario: ScenarioSpec) -> None:
        if self._task is not None and not self._task.done():
            raise ConfigError("a scenario is already running")
        self.scenario = scenario
        self.stage_index = 0
        self.cycle = 0
        self.state = "running"
        self._stop.clear()
        self._advance.clear()
        self._pause.set()
        self._task = asyncio.create_task(self._loop(scenario), name="chaos-proxy-scenario")

    async def pause(self) -> None:
        if self.state != "running":
            raise ConfigError("no scenario is running")
        self.state = "paused"
        self._pause.clear()

    async def resume(self) -> None:
        if self.state != "paused":
            raise ConfigError("the scenario is not paused")
        self.state = "running"
        self._pause.set()

    async def stop(self) -> None:
        self._stop.set()
        self._pause.set()
        self._advance.set()
        if self._task is not None:
            await self._task
        self.state = "cancelled"

    def advance(self) -> None:
        if self.state not in {"running", "paused"}:
            raise ConfigError("no scenario is running")
        self._pause.set()
        self._advance.set()

    async def _loop(self, scenario: ScenarioSpec) -> None:
        repeats = scenario.repeat_count()
        try:
            while repeats is None or self.cycle < repeats:
                for index, stage in enumerate(scenario.stages):
                    self.stage_index = index
                    self._activate(stage)
                    self.proxy.record("scenario", f"stage {stage.name}", stage=stage.name)
                    outcome = await self._wait(stage.duration_seconds())
                    if outcome == "stop":
                        self.state = "cancelled"
                        return
                self.cycle += 1
            self.state = "complete"
            if scenario.on_complete == "disable-faults":
                self.proxy.faults_enabled = False
                self.proxy.restore_rules()
            self.proxy.record("scenario", f"scenario {scenario.name} complete")
        except asyncio.CancelledError:
            self.state = "cancelled"
            raise

    def _activate(self, stage: StageSpec) -> None:
        if stage.profile is not None:
            self.proxy.apply_profile(stage.profile)
            return
        rules = list(stage.rules)
        if stage.faults:
            rules.append(RuleSpec(name=f"{stage.name}-faults", faults=list(stage.faults)))
        self.proxy.replace_rules(rules, profile=None)

    async def _wait(self, seconds: float) -> str:
        remaining = seconds
        while remaining > 0:
            if self._stop.is_set():
                return "stop"
            if self._advance.is_set():
                self._advance.clear()
                return "advance"
            if not self._pause.is_set():
                await self._pause.wait()
                continue
            step = min(0.05, remaining)
            started = asyncio.get_running_loop().time()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake(), timeout=step)
            remaining -= asyncio.get_running_loop().time() - started
        return "done"

    async def _wake(self) -> None:
        advance = asyncio.create_task(self._advance.wait())
        stop = asyncio.create_task(self._stop.wait())
        pause = asyncio.create_task(self._wait_until_paused())
        try:
            await asyncio.wait({advance, stop, pause}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (advance, stop, pause):
                task.cancel()

    async def _wait_until_paused(self) -> None:
        while self._pause.is_set():
            await asyncio.sleep(0.05)
