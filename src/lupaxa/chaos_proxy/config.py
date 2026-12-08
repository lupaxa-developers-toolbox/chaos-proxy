"""Configuration models, duration parsing, and file loading."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

FAULT_TYPES = frozenset(
    {
        "latency",
        "jitter",
        "timeout",
        "disconnect",
        "http-error",
        "corruption",
        "truncation",
        "throttling",
        "rate-limiting",
        "header-removal",
        "header-modification",
        "empty-response",
        "invalid-json",
        "stale-response",
        "outage",
        "response-replacement",
    }
)

DEFAULT_STAGE = {
    "latency": "request",
    "jitter": "request",
    "timeout": "request",
    "disconnect": "request",
    "http-error": "request",
    "outage": "request",
    "rate-limiting": "request",
    "corruption": "response",
    "truncation": "response",
    "throttling": "response",
    "header-removal": "response",
    "header-modification": "response",
    "empty-response": "response",
    "invalid-json": "response",
    "stale-response": "response",
    "response-replacement": "response",
}

_DURATION = re.compile(r"^(?P<value>\d+(?:\.\d+)?)(?P<unit>ms|s|m)?$")
_RATE = re.compile(r"^(?P<value>\d+(?:\.\d+)?)(?P<unit>kbps|mbps|bps|kb/s|mb/s|b/s)?$")


class ConfigError(Exception):
    """The configuration file or runtime settings are invalid.

    This does not extend ValueError. Pydantic wraps ValueError from a validator
    and hides the message we want callers to catch.
    """


def parse_duration(value: object, *, field: str = "duration") -> float:
    """Return seconds. Numbers are seconds. Strings accept ms, s, and m."""
    if isinstance(value, bool) or value is None:
        raise ConfigError(f"{field} must be a number of seconds or a string like 30s")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ConfigError(f"{field} must be >= 0")
        return float(value)
    if not isinstance(value, str):
        raise ConfigError(f"{field} must be a number or string")
    match = _DURATION.fullmatch(value.strip().lower())
    if match is None:
        raise ConfigError(f"invalid {field}: {value}")
    amount = float(match.group("value"))
    unit = match.group("unit") or "s"
    scale = {"ms": 0.001, "s": 1.0, "m": 60.0}[unit]
    return amount * scale


def parse_rate(value: object) -> float:
    """Return bytes per second."""
    if isinstance(value, bool) or value is None:
        raise ConfigError("rate must be bytes per second or a string like 10kbps")
    if isinstance(value, (int, float)):
        if value <= 0:
            raise ConfigError("rate must be > 0")
        return float(value)
    if not isinstance(value, str):
        raise ConfigError("rate must be a number or string")
    match = _RATE.fullmatch(value.strip().lower())
    if match is None:
        raise ConfigError(f"invalid rate: {value}")
    amount = float(match.group("value"))
    unit = match.group("unit") or "b/s"
    if amount <= 0:
        raise ConfigError("rate must be > 0")
    scale = {"b/s": 1.0, "kb/s": 1000.0, "mb/s": 1_000_000.0, "bps": 1.0 / 8.0, "kbps": 1000.0 / 8.0, "mbps": 1_000_000.0 / 8.0}
    return amount * scale[unit]


def _snake(value: object) -> object:
    if isinstance(value, dict):
        return {str(key).replace("-", "_"): _snake(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_snake(item) for item in value]
    return value


class FrequencySpec(BaseModel):
    """Match when recent matching requests reach a count."""

    model_config = ConfigDict(extra="forbid")

    count: int
    per: str | float | int

    @field_validator("count")
    @classmethod
    def _count(cls, value: int) -> int:
        if value < 1:
            raise ConfigError("frequency count must be >= 1")
        return value

    def window_seconds(self) -> float:
        seconds = parse_duration(self.per, field="frequency.per")
        if seconds <= 0:
            raise ConfigError("frequency.per must be > 0")
        return seconds


class MatchSpec(BaseModel):
    """Conditions for one rule. Response fields are checked after the upstream replies."""

    model_config = ConfigDict(extra="forbid")

    method: str | None = None
    path: str | None = None
    regex: str | None = None
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    status: list[int] = Field(default_factory=list)
    content_type: str | None = None
    every: int | None = None
    first: int | None = None
    sequence: int | None = None
    frequency: FrequencySpec | None = None

    @field_validator("status")
    @classmethod
    def _status(cls, value: list[int]) -> list[int]:
        for code in value:
            if isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599:
                raise ConfigError(f"status code must be an integer from 100 to 599, got {code!r}")
        return value

    @field_validator("every", "first", "sequence")
    @classmethod
    def _positive(cls, value: int | None) -> int | None:
        if value is not None and value < 1:
            raise ConfigError("every, first, and sequence must be >= 1")
        return value

    @model_validator(mode="after")
    def _regex(self) -> MatchSpec:
        if self.regex is not None:
            try:
                re.compile(self.regex)
            except re.error as exc:
                raise ConfigError(f"invalid path regular expression: {exc}") from exc
        return self

    def has_response_conditions(self) -> bool:
        return bool(self.response_headers or self.status or self.content_type)


class FaultSpec(BaseModel):
    """One configured fault. Unused parameters stay unset."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    type: str
    probability: float = 1.0
    stage: Literal["request", "response", "both"] | None = None
    minimum: str | float | int | None = Field(default=None, alias="min")
    maximum: str | float | int | None = Field(default=None, alias="max")
    duration: str | float | int | None = None
    status: int | None = None
    body: str | None = None
    content_type: str | None = None
    byte_count: int | None = Field(default=None, alias="bytes")
    ratio: float | None = None
    rate: str | float | int | None = None
    limit: int | None = None
    window: str | float | int | None = None
    remove: list[str] = Field(default_factory=list)
    set_headers: dict[str, str] = Field(default_factory=dict, alias="set")

    @field_validator("probability")
    @classmethod
    def _probability(cls, value: float) -> float:
        if not 0.0 <= float(value) <= 1.0:
            raise ConfigError("probability must be between 0 and 1")
        return float(value)

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in FAULT_TYPES:
            known = ", ".join(sorted(FAULT_TYPES))
            raise ConfigError(f"unsupported fault type {value!r}; expected one of {known}")
        return value

    @model_validator(mode="after")
    def _params(self) -> FaultSpec:
        if self.status is not None and (isinstance(self.status, bool) or not 100 <= self.status <= 599):
            raise ConfigError("HTTP status must be an integer from 100 to 599")
        if self.ratio is not None and not 0.0 <= self.ratio <= 1.0:
            raise ConfigError("truncation ratio must be between 0 and 1")
        if self.byte_count is not None and self.byte_count < 0:
            raise ConfigError("truncation bytes must be >= 0")
        if self.limit is not None and self.limit < 1:
            raise ConfigError("rate limit must be >= 1")
        if self.type in {"latency", "jitter"} and self.duration is None and self.minimum is None and self.maximum is None:
            raise ConfigError(f"{self.type} requires duration, min, or max")
        if self.type == "timeout" and self.duration is None:
            self.duration = "30s"
        if self.type == "throttling" and self.rate is None:
            raise ConfigError("throttling requires rate")
        if self.type == "rate-limiting" and self.limit is None:
            raise ConfigError("rate-limiting requires limit")
        if self.type == "header-removal" and not self.remove:
            raise ConfigError("header-removal requires remove")
        if self.type == "header-modification" and not self.set_headers:
            raise ConfigError("header-modification requires set")
        if self.type == "http-error" and self.status is None:
            self.status = 500
        if self.type == "outage" and self.status is None:
            self.status = 503
        if self.type == "response-replacement" and self.body is None and self.status is None:
            raise ConfigError("response-replacement requires body or status")
        return self

    def resolved_stage(self) -> str:
        return self.stage or DEFAULT_STAGE[self.type]

    def delay_seconds(self) -> float:
        if self.duration is not None and self.minimum is None and self.maximum is None:
            return parse_duration(self.duration)
        low = parse_duration(self.minimum, field="min") if self.minimum is not None else 0.0
        high = parse_duration(self.maximum, field="max") if self.maximum is not None else low
        if high < low:
            raise ConfigError("max duration must be >= min duration")
        return low if low == high else -1.0

    def delay_bounds(self) -> tuple[float, float]:
        if self.duration is not None and self.minimum is None and self.maximum is None:
            seconds = parse_duration(self.duration)
            return seconds, seconds
        low = parse_duration(self.minimum, field="min") if self.minimum is not None else 0.0
        high = parse_duration(self.maximum, field="max") if self.maximum is not None else low
        if high < low:
            raise ConfigError("max duration must be >= min duration")
        return low, high


class RuleSpec(BaseModel):
    """A named match plus the faults to apply when it is selected."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    priority: int = 0
    enabled: bool = True
    probability: float = 1.0
    max_executions: int | None = None
    stop: bool = False
    match: MatchSpec = Field(default_factory=MatchSpec)
    faults: list[FaultSpec] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not value.strip():
            raise ConfigError("rule name must not be empty")
        return value

    @field_validator("probability")
    @classmethod
    def _probability(cls, value: float) -> float:
        if not 0.0 <= float(value) <= 1.0:
            raise ConfigError("rule probability must be between 0 and 1")
        return float(value)

    @field_validator("max_executions")
    @classmethod
    def _max(cls, value: int | None) -> int | None:
        if value is not None and value < 1:
            raise ConfigError("max_executions must be >= 1")
        return value


class ListenSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = 8080

    @field_validator("port")
    @classmethod
    def _port(cls, value: int) -> int:
        if isinstance(value, bool) or not 0 <= value <= 65535:
            raise ConfigError("listen port must be from 0 to 65535")
        return value

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        if not value.strip():
            raise ConfigError("listen host must not be empty")
        return value


class UpstreamSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    url: str
    timeout: str | float | int = "30s"
    verify_tls: bool = Field(default=True, alias="verify_tls")

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://", "tcp://", "udp://")):
            raise ConfigError("upstream url must start with http://, https://, tcp://, or udp://")
        return value.rstrip("/")

    def timeout_seconds(self) -> float:
        seconds = parse_duration(self.timeout, field="timeout")
        if seconds <= 0:
            raise ConfigError("upstream timeout must be > 0")
        return seconds


class LoggingSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: str = "info"
    format: Literal["text", "json"] = "text"
    bodies: bool = False

    @field_validator("level")
    @classmethod
    def _level(cls, value: str) -> str:
        if value.lower() not in {"debug", "info", "warning", "error", "critical"}:
            raise ConfigError("logging level must be debug, info, warning, error, or critical")
        return value.lower()


class MetricsSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True


class LimitsSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    max_connections: int = Field(default=100, alias="max_connections")
    max_body_bytes: int = Field(default=10_000_000, alias="max_body_bytes")

    @field_validator("max_connections", "max_body_bytes")
    @classmethod
    def _positive(cls, value: int) -> int:
        if isinstance(value, bool) or value < 1:
            raise ConfigError("limits must be >= 1")
        return value


class ControlSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = 0

    @field_validator("port")
    @classmethod
    def _port(cls, value: int) -> int:
        if isinstance(value, bool) or not 0 <= value <= 65535:
            raise ConfigError("control port must be from 0 to 65535")
        return value


class StageSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    duration: str | float | int
    description: str = ""
    profile: str | None = None
    faults: list[FaultSpec] = Field(default_factory=list)
    rules: list[RuleSpec] = Field(default_factory=list)

    def duration_seconds(self) -> float:
        return parse_duration(self.duration, field="stage duration")


class ScenarioSpec(BaseModel):
    """A sequence of timed stages."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    name: str
    repeat: int | str = 1
    on_complete: Literal["disable-faults", "keep"] = Field(default="keep", alias="on_complete")
    description: str = ""
    stages: list[StageSpec]

    @field_validator("stages")
    @classmethod
    def _stages(cls, value: list[StageSpec]) -> list[StageSpec]:
        if not value:
            raise ConfigError("a scenario needs at least one stage")
        return value

    def repeat_count(self) -> int | None:
        """Return how many passes to run. None means loop until stopped."""
        if isinstance(self.repeat, str):
            if self.repeat.lower() in {"infinite", "forever"}:
                return None
            raise ConfigError("repeat must be an integer >= 1, infinite, or forever")
        if self.repeat < 1:
            raise ConfigError("repeat must be >= 1")
        return self.repeat


class ProfileSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    rules: list[RuleSpec] = Field(default_factory=list)


class ProxyConfig(BaseModel):
    """The file, environment, and command-line settings for one proxy."""

    model_config = ConfigDict(extra="forbid")

    version: int = 1
    listen: ListenSpec = Field(default_factory=ListenSpec)
    upstream: UpstreamSpec
    seed: int | None = None
    faults_enabled: bool = True
    rules: list[RuleSpec] = Field(default_factory=list)
    logging: LoggingSpec = Field(default_factory=LoggingSpec)
    metrics: MetricsSpec = Field(default_factory=MetricsSpec)
    limits: LimitsSpec = Field(default_factory=LimitsSpec)
    control: ControlSpec = Field(default_factory=ControlSpec)
    scenario: ScenarioSpec | None = None
    mode: Literal["reverse", "forward", "tcp", "udp"] = "reverse"
    intercept: bool = False
    allow: list[str] = Field(default_factory=list)
    http2: bool = False
    http3: bool = False
    record: str | None = None
    replay: str | None = None
    capture: str | None = None
    capture_bodies: bool = False
    capture_secrets: bool = False
    ca_dir: str | None = None

    @field_validator("version")
    @classmethod
    def _version(cls, value: int) -> int:
        if value != 1:
            raise ConfigError("config version must be 1")
        return value

    @model_validator(mode="after")
    def _mode_rules(self) -> ProxyConfig:
        scheme = self.upstream.url.split(":", 1)[0]
        if self.mode == "tcp" and scheme != "tcp":
            raise ConfigError("tcp mode needs a tcp://host:port upstream")
        if self.mode == "udp" and scheme != "udp":
            raise ConfigError("udp mode needs a udp://host:port upstream")
        if self.mode in {"reverse", "forward"} and scheme not in {"http", "https"}:
            raise ConfigError("reverse and forward modes need an http:// or https:// upstream")
        loopback = {"127.0.0.1", "localhost", "::1"}
        if self.mode == "forward" and self.listen.host not in loopback and not self.allow:
            raise ConfigError("a forward proxy listening beyond loopback needs an allow list")
        if self.intercept and self.mode != "forward":
            raise ConfigError("HTTPS interception requires forward mode")
        if self.record and self.replay:
            raise ConfigError("record and replay cannot both be set")
        return self


def parse_mapping(data: dict[str, object]) -> ProxyConfig:
    """Validate a decoded configuration object."""
    try:
        return ProxyConfig.model_validate(_snake(data))
    except ConfigError:
        raise
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def load_config(path: str | Path) -> ProxyConfig:
    """Read a YAML or JSON configuration file."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file: {source}") from exc
    suffix = source.suffix.lower()
    try:
        if suffix == ".json":
            loaded = json.loads(text)
        elif suffix in {".yml", ".yaml"}:
            loaded = yaml.safe_load(text)
        else:
            raise ConfigError("config file must be .yml, .yaml, or .json")
    except ConfigError:
        raise
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot parse config file: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError("config file must contain an object")
    return parse_mapping(loaded)


def load_scenario(path: str | Path) -> ScenarioSpec:
    """Read a scenario file. A proxy file with a scenario key is also accepted."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read scenario file: {source}") from exc
    suffix = source.suffix.lower()
    try:
        loaded = json.loads(text) if suffix == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot parse scenario file: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError("scenario file must contain an object")
    payload = loaded.get("scenario", loaded)
    if not isinstance(payload, dict):
        raise ConfigError("scenario must be an object")
    try:
        return ScenarioSpec.model_validate(_snake(payload))
    except ConfigError:
        raise
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def load_profile_document(path: str | Path) -> ProfileSpec:
    """Read a user profile file."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read profile file: {source}") from exc
    suffix = source.suffix.lower()
    try:
        loaded = json.loads(text) if suffix == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot parse profile file: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError("profile file must contain an object")
    try:
        return ProfileSpec.model_validate(_snake(loaded))
    except ConfigError:
        raise
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def dump_yaml(data: object) -> str:
    """Serialise a mapping with hyphenated keys."""
    return yaml.safe_dump(_hyphenate(data), sort_keys=False)


def _hyphenate(value: object) -> object:
    if isinstance(value, dict):
        return {str(key).replace("_", "-"): _hyphenate(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_hyphenate(item) for item in value]
    return value


def apply_environment(config: ProxyConfig, env: dict[str, str]) -> ProxyConfig:
    """Override file settings with CHAOS_PROXY_* variables."""
    updates: dict[str, object] = {}
    listen = config.listen.model_dump()
    upstream = config.upstream.model_dump()
    if host := env.get("CHAOS_PROXY_HOST"):
        listen["host"] = host
    if port := env.get("CHAOS_PROXY_PORT"):
        try:
            listen["port"] = int(port)
        except ValueError as exc:
            raise ConfigError(f"invalid CHAOS_PROXY_PORT: {port}") from exc
    if url := env.get("CHAOS_PROXY_UPSTREAM"):
        upstream["url"] = url
    if verify := env.get("CHAOS_PROXY_VERIFY_TLS"):
        upstream["verify_tls"] = verify.strip().lower() not in {"0", "false", "no"}
    if timeout := env.get("CHAOS_PROXY_TIMEOUT"):
        upstream["timeout"] = timeout
    updates["listen"] = ListenSpec.model_validate(listen)
    updates["upstream"] = UpstreamSpec.model_validate(upstream)
    if seed := env.get("CHAOS_PROXY_SEED"):
        try:
            updates["seed"] = int(seed)
        except ValueError as exc:
            raise ConfigError(f"invalid CHAOS_PROXY_SEED: {seed}") from exc
    if level := env.get("CHAOS_PROXY_LOG_LEVEL"):
        updates["logging"] = config.logging.model_copy(update={"level": level.lower()})
    return config.model_copy(update=updates)


EXAMPLE_CONFIG = """version: 1

listen:
  host: 127.0.0.1
  port: 8080

upstream:
  url: http://127.0.0.1:9000
  timeout: 30s
  verify-tls: true

seed: 42

rules:
  - name: slow-user-api
    priority: 100
    enabled: true
    match:
      path: /api/users/*
    faults:
      - type: latency
        probability: 0.30
        min: 500ms
        max: 3s
      - type: http-error
        probability: 0.10
        status: 503

logging:
  level: info
  format: text

metrics:
  enabled: true
"""
