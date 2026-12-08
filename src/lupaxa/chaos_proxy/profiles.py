"""Built-in failure profiles and the user profile directory."""

from __future__ import annotations

import os
from pathlib import Path

from lupaxa.chaos_proxy.config import ConfigError, ProfileSpec, RuleSpec, _snake, dump_yaml

_BUILTINS: dict[str, dict[str, object]] = {
    "perfect-network": {"name": "perfect-network", "description": "Forward traffic without injected faults.", "rules": []},
    "hotel-wifi": {
        "name": "hotel-wifi",
        "description": "High latency and occasional disconnects.",
        "rules": [
            {"name": "lag", "faults": [{"type": "latency", "probability": 0.8, "min": "200ms", "max": "1500ms"}]},
            {"name": "drop", "faults": [{"type": "disconnect", "probability": 0.05}]},
        ],
    },
    "mobile-network": {
        "name": "mobile-network",
        "description": "Variable latency and a few failed responses.",
        "rules": [
            {"name": "lag", "faults": [{"type": "latency", "probability": 0.7, "min": "50ms", "max": "800ms"}]},
            {"name": "jitter", "faults": [{"type": "jitter", "probability": 0.5, "max": "150ms"}]},
            {"name": "errors", "faults": [{"type": "http-error", "probability": 0.05, "status": 502}]},
        ],
    },
    "monday-morning": {
        "name": "monday-morning",
        "description": "An overloaded upstream.",
        "rules": [
            {"name": "slow", "faults": [{"type": "latency", "probability": 0.6, "min": "1s", "max": "4s"}]},
            {"name": "unavailable", "faults": [{"type": "http-error", "probability": 0.15, "status": 503}]},
            {"name": "limited", "faults": [{"type": "rate-limiting", "probability": 1, "limit": 8, "window": "1s"}]},
        ],
    },
    "dying-server": {
        "name": "dying-server",
        "description": "Frequent upstream failures.",
        "rules": [
            {"name": "errors", "faults": [{"type": "http-error", "probability": 0.4, "status": 500}]},
            {"name": "slow", "faults": [{"type": "latency", "probability": 0.5, "duration": "1s"}]},
        ],
    },
    "rate-limited": {
        "name": "rate-limited",
        "description": "Frequent rate-limit responses.",
        "rules": [{"name": "limited", "faults": [{"type": "http-error", "probability": 0.5, "status": 429}, {"type": "rate-limiting", "limit": 3, "window": "1s"}]}],
    },
    "unreliable-api": {
        "name": "unreliable-api",
        "description": "Intermittent errors and malformed JSON.",
        "rules": [
            {"name": "errors", "faults": [{"type": "http-error", "probability": 0.2, "status": 500}]},
            {"name": "malformed", "faults": [{"type": "invalid-json", "probability": 0.1}]},
        ],
    },
    "slow-server": {
        "name": "slow-server",
        "description": "Every response is delayed.",
        "rules": [{"name": "slow", "faults": [{"type": "latency", "probability": 1, "duration": "2s"}]}],
    },
    "packet-nightmare": {
        "name": "packet-nightmare",
        "description": "Disconnects and truncated bodies.",
        "rules": [
            {"name": "drop", "faults": [{"type": "disconnect", "probability": 0.2}]},
            {"name": "cut", "faults": [{"type": "truncation", "probability": 0.3, "ratio": 0.4}]},
        ],
    },
    "perfect-storm": {
        "name": "perfect-storm",
        "description": "Latency, errors, truncation, and a removed header together.",
        "rules": [
            {
                "name": "storm",
                "faults": [
                    {"type": "latency", "probability": 0.5, "duration": "500ms"},
                    {"type": "http-error", "probability": 0.3, "status": 503},
                    {"type": "truncation", "probability": 0.3, "ratio": 0.5},
                    {"type": "header-removal", "remove": ["server"]},
                ],
            }
        ],
    },
}


def profile_dir() -> Path:
    override = os.environ.get("CHAOS_PROXY_PROFILE_DIR")
    path = Path(override) if override else Path.home() / ".config" / "chaos-proxy" / "profiles"
    path.mkdir(parents=True, exist_ok=True)
    return path


def builtin_names() -> tuple[str, ...]:
    return tuple(_BUILTINS)


def list_profiles() -> tuple[str, ...]:
    """Return built-in names first, then user profile names."""
    names = list(_BUILTINS)
    for path in sorted(profile_dir().glob("*.yml")):
        if path.stem not in names:
            names.append(path.stem)
    for path in sorted(profile_dir().glob("*.yaml")):
        if path.stem not in names:
            names.append(path.stem)
    for path in sorted(profile_dir().glob("*.json")):
        if path.stem not in names:
            names.append(path.stem)
    return tuple(names)


def get_profile(name: str) -> ProfileSpec:
    if name in _BUILTINS:
        return ProfileSpec.model_validate(_snake(_BUILTINS[name]))
    for suffix in (".yml", ".yaml", ".json"):
        path = profile_dir() / f"{name}{suffix}"
        if path.is_file():
            from lupaxa.chaos_proxy.config import load_profile_document

            return load_profile_document(path)
    known = ", ".join(list_profiles())
    raise ConfigError(f"unknown profile {name!r}; known profiles: {known}")


def profile_rules(name: str) -> list[RuleSpec]:
    return list(get_profile(name).rules)


def save_profile(profile: ProfileSpec) -> Path:
    if profile.name in _BUILTINS:
        raise ConfigError(f"built-in profile {profile.name!r} cannot be replaced; import it under another name")
    destination = profile_dir() / f"{profile.name}.yml"
    destination.write_text(dump_yaml(profile.model_dump(exclude_none=True)), encoding="utf-8")
    return destination


def export_profile(name: str) -> str:
    profile = get_profile(name)
    return dump_yaml(profile.model_dump(exclude_none=True))
