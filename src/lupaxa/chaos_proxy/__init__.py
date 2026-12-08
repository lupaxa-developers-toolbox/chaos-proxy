"""HTTP reverse proxy that injects faults into client traffic.

The PyPI distribution name is ``lupaxa-chaos-proxy``. Import this package
as ``lupaxa.chaos_proxy``.
"""

from __future__ import annotations

from lupaxa.chaos_proxy.config import ConfigError, ProxyConfig, load_config
from lupaxa.chaos_proxy.profiles import get_profile, list_profiles
from lupaxa.chaos_proxy.proxy import ChaosProxy
from lupaxa.chaos_proxy.version import __version__, get_version

__all__ = ["ChaosProxy", "ConfigError", "ProxyConfig", "__version__", "get_profile", "get_version", "list_profiles", "load_config"]
