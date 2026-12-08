---
title: Home
---

<div class="lupaxa-hero">
    <img class="lupaxa-hero-logo" src="assets/images/logo.png" alt="Developers Toolbox" translate="no"/>
    <h1 class="lupaxa-hero-title" translate="no">Chaos Proxy</h1>

    <p class="lupaxa-hero-subtitle">
        Inject faults into traffic between a client and an upstream service
        so an application can be tested when that service is slow, failing,
        or only partly available.
    </p>
</div>

The default is an HTTP reverse proxy. The same process can run as a forward proxy, a raw TCP proxy, or a UDP proxy. WebSocket messages, cleartext HTTP/2, and HTTP/3 use the same fault rules.

The package name is `lupaxa-chaos-proxy`. The import path is `lupaxa.chaos_proxy`. The console script is `chaos-proxy`. These pages live in `mkdocs/`.

## What it Covers

- Reverse, forward, TCP, and UDP listen modes.
- Sixteen built-in faults, profiles, and timed scenarios.
- Opt-in HTTPS interception with a local certificate authority.
- Decision recording, traffic capture, and a resilience score.

The listener binds to `127.0.0.1` unless a configuration file or a command-line flag chooses another address. Upstream TLS certificates are verified unless that check is turned off. With no faults active, traffic is forwarded unchanged.

> **Note:** HTTPS interception stays off unless `intercept: true` is set, and it only runs in forward mode. The generated CA is written to disk. Chaos Proxy does not install it into the system trust store.
