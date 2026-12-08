<p align="center">
  <a href="https://github.com/lupaxa-developers-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/developers-toolbox/readme-logo.png" alt="Developers Toolbox" />
  </a>
</p>

<h1 align="center">Chaos Proxy</h1>

Chaos Proxy injects faults into traffic between a client and an upstream service. The default is an HTTP reverse proxy. It can also run as a forward proxy, a raw TCP proxy, or a UDP proxy, and it can speak WebSocket, HTTP/2, and HTTP/3.

The PyPI name is `lupaxa-chaos-proxy`. The import path is `lupaxa.chaos_proxy`. The console script is `chaos-proxy`.

The proxy listens on `127.0.0.1` unless a configuration file or command-line argument chooses another address. Upstream TLS certificates are verified unless that check is turned off. With no faults active, requests are forwarded unchanged.

> **Note:** HTTPS interception stays off unless `intercept: true` is set, and it only runs in forward mode.
> The generated CA is written to disk. Chaos Proxy does not install it into the system trust store.
> A client that wants the decrypted stream must trust that `ca.pem` itself.

## Documentation

The documentation site lives in `mkdocs/`.

- [Home](mkdocs/index.md)
- [Getting Started](mkdocs/getting-started.md)
- [Usage](mkdocs/usage.md)
- [Reference](mkdocs/reference.md)
- [Examples](mkdocs/examples.md)

## Install

```bash
pip install lupaxa-chaos-proxy
```

Requires Python 3.11 or newer.

From a checkout of this repository:

```bash
pip install -e .
```

## Quick Start

Point the proxy at a local upstream and open it on port 8080:

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080
```

`--background` returns after the process is listening. `status` prints the listen address, the upstream, and the active rules. `stop` shuts that process down. `list` prints every running proxy. When more than one is running, pass `--pid`.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080 --background
chaos-proxy status
chaos-proxy list
chaos-proxy stop
```

The same seed and the same request order reproduce the same fault decisions. Timing does not.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --profile unreliable-api --seed 42
```

`--json` prints machine-readable output instead of a table:

```bash
chaos-proxy --json status
chaos-proxy --json metrics
```

## Send a Request

The application, or `curl`, calls the proxy. The proxy forwards that request to the upstream URL from `--target` or the configuration file.

```bash
curl -sS http://127.0.0.1:8080/api/users/1
curl -sS -X POST http://127.0.0.1:8080/api/items?q=1 -d payload -H 'X-Demo: kept'
```

The method, path, query string, body, and ordinary headers are preserved. The response includes `X-Request-Id`. Send that header yourself when you want to choose the id.

## Configuration

`config init` writes a starter file. `config validate` checks a file without starting the proxy. `reload` applies a new file to a running proxy after the file validates. An invalid file leaves the running configuration in place.

```bash
chaos-proxy config init --path chaos-proxy.yml
chaos-proxy config validate chaos-proxy.yml
chaos-proxy start --config chaos-proxy.yml --target http://127.0.0.1:9000
chaos-proxy reload --config chaos-proxy.yml
```

`--target` replaces the upstream URL from the file. A rule matches method, path glob, regular expression, query, and headers. It can also match response status, response headers, and content type.

Higher priority runs first. `stop: true` skips later rules after that rule is selected.

```yaml
version: 1

listen:
  host: 127.0.0.1
  port: 8080

upstream:
  url: http://127.0.0.1:9000
  timeout: 30s
  verify-tls: true

seed: 42

rules:
  - name: slow-users
    description: Delay and occasionally fail the user API.
    priority: 100
    enabled: true
    probability: 1
    stop: true
    match:
      method: GET
      path: /api/users/*
      query:
        active: "yes"
      headers:
        X-Tenant: demo
    faults:
      - type: latency
        probability: 0.30
        min: 500ms
        max: 3s
      - type: http-error
        probability: 0.10
        status: 503
        body: unavailable

  - name: every-other-write
    priority: 10
    match:
      method: POST
      regex: ^/api/
      every: 2
    faults:
      - type: http-error
        status: 500

  - name: bad-json
    priority: 5
    match:
      status: [200]
      content-type: application/json
    faults:
      - type: invalid-json
        probability: 0.2

logging:
  level: info
  format: text
  bodies: false

metrics:
  enabled: true

limits:
  max-connections: 100
  max-body-bytes: 10000000
```

`every: 2` fires on the 2nd, 4th, and later matching requests. `first: 1` fires only on the first. `sequence: 3` fires only on the third. A frequency block fires once recent matches reach the count:

```yaml
match:
  path: /api/items
  frequency:
    count: 3
    per: 10s
```

File values are overridden by environment variables, and those are overridden by command-line arguments.

- `CHAOS_PROXY_UPSTREAM`, `CHAOS_PROXY_HOST`, `CHAOS_PROXY_PORT`
- `CHAOS_PROXY_SEED`, `CHAOS_PROXY_PROFILE`, `CHAOS_PROXY_CONFIG`
- `CHAOS_PROXY_VERIFY_TLS`, `CHAOS_PROXY_LOG_LEVEL`

Logs redact `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-Api-Key`. Headers whose names contain token, secret, password, or api-key are redacted too.

Request bodies stay out of the log while `bodies` is false. `chaos-proxy logs` prints the recent events.

```bash
chaos-proxy logs
```

## Inject a Fault

Add a temporary fault without restarting. `--name` is the id you pass to `remove`. Pause keeps forwarding and turns injection off. Resume turns it back on. Reset clears temporary faults and counters.

```bash
chaos-proxy inject latency --name slow-items --duration 500ms --path /api/items --probability 0.3
chaos-proxy pause
chaos-proxy resume
chaos-proxy remove slow-items
chaos-proxy reset
```

Each fault type:

```bash
chaos-proxy inject jitter --name jitter-items --max 150ms --path /api/items
chaos-proxy inject timeout --name slow-upstream --duration 2s --path /api/items
chaos-proxy inject disconnect --name drop-items --probability 0.05 --path /api/items
chaos-proxy inject http-error --name fail-items --status 503 --body down --path /api/items
chaos-proxy inject outage --name outage-items --path /api/items
chaos-proxy inject rate-limiting --name limited-items --limit 5 --window 1s --path /api/items
chaos-proxy inject corruption --name corrupt-items --path /api/items
chaos-proxy inject truncation --name cut-items --ratio 0.4 --path /api/items
chaos-proxy inject throttling --name throttle-items --rate 10kb/s --path /api/items
chaos-proxy inject header-removal --name strip-server --header server --path /api/items
chaos-proxy inject header-modification --name mark-items --header X-Chaos:1 --path /api/items
chaos-proxy inject empty-response --name empty-items --path /api/items
chaos-proxy inject invalid-json --name bad-json --path /api/items
chaos-proxy inject stale-response --name stale-items --path /api/items
chaos-proxy inject response-replacement --name replaced --status 200 --body replaced --path /api/items
```

`--method POST` limits a temporary fault to that method. A terminal fault such as `http-error`, `disconnect`, `timeout`, or `outage` stops later faults on that request. Faults listed before it still apply.

## Profiles and Scenarios

Built-in profiles: `perfect-network`, `hotel-wifi`, `mobile-network`, `monday-morning`, `dying-server`, `rate-limited`, `unreliable-api`, `slow-server`, `packet-nightmare`, and `perfect-storm`.

`perfect-network` forwards with no injected faults. The others add latency, errors, disconnects, truncation, or rate limits. Built-in profiles cannot be edited in place.

```bash
chaos-proxy profile list
chaos-proxy profile show hotel-wifi
chaos-proxy profile apply dying-server
chaos-proxy profile export hotel-wifi
```

Save a copy under another name, then import it. `profile create --file` does the same.

```yaml
name: my-slow
description: Delay every request by one second.
rules:
  - name: slow
    faults:
      - type: latency
        probability: 1
        duration: 1s
```

```bash
chaos-proxy profile import my-slow.yml
chaos-proxy profile apply my-slow
```

A scenario moves through timed stages. Save this as `gradual.yml`:

```yaml
name: gradual-outage
description: Slow traffic, fail it, then recover.
repeat: 1
on-complete: disable-faults
stages:
  - name: slow
    duration: 30s
    description: Add latency before the outage.
    faults:
      - type: latency
        duration: 500ms
  - name: outage
    duration: 30s
    faults:
      - type: http-error
        status: 503
        body: outage
  - name: recovery
    duration: 30s
    profile: perfect-network
```

`repeat: 1` runs the stages once. `repeat: infinite` loops until stop. `on-complete: disable-faults` turns injection off when the last stage finishes. Pause freezes the remaining time. The faults from the current stage stay active.

```bash
chaos-proxy scenario run gradual.yml
chaos-proxy scenario status
chaos-proxy scenario pause
chaos-proxy scenario resume
chaos-proxy scenario stop
```

`chaos-proxy metrics` prints request totals, forwarded requests, upstream failures, injected faults, rates, and latency. `--prometheus` prints those counters as gauge text.

`chaos-proxy dashboard` opens the terminal view. `q` quits, `p` pauses faults, `r` resumes them, and `n` advances the scenario.

```bash
chaos-proxy metrics
chaos-proxy metrics --prometheus
chaos-proxy dashboard
```

## Python Library

Start from an upstream URL, inject a fault, and apply a profile:

```python
import asyncio

from lupaxa.chaos_proxy import ChaosProxy
from lupaxa.chaos_proxy.config import FaultSpec


async def main() -> None:
    async with ChaosProxy.from_upstream("http://127.0.0.1:9000") as proxy:
        proxy.inject(FaultSpec(type="latency", duration="500ms"), name="slow-items", path="/api/items")
        proxy.apply_profile("hotel-wifi")
        print(proxy.bound_port)
        print(proxy.metrics.snapshot())


asyncio.run(main())
```

Load a configuration file and run a scenario on the same proxy:

```python
import asyncio

from lupaxa.chaos_proxy import ChaosProxy
from lupaxa.chaos_proxy.config import FaultSpec, ScenarioSpec, StageSpec


async def main() -> None:
    scenario = ScenarioSpec(
        name="gradual-outage",
        repeat=1,
        on_complete="disable-faults",
        stages=[
            StageSpec(name="slow", duration="30s", faults=[FaultSpec(type="latency", duration="500ms")]),
            StageSpec(name="outage", duration="30s", faults=[FaultSpec(type="http-error", status=503, body="outage")]),
            StageSpec(name="recovery", duration="30s", profile="perfect-network"),
        ],
    )
    async with ChaosProxy.from_file("chaos-proxy.yml", seed=42) as proxy:
        proxy.scenario.start(scenario)
        print(proxy.scenario.status())


asyncio.run(main())
```

Register a callback for fault, configuration, and scenario events:

```python
import asyncio

from lupaxa.chaos_proxy import ChaosProxy


async def main() -> None:
    async with ChaosProxy.from_upstream("http://127.0.0.1:9000") as proxy:
        proxy.callbacks.append(lambda event: print(event["kind"], event["message"]))
        print(proxy.bound_port)


asyncio.run(main())
```

## Forward Proxy

In forward mode the client names the target. The listener stays on loopback unless an allow list is set. A listener on any other address is rejected without that list.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --mode forward --port 8080
curl --proxy http://127.0.0.1:8080 http://127.0.0.1:9000/health
```

```yaml
mode: forward
allow:
  - 127.0.0.1
listen:
  host: 127.0.0.1
  port: 8080
upstream:
  url: http://127.0.0.1:9000
```

`CONNECT` opens a tunnel to the requested host. Fault rules still apply to ordinary absolute-form requests.

## HTTPS Interception

Interception is explicit. Start it in forward mode with `--intercept`.

The CA files are `ca.pem` and `ca.key` under `ca_dir`, or under `~/.local/state/chaos-proxy/ca` when that directory is omitted. Point the client at `ca.pem`. Leave the system trust store alone.

```bash
chaos-proxy start --target https://127.0.0.1:9000 --mode forward --intercept --port 8080
```

```yaml
mode: forward
intercept: true
upstream:
  url: https://127.0.0.1:9000
  verify-tls: false
```

`verify-tls: false` skips verification of the upstream certificate. The client still has to trust the proxy CA.

## TCP and UDP

```bash
chaos-proxy start --target tcp://127.0.0.1:9000 --mode tcp --port 8080
chaos-proxy start --target udp://127.0.0.1:9000 --mode udp --port 8080
```

Bytes are copied in both directions. The same fault rules apply to each chunk or datagram. A disconnect fault drops the chunk. Corruption changes one byte.

## WebSocket

A reverse proxy upgrades `Upgrade: websocket` and relays messages to the upstream WebSocket. Each message passes through the fault rules.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080
```

Connect the client to `ws://127.0.0.1:8080/socket` when the upstream serves that path.

## HTTP/2 and HTTP/3

These are extra listeners beside the HTTP/1 reverse proxy. `chaos-proxy status` reports `http2_port` and `http3_port`. HTTP/2 is cleartext. HTTP/3 uses a certificate from the local CA, so the client trusts `ca.pem` and the name `localhost`.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --http2 --http3 --port 8080
```

## Record and Replay

`--record` writes each fault decision to a JSONL file, in order, with the method, path, and stage. `--replay` plays that file back and does not draw new decisions. The next request must use the same method, path, and stage.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --record decisions.jsonl --port 8080
chaos-proxy start --target http://127.0.0.1:9000 --replay decisions.jsonl --port 8080
```

## Traffic Capture

`--capture` appends one JSONL row per request. Authorization and other secret headers are replaced with `***` unless capture of secrets is turned on.

Bodies are omitted unless `capture_bodies` is set. `replay-traffic` sends the stored requests to the stored URLs.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --capture traffic.jsonl --port 8080
chaos-proxy replay-traffic traffic.jsonl
```

## Resilience Score

`chaos-proxy score` reads the running proxy's metrics and prints a score from 0 to 100.

Half of it is how many requests received a status. Thirty percent is the share of forwarded attempts that did not fail at the upstream. Twenty percent is how close the 95th percentile latency stays to one second.

```bash
chaos-proxy score
```

## Development

```bash
make init
make python-install-dev
make python-check
```

`make python-check` runs Ruff, mypy, and pytest.

<a href="https://github.com/the-lupaxa-project">
  <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
