<div class="lupaxa-page-card" markdown>

# Examples

Each snippet is a complete command or a document the proxy accepts. The upstream is a process on `127.0.0.1`.

## Reverse Proxy Configuration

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

limits:
  max-connections: 100
  max-body-bytes: 10000000
```

Match the third request in a window:

```yaml
match:
  path: /api/items
  frequency:
    count: 3
    per: 10s
```

## Inject a Fault

```bash
chaos-proxy inject latency --name slow-items --duration 500ms --path /api/items --probability 0.3
chaos-proxy inject jitter --name shaky --max 200ms --path /api/items
chaos-proxy inject timeout --name too-slow --duration 1s --path /api/items
chaos-proxy inject disconnect --name drop-users --path /api/users/*
chaos-proxy inject http-error --name down --status 503 --body unavailable --path /api/items
chaos-proxy inject outage --name blackout --path /api/items
chaos-proxy inject rate-limiting --name limited --limit 5 --window 1s --path /api/items
chaos-proxy inject corruption --name flip --path /api/items
chaos-proxy inject truncation --name cut --ratio 0.5 --path /api/items
chaos-proxy inject throttling --name drip --rate 100kb/s --path /api/items
chaos-proxy inject header-removal --name strip --header X-Upstream --path /api/items
chaos-proxy inject header-modification --name mark --header X-Chaos:1 --path /api/items
chaos-proxy inject empty-response --name blank --path /api/items
chaos-proxy inject invalid-json --name broken --path /api/items
chaos-proxy inject stale-response --name yesterday --path /api/items
chaos-proxy inject response-replacement --name replaced --status 201 --body stored --path /api/items
```

## Forward Proxy and Interception

```yaml
version: 1
mode: forward
allow:
  - 127.0.0.1
listen:
  host: 127.0.0.1
  port: 8080
upstream:
  url: http://127.0.0.1:9000
```

```bash
chaos-proxy start --config forward.yml
curl --proxy http://127.0.0.1:8080 http://127.0.0.1:9000/health
```

Interception uses the same mode and writes a CA for the client to trust. It does not install that CA.

```yaml
version: 1
mode: forward
intercept: true
listen:
  host: 127.0.0.1
  port: 8080
upstream:
  url: https://127.0.0.1:9000
  verify-tls: false
```

## TCP, UDP, and the Extra HTTP Listeners

```bash
chaos-proxy start --target tcp://127.0.0.1:9000 --mode tcp --port 8080
chaos-proxy start --target udp://127.0.0.1:9000 --mode udp --port 8080
chaos-proxy start --target http://127.0.0.1:9000 --http2 --http3 --port 8080
```

## A User Profile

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

## A Scenario

Save this as `gradual.yml`.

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

```bash
chaos-proxy scenario run gradual.yml
```

## Record, Capture, and Score

```bash
chaos-proxy start --target http://127.0.0.1:9000 --record decisions.jsonl --capture traffic.jsonl --port 8080
chaos-proxy start --target http://127.0.0.1:9000 --replay decisions.jsonl --port 8080
chaos-proxy replay-traffic traffic.jsonl
chaos-proxy score
```

## Python Library

```python
import asyncio

from lupaxa.chaos_proxy import ChaosProxy
from lupaxa.chaos_proxy.config import FaultSpec, ScenarioSpec, StageSpec


async def main() -> None:
    async with ChaosProxy.from_upstream("http://127.0.0.1:9000") as proxy:
        proxy.inject(FaultSpec(type="latency", duration="500ms"), name="slow-items", path="/api/items")
        proxy.apply_profile("hotel-wifi")
        print(proxy.bound_port)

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

</div>
