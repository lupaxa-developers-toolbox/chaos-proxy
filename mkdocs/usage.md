<div class="lupaxa-page-card" markdown>

# Usage

One process, one configuration, and one of four listen modes. Fault rules, profiles, and scenarios apply in every mode that carries a request or a byte stream.

## Reverse Proxy

This is the default. The client sends a path such as `/api/users/1`. The proxy forwards it to the upstream base URL. `CONNECT` is rejected.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080
```

## Forward Proxy

The client names the target. Absolute-form requests are forwarded to that URL. `CONNECT` opens a byte tunnel.

The listener stays on loopback unless an allow list is set. A listener on any other address is rejected without that list. When the allow list is set, the target host must be on it.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --mode forward --port 8080
curl --proxy http://127.0.0.1:8080 http://127.0.0.1:9000/health
```

## HTTPS Interception

Interception is explicit and only runs in forward mode. Start it with `--intercept`.

The CA files are `ca.pem` and `ca.key` under `ca_dir`, or under `~/.local/state/chaos-proxy/ca` when that directory is omitted. Point the client at `ca.pem`. Leave the system trust store alone.

```bash
chaos-proxy start --target https://127.0.0.1:9000 --mode forward --intercept --port 8080
```

`verify-tls: false` skips verification of the upstream certificate. The client still has to trust the proxy CA. A `CONNECT` without `--intercept` stays a cleartext tunnel.

## TCP and UDP

```bash
chaos-proxy start --target tcp://127.0.0.1:9000 --mode tcp --port 8080
chaos-proxy start --target udp://127.0.0.1:9000 --mode udp --port 8080
```

Bytes are copied in both directions. The same fault rules apply to each chunk or datagram. A disconnect fault drops that chunk. Corruption changes one byte.

## WebSocket

A reverse proxy upgrades `Upgrade: websocket` and relays messages to the upstream WebSocket. Each message passes through the fault rules.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080
```

Connect the client to `ws://127.0.0.1:8080/socket` when the upstream serves that path.

## HTTP/2 and HTTP/3

These are extra listeners beside the HTTP/1 reverse proxy. They do not replace it. `chaos-proxy status` reports `http2_port` and `http3_port`.

HTTP/2 is cleartext. HTTP/3 uses a certificate from the local CA, so the client trusts `ca.pem` and the name `localhost`.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --http2 --http3 --port 8080
```

## Faults

A rule matches method, path, query, and headers. It can also match response status, response headers, and content type. Higher priority runs first. `stop: true` skips later rules after that rule is selected.

Each fault has a probability. `0` never fires. `1` always fires. A fault runs on the request or the response. The default stage for each type is in the [Reference](reference.md).

Add a temporary fault without restarting. `--name` is the id you pass to `remove`. Pause keeps forwarding and turns injection off. Resume turns it back on. Reset clears temporary faults and counters.

```bash
chaos-proxy inject latency --name slow-items --duration 500ms --path /api/items --probability 0.3
chaos-proxy pause
chaos-proxy resume
chaos-proxy remove slow-items
chaos-proxy reset
```

## Profiles and Scenarios

Built-in profiles: `perfect-network`, `hotel-wifi`, `mobile-network`, `monday-morning`, `dying-server`, `rate-limited`, `unreliable-api`, `slow-server`, `packet-nightmare`, and `perfect-storm`.

`perfect-network` forwards with no injected faults. Built-in profiles cannot be edited in place. User profiles are YAML files stored under `~/.config/chaos-proxy/profiles`, or `CHAOS_PROXY_PROFILE_DIR` when that variable is set.

```bash
chaos-proxy profile list
chaos-proxy profile show hotel-wifi
chaos-proxy profile apply dying-server
chaos-proxy profile export hotel-wifi
```

A scenario moves through timed stages. `repeat: 1` runs the stages once. `repeat: infinite` loops until stop. `on-complete: disable-faults` turns injection off when the last stage finishes. Pause freezes the remaining time.

```bash
chaos-proxy scenario run gradual.yml
chaos-proxy scenario status
chaos-proxy scenario pause
chaos-proxy scenario resume
chaos-proxy scenario stop
```

## Record and Replay

`--record` writes each fault decision to a JSONL file, in order, with the method, path, and stage. `--replay` plays that file back and does not draw new decisions.

The next request must use the same method, path, and stage. Record and replay cannot both be set.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --record decisions.jsonl --port 8080
chaos-proxy start --target http://127.0.0.1:9000 --replay decisions.jsonl --port 8080
```

## Traffic Capture

`--capture` appends one JSONL row per request. Authorization and other secret headers are replaced with `***` unless capture of secrets is turned on. Bodies are omitted unless `capture_bodies` is set.

`replay-traffic` sends the stored requests to the stored URLs.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --capture traffic.jsonl --port 8080
chaos-proxy replay-traffic traffic.jsonl
```

## Metrics and the Dashboard

`chaos-proxy metrics` prints request totals, forwarded requests, upstream failures, injected faults, rates, and latency. `--prometheus` prints those counters as gauge text.

`chaos-proxy score` reads that snapshot and prints a score from 0 to 100.

Half of it is how many requests received a status. Thirty percent is the share of forwarded attempts that did not fail at the upstream. Twenty percent is how close the 95th percentile latency stays to one second.

`chaos-proxy dashboard` opens the terminal view. `q` quits, `p` pauses faults, `r` resumes them, and `n` advances the scenario.

```bash
chaos-proxy metrics
chaos-proxy metrics --prometheus
chaos-proxy score
chaos-proxy dashboard
```

Logs redact `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-Api-Key`. Headers whose names contain token, secret, password, or api-key are redacted too. Request bodies stay out of the log while `logging.bodies` is false.

```bash
chaos-proxy logs
```

</div>
