<div class="lupaxa-page-card" markdown>

# Reference

Configuration keys, fault types, and the commands the console script registers.

## Listen Modes

| Mode    | Upstream                | Client traffic                                      |
| ------- | ----------------------- | --------------------------------------------------- |
| reverse | `http://` or `https://` | A path. The proxy adds the upstream base URL.       |
| forward | `http://` or `https://` | An absolute URL, or `CONNECT` for a tunnel.         |
| tcp     | `tcp://host:port`       | Raw bytes in both directions.                       |
| udp     | `udp://host:port`       | One datagram at a time.                             |

`intercept: true` requires forward mode. A forward listener that is not `127.0.0.1`, `localhost`, or `::1` requires `allow`. Record and replay cannot both be set.

## Configuration Keys

| Key                   | Default     | Meaning                                                  |
| --------------------- | ----------- | -------------------------------------------------------- |
| `mode`                | `reverse`   | `reverse`, `forward`, `tcp`, or `udp`.                   |
| `listen.host`         | `127.0.0.1` | Address the proxy binds.                                 |
| `listen.port`         | `8080`      | Port the proxy binds. `0` asks the OS for a free port.   |
| `upstream.url`        |             | Required. Scheme must match the mode.                    |
| `upstream.timeout`    |             | Upstream call budget, such as `30s` or `500ms`.          |
| `upstream.verify-tls` | `true`      | Verify the upstream certificate for `https://`.          |
| `seed`                | random      | Makes fault draws repeatable for the same request order. |
| `allow`               | empty       | Hosts a forward proxy may contact.                       |
| `intercept`           | `false`     | Decrypt `CONNECT` with the local CA. Forward mode only.  |
| `ca_dir`              | state dir   | Where `ca.pem` and `ca.key` are written.                 |
| `http2`               | `false`     | Also listen for cleartext HTTP/2.                        |
| `http3`               | `false`     | Also listen for HTTP/3.                                  |
| `record`              |             | JSONL file for fault decisions.                          |
| `replay`              |             | JSONL file to play back.                                 |
| `capture`             |             | JSONL file for redacted traffic.                         |
| `capture_bodies`      | `false`     | Store request and response bodies in the capture.        |
| `capture_secrets`     | `false`     | Keep secret headers in the capture.                      |
| `rules`               | empty       | The rule list. See the [Examples](examples.md) page.     |

Environment variables override the file. Command-line flags override the variables.

| Variable                  | Overrides                                     |
| ------------------------- | --------------------------------------------- |
| `CHAOS_PROXY_UPSTREAM`    | Upstream URL.                                 |
| `CHAOS_PROXY_HOST`        | Listen host.                                  |
| `CHAOS_PROXY_PORT`        | Listen port.                                  |
| `CHAOS_PROXY_SEED`        | Seed.                                         |
| `CHAOS_PROXY_PROFILE`     | Profile applied at start.                     |
| `CHAOS_PROXY_CONFIG`      | Configuration file path.                      |
| `CHAOS_PROXY_VERIFY_TLS`  | Upstream TLS verification.                    |
| `CHAOS_PROXY_LOG_LEVEL`   | Log level.                                    |
| `CHAOS_PROXY_STATE_DIR`   | Directory for the running-process state file. |
| `CHAOS_PROXY_PROFILE_DIR` | Directory for user profiles.                  |

## Rule Matching

A rule can match `method`, a path glob, `regex`, `query`, and `headers`. Response rules can match `status`, response headers, and `content-type`.

`every: 2` fires on the 2nd, 4th, and later matching requests. `first: 1` fires only on the first. `sequence: 3` fires only on the third. A frequency block fires once recent matches reach the count inside the window.

Rules are ordered by priority, highest first, and then by their order in the file. Disabled rules are skipped. A rule whose faults do not apply to the current stage is skipped before the probability draw.

## Fault Types

| Fault                 | Stage    | Effect                                              |
| --------------------- | -------- | --------------------------------------------------- |
| `latency`             | request  | Wait for a fixed duration or a range.               |
| `jitter`              | request  | Add a random delay up to a maximum.                 |
| `timeout`             | request  | Wait, then fail the call as a timeout.              |
| `disconnect`          | request  | Close the connection. On a stream, drop the chunk.  |
| `http-error`          | request  | Return a chosen status and body.                    |
| `outage`              | request  | Return an outage response.                          |
| `rate-limiting`       | request  | Count calls in a window and reject the overflow.    |
| `corruption`          | response | Flip one byte in the body or chunk.                 |
| `truncation`          | response | Keep a ratio or a fixed number of bytes.            |
| `throttling`          | response | Write the body at a limited rate.                   |
| `header-removal`      | response | Drop named response headers.                        |
| `header-modification` | response | Set named response headers.                         |
| `empty-response`      | response | Replace the body with an empty payload.             |
| `invalid-json`        | response | Replace the body with broken JSON.                  |
| `stale-response`      | response | Return an earlier body for the same path.           |
| `response-replacement`| response | Replace the status and body.                        |

## Commands

| Command                         | Purpose                                              |
| ------------------------------- | ---------------------------------------------------- |
| `start`                         | Bind the proxy. `--background` returns immediately.  |
| `stop`                          | Shut a running proxy down.                           |
| `status`                        | Show mode, ports, upstream, and the score.           |
| `list`                          | Show every running proxy.                            |
| `pause` / `resume`              | Turn fault injection off or on. Forwarding stays on. |
| `inject` / `remove` / `reset`   | Add, drop, or clear a temporary fault.               |
| `reload`                        | Load a validated configuration into a running proxy. |
| `metrics`                       | Print counters. `--prometheus` prints gauge text.    |
| `score`                         | Print the 0–100 resilience score.                    |
| `logs`                          | Print recent redacted events.                        |
| `dashboard`                     | Open the terminal view.                              |
| `replay-traffic`                | Send the requests stored in a capture file.          |
| `profile list`                  | List built-in and user profiles.                     |
| `profile show` / `export`       | Print one profile.                                   |
| `profile apply`                 | Activate a profile on a running proxy.               |
| `profile import` / `create`     | Save a user profile from a YAML file.                |
| `profile edit`                  | Replace a user profile. Built-ins are rejected.      |
| `scenario run`                  | Start a scenario file.                               |
| `scenario status`               | Show the current stage.                              |
| `scenario pause` / `resume`     | Freeze or continue the remaining stage time.         |
| `scenario stop`                 | End the scenario.                                    |
| `config init`                   | Write a starter configuration file.                  |
| `config validate`               | Check a file without starting the proxy.             |

`start` accepts `--mode`, `--intercept`, `--http2`, `--http3`, `--allow`, `--record`, `--replay`, and `--capture`. A configuration error exits with status 2.

## Python Library

```python
from lupaxa.chaos_proxy import ChaosProxy, load_config
```

`ChaosProxy.from_upstream` and `ChaosProxy.from_file` are async context managers. `inject` adds a temporary fault. `apply_profile` replaces the active rules. `metrics.snapshot()` returns the counters the score is calculated from.

The control server used by the CLI is local and requires its bearer token. Library code that already holds the `ChaosProxy` object calls the methods directly.

## Resilience Score

The score is a rounded percentage of three parts:

- `0.50` times the share of requests that received a status.
- `0.30` times one minus upstream failures divided by forwarded attempts.
- `0.20` times the latency term.

The latency term is `1` when the 95th percentile is at most one second. Above that it falls to `0` over the next four seconds. An empty snapshot scores 100, because there is nothing to penalise.

</div>
