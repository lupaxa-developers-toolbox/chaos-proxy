<div class="lupaxa-page-card" markdown>

# Getting Started

Install the package, point it at a local upstream, and send one request through the proxy. The pages in this site are the files under `mkdocs/`.

## Requirements

Python 3.11 or newer.

## Install

```bash
pip install lupaxa-chaos-proxy
```

From a checkout of this repository:

```bash
pip install -e .
```

## Start a Reverse Proxy

The upstream in this example is another process you already run on port 9000. The proxy listens on port 8080 and forwards each request to that upstream.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080
```

`--background` returns after the process is listening. `status` prints the listen address, the upstream, and the active rules. `list` prints every running proxy. `stop` shuts one down. When more than one is running, pass `--pid`.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --port 8080 --background
chaos-proxy status
chaos-proxy list
chaos-proxy stop
```

## Send a Request

The application, or `curl`, calls the proxy. The proxy adds the upstream base URL.

```bash
curl -sS http://127.0.0.1:8080/api/users/1
curl -sS -X POST http://127.0.0.1:8080/api/items?q=1 -d payload -H 'X-Demo: kept'
```

The method, path, query string, body, and ordinary headers are preserved. The response includes `X-Request-Id`. Send that header yourself when you want to choose the id.

## Use a Profile

A profile is a named set of rules. The same seed and the same request order reproduce the same fault decisions. Timing does not.

```bash
chaos-proxy start --target http://127.0.0.1:9000 --profile unreliable-api --seed 42
```

`--json` prints machine-readable output instead of a table.

```bash
chaos-proxy --json status
chaos-proxy --json metrics
```

## Write a Configuration File

`config init` writes a starter file. `config validate` checks a file without starting the proxy. `reload` applies a new file to a running proxy after the file validates. An invalid file leaves the running configuration in place.

```bash
chaos-proxy config init --path chaos-proxy.yml
chaos-proxy config validate chaos-proxy.yml
chaos-proxy start --config chaos-proxy.yml --target http://127.0.0.1:9000
```

`--target` replaces the upstream URL from the file. File values are overridden by environment variables, and those are overridden by command-line arguments.

The full key list is on the [Reference](reference.md) page. Worked files are on the [Examples](examples.md) page.

</div>
