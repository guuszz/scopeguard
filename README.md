<p align="center">
  <img src="assets/scopeguard-banner.svg" width="100%" alt="ScopeGuard — validate scope before execution">
</p>

<p align="center">
  <a href="https://github.com/guuszz/scopeguard/actions/workflows/ci.yml"><img src="https://github.com/guuszz/scopeguard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/guuszz/scopeguard/releases/tag/v0.1.0"><img src="https://img.shields.io/github/v/release/guuszz/scopeguard?color=22c55e" alt="Release"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.10+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e" alt="MIT license"></a>
</p>

<p align="center"><strong>Validate scope before a security tool touches a target.</strong></p>

ScopeGuard is a small Python CLI for compiling engagement scope rules, normalizing targets,
and returning deterministic allow/deny decisions. Deny rules always take precedence.

```text
scope.yaml → compile rules → normalize target → deny check → allow check → decision
```

## Why this project exists

Security workflows frequently pass targets between scripts and tools. URLs change shape,
default ports appear, domains use different casing, and a redirect or malformed input can
silently leave the intended scope. ScopeGuard creates one reusable validation boundary.

## Features

- Exact domains and IP addresses.
- Subdomain wildcards such as `*.example.test`.
- IPv4 and IPv6 CIDR ranges.
- Origin and path-scoped HTTP/HTTPS URLs.
- Deny-overrides-allow evaluation.
- IDNA domain normalization.
- Text and JSON output.
- Target files through the same CLI.
- Exit codes designed for automation.

## Installation

```bash
git clone https://github.com/guuszz/scopeguard.git
cd scopeguard
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
python -m pip install -e .
```

## Quick start

<p align="center">
  <img src="docs/demo.gif" width="900" alt="ScopeGuard terminal demonstration">
</p>

Create a template:

```bash
scopeguard init scope.yaml
```

Validate it:

```bash
scopeguard validate scope.yaml
```

Check one or more targets:

```bash
scopeguard check app.example.test 10.10.20.5 --scope scope.yaml
```

Example output:

```text
ALLOW app.example.test reason=matched allow rule rule=*.example.test
ALLOW 10.10.20.5 reason=matched allow rule rule=10.10.0.0/16
```

A rejected target returns exit code `2`:

```text
DENY  admin.example.test reason=matched deny rule rule=admin.example.test
```

Machine-readable output:

```bash
scopeguard check app.example.test --scope scope.yaml --json
```

Normalize direct inputs or every non-comment line in a file:

```bash
scopeguard normalize HTTPS://Example.TEST:443/a/../users/ examples/targets.txt
```

## Scope format

```yaml
version: 1
engagement: portfolio-lab

rules:
  allow:
    - example.test
    - "*.example.test"
    - 10.10.0.0/16
    - https://api.example.test/v1/
  deny:
    - admin.example.test
    - 10.10.10.10
```

### Matching semantics

| Rule | Matches | Does not match |
|---|---|---|
| `example.test` | exact host | `app.example.test` |
| `*.example.test` | subdomains | apex `example.test` |
| `10.10.0.0/16` | IPs inside range | domains and external IPs |
| `https://api.example.test/v1/` | same origin and path subtree | HTTP, other ports, `/v2/` |

## Exit codes

### CIDR targets

A CIDR target means **all addresses**, not its first address. Approval requires
containment in one allow IP/network rule and no overlap with any denied address
or network. Hostname exclusions fail closed for CIDRs because DNS is not resolved.
An allow union is not combined automatically. See [decision and regression notes](docs/cidr-engineering-notes.md).


| Code | Meaning |
|---:|---|
| `0` | Valid configuration or every target allowed |
| `1` | Invalid input or configuration |
| `2` | At least one target denied |

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest --cov=scopeguard --cov-report=term-missing
```

## Roadmap

- [x] Domain, wildcard, URL, IP and CIDR matching.
- [x] Deny-overrides-allow decisions.
- [x] JSON output and automation-friendly exit codes.
- [ ] Redirect-chain validation.
- [ ] Signed JSONL audit logs.
- [ ] Tool adapters for Nmap and Burp exports.
- [ ] Plugin interface.
- [ ] Native RedReport finding export.

## Project boundaries

ScopeGuard validates and normalizes inputs. It does not perform scanning, exploitation, or
network discovery. The included configuration uses reserved example names and private lab ranges.

## License

[MIT](LICENSE)
