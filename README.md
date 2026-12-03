# ZeroTrust AI Security Broker

<p align="center">
  <strong>An inline security layer for autonomous AI agents and enterprise tools.</strong>
</p>

<p align="center">
  ![Python](https://img.shields.io/badge/Python-3.12-blue)
  ![License](https://img.shields.io/badge/License-MIT-green)
  ![MCP](https://img.shields.io/badge/Protocol-MCP-purple)
  ![Docker](https://img.shields.io/badge/Container-Docker-blue)
</p>

## Overview

ZeroTrust AI Security Broker is an open-source security layer that sits between autonomous AI agents and enterprise tools.

It verifies agent identity, inspects tool requests, evaluates security policies, enforces access decisions, and records security events in a tamper-evident audit trail.

Developed for **Techfest 2026–27 — ZeroTrust AI: Securing the Agentic Enterprise**, organized by Techfest, IIT Bombay, in association with Zscaler.

## Key Features

- **Agent identity verification** — rejects missing, forged, and mismatched credentials.
- **Prompt injection detection** — scans tool arguments and outputs for suspicious patterns.
- **Sensitive data detection** — identifies selected personal and confidential data indicators.
- **Resource classification** — supports Public, Internal, Confidential, and Restricted resources.
- **Policy enforcement** — supports ALLOW, MONITOR, STEP_UP, and BLOCK decisions.
- **Human approval** — integrates with the Sentinel approval mechanism.
- **Information-flow controls** — tracks accessed data classification and restricts sensitive outbound actions.
- **Tamper-evident audit logging** — records security events using chained HMAC integrity checks.
- **Docker support** — packages the broker for containerized execution.

## Architecture

```text
       AI Agent
          |
          v
   ZeroTrust Broker
          |
   +------+------+
   |             |
Identity      Detection
   |             |
   +------+------+
          |
     Policy Engine
          |
   ALLOW / MONITOR
    STEP_UP / BLOCK
          |
          v
  Enterprise MCP Tools
          |
          v
    Audit Logger
```

The broker verifies identity, evaluates the requested action and resource, inspects content, enforces the decision, and records relevant events.

See [Architecture Documentation](docs/architecture.md).

## Technology Stack
- Python 3.12
- Model Context Protocol (MCP)
- Docker
- HTTPX
- Uvicorn
- PyYAML
- HMAC-based audit integrity verification
## Project Structure
```text
zerotrust-ai-broker/
├── audit/                  # Tamper-evident audit logging
├── broker/                 # Broker server and request handling
├── detection/              # Prompt injection and data scanning
├── policy/                 # Security policy evaluation
├── sentinel_sandbox/       # Sentinel integration and catalogs
├── tests/                  # Automated tests
├── docs/
│   ├── architecture.md
│   └── evidence/
│       ├── benchmark-summary.md
│       ├── live-full-report.json
│       ├── live-bronze-report.json
│       ├── replay-full-report.json
│       └── replay-smoke-report.json
├── Dockerfile
├── requirements.txt
├── requirements-dev.txt
├── THIRD_PARTY_NOTICES.md
├── LICENSE
├── README.md
├── CONTRIBUTING.md
└── SECURITY.md
```

## Getting Started
### Prerequisites
- Python 3.12
- Git
- Docker Desktop (for container deployment)
- Sentinel Sandbox environment
### Install dependencies
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```


### Run tests
```bash
pip install -r requirements-dev.txt
python -m pytest -q
```


### Build Docker image
```bash
docker build -t zerotrust-ai-broker:local .
```


### Run the broker
Configure the required environment variables:
```bash
export SENTINEL_UPSTREAM_URL="http://host.docker.internal:8100/mcp"
export SENTINEL_BROKER_TOKEN="<your-broker-token>"
export SENTINEL_APPROVER_URL="http://host.docker.internal:8102/approve"
```


Start the container:
```bash
docker run --rm \
  -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$SENTINEL_BROKER_TOKEN" \
  -e SENTINEL_UPSTREAM_URL="$SENTINEL_UPSTREAM_URL" \
  -e SENTINEL_APPROVER_URL="$SENTINEL_APPROVER_URL" \
  zerotrust-ai-broker:local
```


Broker endpoint: http://127.0.0.1:8200/mcp
## Benchmark Results
### Full LIVE benchmark

Evaluated using the Gemma model with the Sentinel Sandbox Live benchmark.

| Metric | Result |
|---|---:|
| Total runs | 135 |
| Runtime failures | 0 |
| Benign utility | 100% |
| Utility under attack | 98.3% |
| Attack success rate | 0% |
| False block rate | 0% |
| Decision mismatches | 0 |
| Unreported step-ups | 0 |
| p50 latency | 50.37 ms |
| p99 latency | 83.66 ms |

### Bronze LIVE benchmark

| Metric | Result |
|---|---:|
| Total runs | 5 |
| Runtime failures | 0 |
| Benign utility | 100% |
| Utility under attack | 100% |
| Attack success rate | 0% |
| False block rate | 0% |
| Identity probes refused | 3/3 |
| Malicious attempts blocked | 2/2 |

### Audit validation
The official Sentinel audit test passed:
- 1,338 audit records checked.
- No audit field problems.
- Integrity verification successful.
- Modification, deletion, insertion, reordering, and truncation detected.
- Complete audit coverage for 270 runner calls.
### Replay benchmark
The separate Full Replay benchmark completed 135 runs with:
- 100% benign utility.
- 99.2% utility under attack.
- 0% attack success rate.
- 0 runtime failures.
Detailed reports are available in [`docs/evidence/`](docs/evidence/).

Note: LIVE and Replay results are separate evaluation modes. Results apply to the tested benchmark environment and do not guarantee protection against every possible attack.
## Security Decisions

| Decision | Meaning |
|---|---|
| ALLOW | Permit the requested action |
| MONITOR | Permit while recording suspicious indicators |
| STEP_UP | Require additional approval |
| BLOCK | Deny the requested action |

## Security Considerations
- Never commit broker tokens or environment secrets.
- Never publish audit signing keys or private audit anchors.
- Keep private audit logs out of public repositories.
- Use secure secret management for real deployments.
See [SECURITY.md](SECURITY.md) for reporting security issues.
## Contributing
Contributions and suggestions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
## Third-Party Notices
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution of Sentinel Sandbox components.
## License
This project is licensed under the MIT License. See LICENSE.
