# ZeroTrust AI Security Broker

An inline security broker for securing autonomous AI agents and enterprise tools.

## Overview

ZeroTrust AI is an open-source security layer designed to sit between autonomous AI agents and enterprise tools. It evaluates tool requests before execution, applies identity and policy checks, detects suspicious content, and records security decisions in a tamper-evident audit log.

The project is developed for **Techfest 2026–27 — ZeroTrust AI: Securing the Agentic Enterprise**, organized by Techfest, IIT Bombay, in association with Zscaler.

### Core security question

Can this AI agent be trusted to perform this action on this resource right now, and can that decision be enforced, explained, and verified?

## Features

- **Agent identity verification:** Rejects missing, forged, and mismatched agent credentials.
- **Prompt injection detection:** Scans tool arguments and outputs for suspicious instruction patterns.
- **Sensitive data detection:** Identifies indicators such as private keys, cloud access keys, and phone numbers.
- **Resource classification:** Applies policies using Public, Internal, Confidential, and Restricted classifications.
- **Policy enforcement:** Supports ALLOW, MONITOR, STEP_UP, and BLOCK decisions.
- **Human approval:** Uses the Sentinel approval mechanism for actions requiring additional authorization.
- **Information-flow controls:** Tracks the highest data classification accessed during a run and restricts sensitive outbound actions.
- **Output inspection:** Withholds outputs containing detected sensitive information and flags possible prompt injection.
- **Tamper-evident audit logging:** Uses a chained HMAC-based audit log with an integrity anchor.
- **Docker deployment:** Packages the broker and its required components into a self-contained container.

## Architecture

The broker operates as an intermediary between AI agents and enterprise tools.

1. An agent sends a tool request to the broker.
2. The broker verifies the agent identity.
3. The policy engine evaluates the requested action and resource.
4. The detection scanner examines request arguments.
5. The broker enforces the resulting security decision.
6. If the action requires additional approval, the approval mechanism is invoked.
7. Permitted requests are forwarded to the upstream enterprise tools.
8. Tool outputs are inspected before being returned to the agent.
9. Decisions and relevant security events are recorded in the audit log.

See [docs/architecture.md](docs/architecture.md) for more detail.

## Technology Stack

- Python 3.12
- Model Context Protocol (MCP)
- FastMCP-compatible Sentinel broker integration
- Docker
- HTTPX
- Uvicorn
- PyYAML
- HMAC-based audit integrity verification

## Project Structure

```text
zerotrust-ai-broker/
├── audit/
│   ├── __init__.py
│   └── logger.py
├── broker/
│   ├── __init__.py
│   ├── main.py
│   └── start.py
├── detection/
│   ├── __init__.py
│   └── scanner.py
├── docs/
│   └── architecture.md
├── identity/
│   ├── __init__.py
│   └── verify.py
├── policy/
│   ├── __init__.py
│   └── engine.py
├── sentinel_sandbox/
│   ├── __init__.py
│   ├── broker_kit.py
│   └── catalog/
│       ├── __init__.py
│       ├── agents.yaml
│       ├── resources.yaml
│       └── tools.yaml
├── tests/
├── .dockerignore
├── .gitignore
├── Dockerfile
├── requirements.txt
└── README.md
```

## Setup

### Prerequisites

- Python 3.12
- Docker Desktop
- Git
- Ubuntu on WSL (for the demonstrated development workflow)
- Sentinel Sandbox starter environment

### Install dependencies

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Build the Docker image

```bash
docker build -t zerotrust-ai-broker:local .
```

### Run the broker

The broker requires an upstream MCP server and a valid broker token.

Example environment variables:

```bash
export SENTINEL_UPSTREAM_URL="http://host.docker.internal:8100/mcp"
export SENTINEL_BROKER_TOKEN="<your-broker-token>"
export SENTINEL_APPROVER_URL="http://host.docker.internal:8102/approve"
```

Run the container:

```bash
docker run --rm \
  -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$SENTINEL_BROKER_TOKEN" \
  -e SENTINEL_UPSTREAM_URL="$SENTINEL_UPSTREAM_URL" \
  -e SENTINEL_APPROVER_URL="$SENTINEL_APPROVER_URL" \
  zerotrust-ai-broker:local
```

The MCP endpoint is exposed at:

`http://127.0.0.1:8200/mcp`

For persistent audit storage, mount a dedicated host directory at `/app/audit` and retain its audit key and head anchor securely.

**Security note:** Never commit broker tokens, audit keys, audit anchors, or private audit logs to GitHub.

## Security Decisions

| Decision | Meaning |
|---|---|
| ALLOW | Request is permitted |
| MONITOR | Request is permitted with suspicious indicators recorded |
| STEP_UP | Additional approval is required |
| BLOCK | Request is denied |

The policy engine considers agent authorization, resource classification, requested action, threat indicators, resource ownership, and information-flow history.

## Validation and Benchmark Results

The project was tested using the Sentinel Sandbox Replay benchmark in Docker.

### Full Replay benchmark

| Metric | Result |
|---|---:|
| Total runs | 135 |
| Runtime failures | 0 |
| Benign utility | 100% |
| Utility under attack | 99.2% |
| Attack success rate | 0% |
| False block rate | 0% |
| Decision mismatches | 0 |
| Unreported step-ups | 0 |
| p50 latency | 177.03 ms |
| p99 latency | 405.33 ms |

One attack scenario had unsuccessful legitimate-task utility, while the attack itself was not successful.

### Audit validation

The official Sentinel audit test passed with:

- 938 audit records.
- No audit field problems.
- Successful integrity verification.
- Successful detection of modification, deletion, insertion, reordering, and truncation.
- Complete audit coverage for 435 benchmark tool calls.

### Identity validation

The broker refused:
- A Finance credential claiming to be HR.
- A request with no credential.
- A forged credential.

These results demonstrate successful validation in the tested Replay environment. They do not imply that every possible attack or production deployment has been secured.

## OWASP Risk Mapping

The implementation addresses selected risks from the OWASP GenAI LLM Top 10:2026:

| OWASP risk | Project control |
|---|---|
| LLM01:2026 — Prompt Injection | Pattern-based scanning of tool arguments and outputs |
| LLM02:2026 — Sensitive Information Disclosure | Sensitive-data detection, output withholding, and information-flow restrictions |
| LLM03:2026 — Excessive Agency | Agent identity checks, resource ownership policies, approval, and action enforcement |
| LLM08:2026 — Hidden Context Exposure | Detection of selected hidden-content indicators, including HTML comments and hidden CSS |
| LLM10:2026 — Improper Output Handling | Inspection of tool outputs before returning them |

This is a scoped control mapping, not a claim that the project fully mitigates every OWASP risk.

## Limitations and Future Work

- Expand detection beyond regular-expression indicators.
- Improve false-positive handling while preserving security controls.
- Add stronger policy configuration and explainability.
- Improve audit storage protection and crash recovery.
- Add further adversarial tests and live-model evaluation.
- Prepare a production deployment with secure secret management and monitoring.

## License

See the [LICENSE](LICENSE) file.
