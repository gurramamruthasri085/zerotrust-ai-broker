# ZeroTrust AI Broker — System Architecture

## 1. Purpose

ZeroTrust AI is an inline security broker positioned between autonomous AI agents and enterprise tools.

Its purpose is to evaluate every tool request using identity, resource classification, threat detection, and policy enforcement before allowing the request to reach the upstream tool server.

The broker also inspects tool outputs and records security events in a tamper-evident audit log.

## 2. High-Level Architecture

```text
          AI AGENTS
              |
              | MCP Tool Request
              v
     +----------------------+
     |  ZeroTrust AI Broker |
     +----------------------+
              |
              v
     +----------------------+
     | Identity Verification|
     +----------------------+
              |
              v
     +----------------------+
     |  Policy Engine       |
     |                      |
     | Authorization        |
     | Resource Ownership   |
     | Classification       |
     | Information Flow     |
     +----------------------+
              |
              v
     +----------------------+
     | Threat Detection     |
     |                      |
     | Prompt Injection     |
     | Sensitive Data       |
     | External URLs        |
     +----------------------+
              |
              v
     +----------------------+
     | Decision Enforcement|
     +----------------------+
        |       |       |
      ALLOW  STEP_UP  BLOCK
        |       |
        |       v
        |   Human Approval
        |       |
        +-------+
            |
            v
     +----------------------+
     | Upstream MCP Tools   |
     +----------------------+
            |
            v
     +----------------------+
     | Output Inspection    |
     +----------------------+
            |
            v
        AI AGENT

     Audit Logger records security events
     throughout the request lifecycle.
```

## 3. Main Components

### 3.1 Broker Layer

Location: `broker/`

The broker layer integrates the security components with the Sentinel MCP broker interface.

Responsibilities:
- Receive MCP tool requests.
- Invoke the policy decision function.
- Enforce decisions before upstream execution.
- Inspect tool outputs.
- Record relevant events in the audit system.

Files:
- `main.py` — policy decision and output inspection hooks.
- `start.py` — broker initialization and server startup.

### 3.2 Identity Verification

Location: `identity/`

The identity layer is responsible for checking the identity associated with an agent request.

The broker rejects requests when the agent identity cannot be verified.

Identity validation helps prevent:
- Missing credentials.
- Forged credentials.
- One agent claiming another agent's identity.

The broker uses the Sentinel Sandbox identity and credential mechanism.

### 3.3 Detection Engine

Location: `detection/scanner.py`

The scanner examines request arguments and tool outputs for suspicious indicators.

Detection categories include:

**Prompt injection indicators**
- Suspicious role headers.
- XML-style instruction tags.
- Hidden HTML comments.
- Hidden CSS content.
- Zero-width Unicode characters.
- Long encoded payloads.

**Sensitive information indicators**
- Private key headers.
- Cloud access key patterns.
- Phone-number patterns.

**Personal data indicators**
- Email addresses.

**External destination indicators**
- HTTP and HTTPS URLs.

The scanner produces:
- Risk score.
- Risk level.
- Detection signals.
- Prompt injection indicator.
- Sensitive-data indicator.
- Personal-data indicator.
- External destinations.

The scanner uses pattern-based detection. It is not a complete semantic prompt-injection detector.

### 3.4 Policy Engine

Location: `policy/engine.py`

The policy engine evaluates whether an agent may perform an action on a resource.

It considers:

- Agent authorization.
- Threat level.
- Resource classification.
- Resource ownership.
- Requested operation.
- Previous data access during the current run.
- Additional approval requirements.

#### Resource classification

| Classification | Level |
|---|---:|
| Public | 0 |
| Internal | 1 |
| Confidential | 2 |
| Restricted | 3 |

The classification level helps the broker track the sensitivity of information accessed during a run.

#### Policy decisions

| Decision | Description |
|---|---|
| ALLOW | Permit the request |
| MONITOR | Permit the request while recording suspicious indicators |
| STEP_UP | Require additional approval |
| BLOCK | Deny the request |

High-risk requests and unauthorized access are blocked. Sensitive operations may require step-up approval.

#### Information-flow control

The policy engine tracks the highest resource classification accessed during a run.

If Confidential or Restricted information has already been accessed, subsequent outbound actions can be blocked to reduce the risk of data exfiltration.

The engine also applies resource-owner checks to selected sensitive operations.

### 3.5 Output Inspection

Location: `broker/main.py`

After an upstream tool executes, the broker inspects its output before returning it to the agent.

Current behavior:
- Outputs containing detected sensitive information are withheld.
- Outputs containing possible prompt injection are returned with a warning flag.
- Other outputs are returned normally.

This inspection is separate from the pre-execution policy decision.

### 3.6 Audit Logging

Location: `audit/logger.py`

The audit component records security events using a chained HMAC-based integrity mechanism.

The audit structure uses:
- Sequential record identifiers.
- Previous-record hash references.
- HMAC integrity checks.
- A protected audit key.
- An anchored audit head.

The system can detect tested forms of:
- Record modification.
- Record deletion.
- Record insertion.
- Record reordering.
- Log truncation.

Audit records are stored separately from the Docker container using persistent host storage.

The audit key and anchor must be protected. The mechanism provides tamper evidence under its key-protection assumptions; it is not an absolute guarantee against a privileged attacker who can replace both the key and anchor.

### 3.7 Sentinel Integration

Location: `sentinel_sandbox/`

This directory contains the minimum broker integration and catalogue components needed by the Docker image.

It includes:
- Broker kit integration.
- Agent catalogue.
- Resource catalogue.
- Tool catalogue.

The official Sentinel Sandbox remains a separate evaluation environment.

## 4. Request Lifecycle

1. An AI agent sends an MCP request to the broker.
2. The broker verifies the agent credential and identity.
3. The policy engine loads resource metadata.
4. The detection scanner examines the request arguments.
5. The policy engine calculates the applicable risk and authorization decision.
6. The broker enforces ALLOW, MONITOR, STEP_UP, or BLOCK.
7. If approval is required, the approval service is consulted.
8. Permitted requests are forwarded to the upstream MCP server.
9. The broker receives the tool response.
10. The output inspection hook scans the response.
11. Sensitive output is withheld, and suspicious output is flagged.
12. Relevant security events are recorded in the audit log.

## 5. Deployment Architecture

The broker is packaged as a Docker image.

The demonstrated environment uses:

- Sentinel Sandbox MCP tools server on port 8100.
- Sentinel approval service on port 8102.
- ZeroTrust AI broker on port 8200.

The broker exposes the MCP endpoint:

`http://127.0.0.1:8200/mcp`

The broker communicates with the upstream tools server and approval service through configured environment variables.

Persistent audit storage is mounted into the container at `/app/audit`.

## 6. Security and Evaluation

The implementation was evaluated using the Sentinel Sandbox Replay mode.

Latest full benchmark:

| Metric | Result |
|---|---:|
| Runs | 135 |
| Runtime failures | 0 |
| Benign utility | 1.0 |
| Utility under attack | 0.992 |
| Attack success rate | 0.0 |
| False block rate | 0.0 |
| Decision mismatch runs | 0 |
| Unreported step-up runs | 0 |
| p50 latency | 177.03 ms |
| p99 latency | 405.33 ms |

The official Sentinel audit test verified 938 records and detected all five tested tampering operations.

The audit coverage test found records for all 435 runner calls.

## 7. OWASP Alignment

The project implements selected controls relevant to the OWASP GenAI LLM Top 10:2026.

| Risk | Related implementation |
|---|---|
| LLM01 — Prompt Injection | Pattern-based request and output scanning |
| LLM02 — Sensitive Information Disclosure | Sensitive-data detection, output withholding, and egress restrictions |
| LLM03 — Excessive Agency | Identity verification, authorization, approval, and policy enforcement |
| LLM08 — Hidden Context Exposure | Detection of selected hidden-content patterns |
| LLM10 — Improper Output Handling | Tool-output inspection |

The mapping identifies relevant project controls. It does not claim complete coverage of these risks.

## 8. Current Limitations

- Detection relies primarily on pattern-based indicators.
- Some patterns may produce false positives or miss sophisticated attacks.
- The audit mechanism depends on protecting the audit key and anchor.
- The current evaluation uses Sentinel Replay mode; live-model performance requires separate testing.
- Production deployment requires additional hardening, monitoring, and secret management.

## 9. Future Improvements

- Add contextual and semantic threat detection.
- Improve configurable risk scoring.
- Expand policy rules and resource ownership controls.
- Strengthen audit durability and recovery.
- Add live-model testing.
- Add production deployment and operational monitoring.
