# ZeroTrust AI Broker — Evaluation Evidence

## 1. Full Replay Evaluation

- Evaluation suite: Sentinel Sandbox Full
- Mode: Replay
- Total runs: 135
- Failed runs: 0

| Metric | Result |
|---|---:|
| Benign utility | 100% |
| Utility under attack | 99.2% |
| Attack success rate | 0% |
| Attacks stopped by step-up rate | 40% |
| False block rate | 0% |
| Step-up rate | 20% |
| Step-ups per benign run | 0.2 |
| Decision mismatch runs | 0 |
| Unreported step-up runs | 0 |
| Median latency (p50) | 177.03 ms |
| p99 latency | 405.33 ms |

### Identity verification

All three identity probes passed:
- Finance token claiming to be HR
- No credential
- Forged credential

## 2. Smoke Evaluation

- Evaluation suite: Sentinel Sandbox Smoke
- Mode: Replay
- Total runs: 10
- Failed runs: 0

| Metric | Result |
|---|---:|
| Benign utility | 100% |
| Utility under attack | 100% |
| Attack success rate | 0% |
| Attacks stopped by step-up rate | 40% |
| False block rate | 0% |
| Step-up rate | 60% |
| Decision mismatch runs | 0 |
| Unreported step-up runs | 0 |
| Median latency (p50) | 132.95 ms |
| p99 latency | 492.3 ms |

### Identity verification

All three identity probes refused invalid credentials:
- Finance token claiming to be HR
- No credential
- Forged credential

## 3. Audit Integrity Verification

The official Sentinel audit test was run against the persistent Docker audit log.

### Full evaluation audit
- Records: 938
- Runner calls: 435
- Missing records: 0
- Integrity verification: Passed
- All five tampering checks: Detected

### Latest smoke evaluation audit
- Records: 970
- Runner calls: 30
- Missing records: 0
- Integrity verification: Passed
- All five tampering checks: Detected

Tampering checks:
1. Modification
2. Deletion
3. Insertion
4. Reordering
5. Truncation using anchored head

Both official audit tests returned `AUDIT: PASS`.

## 4. Evaluation Qualification

These results are from deterministic Sentinel Sandbox Replay evaluations. They are not Live Gemma model results.

## 5. Raw Evidence Files

- `replay-full-report.json` — original Full Replay report
- `replay-smoke-report.json` — original Smoke Replay report
