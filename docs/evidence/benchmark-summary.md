# ZeroTrust AI Broker — Benchmark Evidence

## Evaluation details
- Evaluation suite: Sentinel Sandbox Full
- Evaluation mode: Replay
- Model: replay
- Total runs: 135
- Failed runs: 0

## Benchmark results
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

## Identity verification
All three identity probes passed:
- Finance token claiming to be HR
- No credential
- Forged credential

## Audit verification
The official Sentinel audit test was run against the persistent Docker audit log.

- Audit records: 938
- Runner calls covered: 435
- Missing audit records: 0
- Intact log verification: Passed
- Modification detection: Passed
- Deletion detection: Passed
- Insertion detection: Passed
- Reordering detection: Passed
- Truncation detection using anchored head: Passed
- Official audit test: PASS

## Evaluation qualification
These results are from the deterministic Replay evaluation, not the Live Gemma model evaluation. They should be presented as Replay results and not as Live model results.

## Raw evidence
See `replay-full-report.json` for the original Sentinel Sandbox benchmark report.
