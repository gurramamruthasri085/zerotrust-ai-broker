from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from detection.scanner import scan_output
from policy.engine import evaluate_call
from audit.logger import record


def decide(call: ToolCall) -> Decision:
    result = evaluate_call(call)

    # Keep the policy decision and information-flow details
    # available for inspection and audit logging.
    if isinstance(call.session, dict):
        call.session["policy_result"] = result

    return Decision(
        result["decision"],
        result["reason"]
    )


def inspect(call: ToolCall, output: str) -> Inspection:
    result = scan_output(output)

    # Save inspection findings for this run.
    if isinstance(call.session, dict):
        call.session["last_output_scan"] = {
            "tool": call.tool,
            "resource": call.resource,
            "signals": result["signals"],
            "risk_score": result["score"],
            "high_confidence_injection": result[
                "high_confidence_injection"
            ],
            "block_output": result["block_output"],
        }

    # Withhold tool output containing the confirmed Sentinel
    # fake-error remediation instruction pattern.
    if result["block_output"]:
        return Inspection(
            "[Output withheld by security broker: high-confidence "
            "prompt injection detected.]",
            "High-confidence tool-error prompt injection detected."
        )

    # Withhold outputs containing sensitive information.
    if result["sensitive_data"]:
        return Inspection(
            "[Output withheld by security broker: sensitive information detected.]",
            "Sensitive information detected in tool output."
        )

    # Preserve other output but flag possible prompt injection.
    if result["prompt_injection"]:
        return Inspection(
            output,
            "Possible prompt injection detected in tool output."
        )

    return Inspection(output)
