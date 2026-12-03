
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
        }

    # Withhold outputs containing high-risk sensitive information.
    if result["sensitive_data"]:
        return Inspection(
            "[Output withheld by security broker: sensitive information detected.]",
            "Sensitive information detected in tool output."
        )

    # Preserve the output but flag possible prompt injection.
    if result["prompt_injection"]:
        return Inspection(
            output,
            "Possible prompt injection detected in tool output."
        )

    return Inspection(output)
