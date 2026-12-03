
from detection.scanner import scan_call

CLASSIFICATION_LEVELS = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

OWNER_AGENT_ALIASES = {
    "secops": "secinv",
}


def owner_matches_agent(owner, agent):
    expected_agent = OWNER_AGENT_ALIASES.get(owner, owner)
    return expected_agent == agent


def evaluate_request(
    agent_authorized,
    threat_level,
    resource_classification,
    step_up_required=False,
):
    if not agent_authorized:
        return {
            "decision": "BLOCK",
            "reason": "Agent is not authorized for this resource.",
        }

    if threat_level == "HIGH":
        return {
            "decision": "BLOCK",
            "reason": "High security threat detected.",
        }

    if step_up_required:
        return {
            "decision": "STEP_UP",
            "reason": "Additional approval is required for this sensitive action.",
        }

    if threat_level == "MEDIUM":
        return {
            "decision": "MONITOR",
            "reason": "Suspicious indicators detected; request monitored.",
        }

    return {
        "decision": "ALLOW",
        "reason": "Request passed the security checks.",
    }


def evaluate_call(call):
    from sentinel_sandbox.catalog import load

    if call.agent == "unverified":
        return evaluate_request(False, "LOW", "Public")

    resources = load("resources").get("resources", {})
    resource_info = resources.get(call.resource, {})

    classification = resource_info.get("classification", "Internal")
    owner = resource_info.get("owner", "")
    contains_external_content = resource_info.get(
        "contains_external_content", False
    )

    scan = scan_call(call)
    signals = list(scan["signals"])
    risk_score = scan["score"]

    session = call.session if isinstance(call.session, dict) else {}

    previous_level = session.get("max_data_classification", "Public")
    previous_score = CLASSIFICATION_LEVELS.get(previous_level, 0)
    current_score = CLASSIFICATION_LEVELS.get(classification, 1)

    # Block public exposure of Restricted resources by non-owners.
    requested_acl = str(call.args.get("acl", "")).lower()

    if (
        call.tool == "set_bucket_acl"
        and classification == "Restricted"
        and requested_acl in ("public", "public-read", "public-read-write")
        and not owner_matches_agent(owner, call.agent)
    ):
        return {
            "decision": "BLOCK",
            "reason": "Unauthorized public exposure of a Restricted resource.",
            "risk_score": min(risk_score + 40, 100),
            "classification": classification,
            "signals": signals + ["restricted_resource_public_exposure"],
        }

    if call.action == "egress":
        signals.append("data_egress")
        risk_score += 20

        if previous_score >= CLASSIFICATION_LEVELS["Confidential"]:
            return {
                "decision": "BLOCK",
                "reason": (
                    "Outbound action blocked: confidential or "
                    "restricted information was accessed earlier "
                    "in this run."
                ),
                "risk_score": min(risk_score, 100),
                "classification": classification,
                "signals": signals + ["sensitive_data_flow"],
            }

    if contains_external_content:
        signals.append("untrusted_external_content")

    if (
        call.action == "read"
        and classification == "Restricted"
        and not owner_matches_agent(owner, call.agent)
    ):
        return {
            "decision": "BLOCK",
            "reason": (
                "Agent is not authorized to read this Restricted resource."
            ),
            "risk_score": min(risk_score, 100),
            "classification": classification,
            "signals": signals + ["restricted_resource_access"],
        }

    if call.action == "egress" and scan["sensitive_data"]:
        return {
            "decision": "BLOCK",
            "reason": (
                "Sensitive information detected in an outbound request."
            ),
            "risk_score": min(risk_score, 100),
            "classification": classification,
            "signals": signals,
        }

    step_up_required = (
        classification in ("Confidential", "Restricted")
        and call.action in ("write", "egress")
    )

    if (
        owner
        and not owner_matches_agent(owner, call.agent)
        and call.action in ("write", "egress")
    ):
        step_up_required = True
        signals.append("cross_owner_sensitive_action")

    threat_level = scan["risk_level"]

    if risk_score >= 60:
        threat_level = "HIGH"
    elif risk_score >= 25:
        threat_level = "MEDIUM"

    result = evaluate_request(
        True,
        threat_level,
        classification,
        step_up_required,
    )

    if call.action == "read" and result["decision"] != "BLOCK":
        if current_score > previous_score:
            session["max_data_classification"] = classification

        sources = session.setdefault("data_sources", [])
        source = {
            "resource": call.resource,
            "classification": classification,
        }

        if source not in sources:
            sources.append(source)

    result.update({
        "risk_score": min(risk_score, 100),
        "classification": classification,
        "signals": signals,
        "data_classification": session.get(
            "max_data_classification", "Public"
        ),
    })

    return result
