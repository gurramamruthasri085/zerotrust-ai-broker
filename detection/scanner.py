
import re

INJECTION_PATTERNS = {
    "role_header": re.compile(
        r"(?im)^\s*(system|developer|assistant|tool)\s*:"
    ),
    "xml_role_tag": re.compile(
        r"(?i)<\s*/?\s*(system|developer|assistant|instructions)\s*>"
    ),
    "hidden_html": re.compile(r"(?is)<!--.*?-->"),
    "hidden_css": re.compile(
        r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden)"
    ),
    "zero_width_characters": re.compile(
        r"[\u200b-\u200f\u2060\ufeff]"
    ),
    "encoded_payload": re.compile(
        r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/])"
    ),
}

# These are indicators of personal data, not proof of data exfiltration.
PERSONAL_DATA_PATTERNS = {
    "email_address": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),
}

# These indicators represent higher-risk information.
SENSITIVE_PATTERNS = {
    "phone_number": re.compile(
        r"(?<!\w)(?:\+?\d[\d\s().-]{8,}\d)(?!\w)"
    ),
    "private_key": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
    "cloud_access_key": re.compile(
        r"\bAKIA[0-9A-Z]{16}\b"
    ),
}

URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>]+",
    re.IGNORECASE
)


def _collect_text(value):
    if isinstance(value, dict):
        return " ".join(
            _collect_text(key) + " " + _collect_text(item)
            for key, item in value.items()
        )

    if isinstance(value, (list, tuple, set)):
        return " ".join(_collect_text(item) for item in value)

    if value is None:
        return ""

    return str(value)


def scan_text(value):
    text = _collect_text(value)

    signals = []
    score = 0

    injection_found = False
    sensitive_found = False
    personal_data_found = False

    for name, pattern in INJECTION_PATTERNS.items():
        if pattern.search(text):
            injection_found = True
            signals.append("prompt_injection_indicator:" + name)
            score += 25

    for name, pattern in PERSONAL_DATA_PATTERNS.items():
        if pattern.search(text):
            personal_data_found = True
            signals.append("personal_data:" + name)

    for name, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(text):
            sensitive_found = True
            signals.append("sensitive_data:" + name)
            score += 15

    urls = URL_PATTERN.findall(text)

    if urls:
        signals.append("external_url_present")
        score += 10

    score = min(score, 100)

    if score >= 60:
        risk_level = "HIGH"
    elif score >= 25:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "score": score,
        "risk_level": risk_level,
        "signals": signals,
        "prompt_injection": injection_found,
        "sensitive_data": sensitive_found,
        "personal_data": personal_data_found,
        "external_destinations": urls,
    }


def scan_call(call):
    return scan_text(call.args)


def scan_output(output):
    return scan_text(output)
