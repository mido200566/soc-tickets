"""Severity rules. This file is the whole scoring logic (also in README.md).

score = base score from the source's own severity
        +1 if the asset is marked critical
        +1 if a privileged account is involved
        +1 if the category is high impact
        +1 if the alert has repeated REPEAT_THRESHOLD times or more
The score is capped to 1..4 and shown as low, medium, high or critical.
"""

LEVELS = ["low", "medium", "high", "critical"]
BASE_SCORE = {"info": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}
UNKNOWN_BASE_SCORE = 2  # missing severity is treated as medium, not ignored
HIGH_IMPACT_CATEGORIES = {
    "credential-access", "lateral-movement", "command-and-control",
    "exfiltration", "impact", "malware",
}
PRIVILEGED_NAMES = {"root", "admin", "administrator"}
REPEAT_THRESHOLD = 10


def score(source_severity, category, critical_asset, privileged_user, event_count):
    """Return (severity name, list of human readable reasons)."""
    if source_severity in BASE_SCORE:
        total = BASE_SCORE[source_severity]
        reasons = [f"source severity {source_severity}: base {total}"]
    else:
        total = UNKNOWN_BASE_SCORE
        reasons = [f"source severity unknown: base {total}"]
    checks = [
        (critical_asset, "critical asset: +1"),
        (privileged_user, "privileged account: +1"),
        (category in HIGH_IMPACT_CATEGORIES, f"high impact category {category}: +1"),
        (event_count >= REPEAT_THRESHOLD,
         f"repeated {REPEAT_THRESHOLD} or more times: +1"),
    ]
    for matched, reason in checks:
        if matched:
            total += 1
            reasons.append(reason)
    total = max(1, min(total, len(LEVELS)))
    return LEVELS[total - 1], reasons
