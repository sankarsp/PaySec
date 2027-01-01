"""Risk-based triage: decides how deep the review of an application should go."""

QUESTIONS = [
    {"id": "internet", "section": "What the app is and does", "text": "Customer-facing / works outside the bank network (internet-exposed)", "weight": 3},
    {"id": "payments", "section": "What the app is and does", "text": "Can start or approve payments, or change beneficiaries or limits", "weight": 4},
    {"id": "pci", "section": "Data protection", "text": "Processes card or payment data (PCI DSS scope)", "weight": 3},
    {"id": "pii", "section": "Data protection", "text": "Stores or processes PII / sensitive customer data", "weight": 2},
    {"id": "keys", "section": "Data protection", "text": "Encryption keys or secrets kept in the app or config (not an HSM / KMS / vault)", "weight": 2},
    {"id": "login", "section": "Login and access", "text": "Custom-built login or session handling (not the bank's standard SSO / identity provider)", "weight": 2},
    {"id": "admin", "section": "Login and access", "text": "Admin or privileged functions reachable from the internet", "weight": 3},
    {"id": "thirdparty", "section": "Third parties and interfaces", "text": "Uses third-party APIs or SaaS that handle customer or payment data", "weight": 1},
    {"id": "mobile", "section": "Third parties and interfaces", "text": "Has a mobile app (iOS / Android)", "weight": 1},
    {"id": "eol", "section": "Environment readiness", "text": "Runs on end-of-life parts (unsupported OS, framework or runtime)", "weight": 2},
    {"id": "change", "section": "Environment readiness", "text": "Major change or new launch this cycle", "weight": 2},
    {"id": "open", "section": "Environment readiness", "text": "Open high / critical findings from before", "weight": 2},
    {"id": "audit", "section": "Environment readiness", "text": "In regulatory or audit scope", "weight": 2},
]


def tier(answers: dict) -> tuple[str, int]:
    score = sum(q["weight"] for q in QUESTIONS if answers.get(q["id"]))
    if score >= 12 or (answers.get("payments") and answers.get("internet")):
        return "Tier 1 · full review: automated scan + full Security Test with an independent penetration test, every release", score
    if score >= 6:
        return "Tier 2 · automated scan every release + Security Test every year", score
    return "Tier 3 · automated scan quarterly", score
