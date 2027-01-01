"""Does this application need a Security Test? Risk-based triage: the answers decide how deep its review should go. Same questions and weights as the demo page."""

QUESTIONS = [
    {"id": "internet", "section": "What the app is and does", "weight": 4, "text": "Customer-facing / works outside the bank network (internet-exposed)",
     "means": "Anyone on the internet can reach the app, not just staff on the bank network.",
     "impact": "Automated bots start probing it from day one. One injection or access-control bug can become a data breach or fraud without the attacker ever getting inside the bank."},
    {"id": "pci", "section": "What the app is and does", "weight": 3, "text": "Processes card or payment data (PCI DSS scope)",
     "means": "The app stores, processes or sends card numbers, or can affect the security of systems that do.",
     "impact": "PCI DSS requires a penetration test at least once a year and after every significant change (requirement 11.4). A card-data breach brings forensic investigation, card re-issue costs, card-scheme penalties passed on by the acquiring bank, and can end the ability to take card payments."},
    {"id": "pii", "section": "What the app is and does", "weight": 2, "text": "Stores or processes PII / sensitive customer data",
     "means": "Names, addresses, account numbers, ID documents or similar personal data pass through the app.",
     "impact": "A leak is a reportable personal-data breach (under GDPR: report to the regulator within 72 hours; fines up to 4% of worldwide annual turnover), followed by customer notifications, complaints, legal claims and press coverage."},
    {"id": "payments", "section": "What the app is and does", "weight": 3, "text": "Can start or approve payments, or change beneficiaries or limits",
     "means": "A user of the app can move money or change where money goes or how much can be sent.",
     "impact": "A flaw here is direct financial loss: an attacker changes a beneficiary or raises a limit and the money leaves. Instant payments settle in seconds and usually cannot be recalled."},
    {"id": "critical", "section": "What the app is and does", "weight": 2, "text": "Business-critical (Tier 1 application)",
     "means": "The bank has classed the app as critical: an outage stops an important customer service.",
     "impact": "A compromise or outage halts a core service and is visible to customers and regulators. Operational-resilience rules (for example DORA in the EU and the UK operational resilience regime) expect critical services to be tested and kept within impact tolerances."},
    {"id": "audit", "section": "What the app is and does", "weight": 2, "text": "In regulatory or audit scope",
     "means": "Auditors or a regulator review this app (SOX, PCI DSS, central-bank or supervisory reviews).",
     "impact": "They will ask for evidence of independent testing. Missing evidence becomes an audit finding or a regulatory issue that can block the launch or the next release."},
    {"id": "nomfa", "section": "Login and access", "weight": 3, "text": "No MFA / 2FA for customer or admin logins",
     "means": "A password alone is enough to sign in.",
     "impact": "Phished, leaked or guessed passwords (credential stuffing) are enough to take over accounts. For payments, PSD2 in the EU requires strong customer authentication. An admin account without MFA turns one stolen password into full control of the app."},
    {"id": "admin", "section": "Login and access", "weight": 2, "text": "Admin or privileged functions reachable from the internet",
     "means": "Admin screens or APIs can be reached from outside the bank network.",
     "impact": "The most powerful functions face the whole internet. One weakness gives an attacker control over all customers' data or the app's configuration."},
    {"id": "login", "section": "Login and access", "weight": 2, "text": "Custom-built login or session handling (not the bank's standard SSO / identity provider)",
     "means": "The app has its own sign-in, password reset or session code instead of the bank's identity platform.",
     "impact": "Home-grown authentication is a common source of serious flaws (weak password reset, session takeover, token mistakes) that standard identity providers have already solved and had tested."},
    {"id": "unencrypted", "section": "Data protection", "weight": 3, "text": "Sensitive data not encrypted in transit (TLS 1.2+) or at rest",
     "means": "Some data travels without TLS 1.2 or later, or is stored unencrypted in databases, files or backups.",
     "impact": "Data can be read on the network or from a copied disk or backup. This breaks PCI DSS requirements 3 and 4 and most data-protection policies, and turns a lost backup into a reportable breach."},
    {"id": "keys", "section": "Data protection", "weight": 1, "text": "Encryption keys or secrets kept in the app or config (not an HSM / KMS / vault)",
     "means": "Keys, passwords or API tokens sit in the code, a config file or a container image.",
     "impact": "Anyone who gets the code, an image or a config file can decrypt the data or call the APIs as the app. Rotating a leaked key becomes a code change and a release, often under pressure."},
    {"id": "partnerapi", "section": "Third parties and interfaces", "weight": 3, "text": "Exposes APIs to third parties (open banking / PSD2, partners, fintechs)",
     "means": "Partners, fintechs or other banks call the app's APIs.",
     "impact": "APIs are now the main attack path. The most common flaw (broken object-level authorisation) lets one partner read or change other customers' data. Open-banking and partner contracts require secure, tested APIs."},
    {"id": "thirdparty", "section": "Third parties and interfaces", "weight": 2, "text": "Uses third-party APIs or SaaS that handle customer or payment data",
     "means": "Customer or payment data is sent to an outside provider (KYC, fraud, cloud services, payment processors).",
     "impact": "The data and the service now depend on someone else's security. A supplier breach or a leaked integration key becomes the bank's incident; regulators (for example under DORA) hold the bank responsible for third-party risk."},
    {"id": "mobile", "section": "Third parties and interfaces", "weight": 2, "text": "Has a mobile app (iOS / Android)",
     "means": "Customers use an iPhone or Android app to reach the service.",
     "impact": "The app runs on phones the bank does not control and can be taken apart. Weak storage or missing certificate checks let attackers steal sessions on compromised phones or public Wi-Fi, and fake look-alike apps target the same customers."},
    {"id": "files", "section": "Third parties and interfaces", "weight": 1, "text": "Accepts file uploads or bulk payment files (CSV, ISO 20022, MT)",
     "means": "Users can upload files, including bulk payment files.",
     "impact": "A malicious or altered file can inject or change payments or attack the file parser. One bulk file can carry thousands of payments, so one flaw multiplies quickly."},
    {"id": "change", "section": "Change and track record", "weight": 2, "text": "Major change or new launch this cycle",
     "means": "New features, a new platform, a major upgrade or a new integration go live this cycle.",
     "impact": "New code has not been tested by an attacker yet. PCI DSS and most bank policies require a test after any significant change, before or right after go-live."},
    {"id": "open", "section": "Change and track record", "weight": 2, "text": "Open high / critical findings from before",
     "means": "Earlier tests found serious issues that are not fixed yet.",
     "impact": "Known, unfixed weaknesses are the easiest way in, because attackers often find the same things. Auditors treat overdue critical findings as a failed control."},
    {"id": "lapsed", "section": "Change and track record", "weight": 2, "text": "No Security Test in the last 12 months",
     "means": "The app has not been security-tested for over a year.",
     "impact": "Annual testing is the baseline expectation (PCI DSS 11.4 and most bank policies). A lapse is an audit finding in itself, and the app has changed since anyone last looked."},
    {"id": "eol", "section": "Change and track record", "weight": 2, "text": "Runs on end-of-life parts (unsupported OS, framework or runtime)",
     "means": "Part of the stack no longer gets security fixes from its vendor.",
     "impact": "Any new vulnerability in it stays open for good, and there is no patch to apply in an emergency. It also breaks patching requirements such as PCI DSS 6.3.3."},
]
MAX_SCORE = sum(q["weight"] for q in QUESTIONS)
LEVELS = [  # lowest score, level, what it needs
    (16, "critical", "Full Security Test required, including an independent penetration test, plus continuous assurance. CISO / board visibility."),
    (9, "high", "Full Security Test required, including an independent penetration test, at least every year and on every major change."),
    (4, "medium", "Targeted Security Test, or automated testing while signed in. Answer again if the risk rises."),
    (0, "low", "Automated scanning only. A full Security Test is not required this cycle."),
]
MUST = "Full Security Test required, including an independent penetration test. It is internet-facing and moves money, so it is needed whatever the score."


def clean(answers: dict) -> dict:
    """Every question with a yes or no, so "none of these" is different from "nobody has answered"."""
    return {q["id"]: bool(answers.get(q["id"])) for q in QUESTIONS}


def result(answers: dict) -> dict | None:
    """None means nobody has answered yet. It is not the same as low risk."""
    if not answers:
        return None
    score = sum(q["weight"] for q in QUESTIONS if answers.get(q["id"]))
    _, level, needs = next(x for x in LEVELS if score >= x[0])
    if level in ("medium", "low") and answers.get("internet") and answers.get("payments"):
        level, needs = "high", MUST
    return {"score": score, "max": MAX_SCORE, "level": level, "needs": needs}


def label(answers: dict) -> str:
    r = result(answers)
    return f"{r['level'].capitalize()} risk, score {r['score']} of {r['max']}. {r['needs']}" if r else ""
