"""The 19 review areas, and how each one is covered. The single list used by the screens, the API and the tests."""
from __future__ import annotations

AUTO, HAND = "automated", "by hand"
# name, how it is covered, which check (or "url" for the live check), what is looked at
AREAS = [
    ("SAST", AUTO, "code", "Injection, unsafe deserialisation, weak crypto, card data in code or logs"),
    ("Passwords", AUTO, "passwords", "Passwords and master keys written in code or settings"),
    ("Secrets", AUTO, "passwords", "Cloud, payment-provider, GitHub and chat keys"),
    ("SCA", AUTO, "third_party", "Open-source packages with published weaknesses, and the SBOM"),
    ("Third-party", AUTO, "third_party", "Outside packages in Java, Node, Python and Go projects"),
    ("Malware", AUTO, "third_party", "Known fake packages, and names that copy a popular package"),
    ("Container", AUTO, "infra", "Root user, unpinned images, secrets in builds, privileged containers"),
    ("IaC", AUTO, "infra", "Terraform, CloudFormation and Kubernetes files"),
    ("Cloud", AUTO, "infra", "Open firewalls, wide access rights, missing encryption or logging, from the set-up files"),
    ("S3 access", AUTO, "infra", "Public buckets, from the set-up files"),
    ("GitHub", AUTO, "github", "Workflows that leak secrets or run untrusted code"),
    ("Mobile", AUTO, "mobile", "Android and iOS settings and storage, from the app's files"),
    ("HTTPS", AUTO, "url", "Certificate, TLS versions, security headers, cookies and CORS on a live address"),
    ("DAST & API", HAND, "", "Attacking the running app and its APIs, e.g. opening another customer's payment"),
    ("2FA", HAND, "", "Skipping, guessing or re-using sign-in and approval codes"),
    ("Data localization", HAND, "", "Whether payment data stays in the country it must stay in"),
    ("Runtime", HAND, "", "Protection and alerts while the app is running"),
    ("On-prem", HAND, "", "Servers, networks, message queues and batch hosts. Nessus and Nmap results can be imported"),
    ("Legacy", HAND, "", "Mainframe, batch jobs, SFTP and old gateways"),
]
NAMES = [a[0] for a in AREAS]


def as_dicts() -> list[dict]:
    return [{"name": n, "how": h, "check": c, "covers": t} for n, h, c, t in AREAS]
