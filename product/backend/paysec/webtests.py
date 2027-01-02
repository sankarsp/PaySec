"""The web and API tests: 31 attack types. A scan fills in the ones it has a check for; a Security tester adds the rest.

The topic names follow the Web Security Academy's public topic list (https://portswigger.net/web-security/all-topics).
The wording is PaySec's own, and PaySec Review is not connected with PortSwigger. `rules` are the code or live checks
that look for the problem. A scan result is always shown as a scan result, never as a test done by a person.
"""
from __future__ import annotations

from pathlib import PurePath

SERVER, BROWSER, ADVANCED = "Server side", "Browser side", "Advanced"
STATUSES = {"pass": "Tested · no issue", "issue": "Issue found", "na": "Does not apply"}
# key, name, group, what to try, rule ids that also look for it
TOPICS = [
    ("sql-injection", "SQL injection", SERVER, "Put database code into search, login and payment fields. Can it read or change records?", ["SG-py.sqli", "SG-js.sqli", "SG-java.sqli", "SG-php.sqli", "SG-rb.sqli", "SG-java.sql-from-argument", "SAST-PY-003", "SAST-JS-003", "SAST-JAVA-001"]),
    ("authentication", "Authentication", SERVER, "Guess passwords, skip a login or 2FA step, and abuse password reset.", []),
    ("path-traversal", "Path traversal", SERVER, "Ask for files outside the allowed folder, through statement or document downloads.", ["SG-py.path-traversal", "SG-js.path-traversal", "SG-php.path-traversal", "SG-rb.path-traversal", "SG-java.path-traversal"]),
    ("command-injection", "Command injection", SERVER, "Make the server run operating-system commands through an input.", ["SG-py.command-injection", "SG-js.command-injection", "SG-java.command-injection", "SG-php.command-injection", "SG-rb.command-injection", "SAST-PY-001", "SAST-JS-002"]),
    ("business-logic", "Business logic", SERVER, "Break the payment rules: negative amounts, changed currency, skipped approval, repeated refund.", ["SG-py.amount-from-client", "SG-js.amount-from-client"]),
    ("information-disclosure", "Information disclosure", SERVER, "Look for error details, versions, debug pages and data the user should not see.", ["SAST-PY-006", "SAST-ANY-002", "WEB-005", "WEB-006", "WEB-015"]),
    ("access-control", "Access control", SERVER, "Open another customer's payment or an admin function by changing an id or address.", []),
    ("file-upload", "File upload", SERVER, "Upload scripts, oversized files or false file types in place of a document.", []),
    ("race-conditions", "Race conditions", SERVER, "Send the same payment, refund or limit change many times at once.", []),
    ("ssrf", "Server-side request forgery (SSRF)", SERVER, "Make the server call internal systems or the cloud metadata address.", ["SG-py.ssrf", "SG-js.ssrf", "SG-java.ssrf"]),
    ("xxe", "XML external entities (XXE)", SERVER, "Send XML, such as a payment file, that pulls in files or addresses from the server.", ["SAST-ANY-010"]),
    ("nosql-injection", "NoSQL injection", SERVER, "Send query operators to a document database to skip a check.", ["SAST-JS-010", "SG-js.nosql"]),
    ("api-testing", "API testing", SERVER, "Find hidden endpoints and fields, unused methods and missing limits.", []),
    ("web-cache-deception", "Web cache deception", SERVER, "Trick a cache into keeping a page with someone's private data.", []),
    ("xss", "Cross-site scripting (XSS)", BROWSER, "Get your script to run in another user's browser, for example through a payment reference.", ["SAST-JS-004", "SAST-JS-013", "SG-php.xss", "SG-py.xss", "SG-js.xss"]),
    ("csrf", "Cross-site request forgery (CSRF)", BROWSER, "Make a signed-in user's browser send a payment they did not ask for.", ["SAST-ANY-011"]),
    ("cors", "Cross-origin sharing (CORS)", BROWSER, "Check whether another website can read this application's data.", ["SAST-JS-007", "WEB-008"]),
    ("clickjacking", "Clickjacking", BROWSER, "Hide the page inside another site so the user clicks Approve without knowing.", ["WEB-H-X-FRAME-"]),
    ("dom-based", "DOM-based weaknesses", BROWSER, "Follow data from the address bar or messages into the page's own scripts.", ["SAST-JS-004", "SG-js.open-redirect"]),
    ("websockets", "WebSockets", BROWSER, "Change live messages, and open a connection from another site.", []),
    ("deserialization", "Unsafe deserialisation", ADVANCED, "Send altered objects in cookies, queues or files to run code.", ["SG-py.deserialisation", "SG-java.deserialisation", "SG-php.deserialisation", "SG-rb.deserialisation", "SAST-PY-002", "SAST-JAVA-002", "SAST-JS-014"]),
    ("mcp", "MCP servers", ADVANCED, "Check the tools an AI assistant can call: who may call them, and with whose rights.", []),
    ("llm", "AI and LLM features", ADVANCED, "Give an AI feature hidden instructions. Can it leak data or start an action?", []),
    ("graphql", "GraphQL APIs", ADVANCED, "Read the full schema, reach hidden fields, and batch requests to avoid limits.", ["SAST-ANY-012"]),
    ("ssti", "Server-side template injection", ADVANCED, "Put template code into names, emails or letters that the server fills in.", ["SAST-PY-010", "SG-py.template-injection"]),
    ("cache-poisoning", "Web cache poisoning", ADVANCED, "Make a cache store a harmful answer and serve it to everyone.", []),
    ("host-header", "Host header attacks", ADVANCED, "Change the Host header. Does a password-reset link point to your site?", ["SAST-JS-011"]),
    ("request-smuggling", "Request smuggling", ADVANCED, "Send requests the front and back servers read differently. Test systems only: this can affect other users.", []),
    ("oauth", "OAuth sign-in", ADVANCED, "Change the return address, state and scopes in single sign-on and open banking consent.", []),
    ("jwt", "JWT attacks", ADVANCED, "Change a token, remove its signature or swap its key. Is it still accepted?", ["SAST-JS-006", "SAST-PY-011"]),
    ("prototype-pollution", "Prototype pollution", ADVANCED, "Send special field names that change how JavaScript objects behave.", ["SAST-JS-012"]),
]
KEYS = {t[0]: t for t in TOPICS}


def as_dicts() -> list[dict]:
    return [{"key": k, "name": n, "group": g, "try": t, "scanned": bool(r)} for k, n, g, t, r in TOPICS]


# Which languages each check can read. "Nothing found" is only said about code a check has really read.
LANGS = {"py": "Python", "js": "JavaScript", "java": "Java", "kt": "Kotlin", "php": "PHP", "rb": "Ruby", "cs": "C#", "go": "Go"}
_EXT = {".py": "py", **dict.fromkeys((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"), "js"), ".java": "java", ".kt": "kt", ".php": "php", ".rb": "rb", ".cs": "cs", ".go": "go"}
_ANY = {"SAST-ANY-002": set(LANGS), "SAST-ANY-010": {"py", "js", "java", "kt", "cs"}, "SAST-ANY-011": {"py", "java", "kt"}, "SAST-ANY-012": {"py", "js"}}


def languages(names) -> list[str]:
    return sorted({_EXT[x] for n in names if (x := PurePath(n).suffix.lower()) in _EXT})


def reads(rule: str) -> set[str]:
    """The languages a code rule reads. Empty for a check of the live website."""
    if rule in _ANY:
        return _ANY[rule]
    kind, _, rest = rule.partition("-")
    if kind == "SG":
        return {rest.split(".")[0]}
    return {"PY": {"py"}, "JS": {"js"}, "JAVA": {"java", "kt"}}[rest.split("-")[0]] if kind == "SAST" else set()


def auto(key: str, n_open: int, n_closed: int, code: dict | None, site: bool) -> dict:
    """What the scans say about one attack type. code is {"langs", "semgrep"} for the newest code scan that ran the code check, or None.
    found: an open finding. clear: a check ran and nothing is open. waiting: a check exists but has not run. person: PaySec has no check for it."""
    rules = KEYS[key][4]
    live = [r for r in rules if not reads(r)]
    if n_open:
        return {"state": "found", "label": f"Scan found {n_open}", "why": ""}
    if not rules:
        return {"state": "person", "label": "Needs a person", "why": "PaySec has no automatic check for this one."}
    done, left = set(), set()
    if code and code["langs"] is not None:
        for r in rules:
            if not r.startswith("SG-") or code["semgrep"]:
                done |= reads(r) & set(code["langs"])
        left = set(code["langs"]) - done
    names = lambda ls: ", ".join(LANGS[x] for x in LANGS if x in ls)
    if done or (live and site):
        where = " and ".join(([f"the {names(done)} code"] if done else []) + (["the live website"] if live and site else []))
        gap = f" There is no check for the {names(left)} code." if left and len(live) < len(rules) else ""
        return {"state": "clear", "label": "Scanned, nothing open" if n_closed else "Scanned, nothing found", "why": f"Looked at {where}.{gap}"}
    if live and len(live) == len(rules):
        return {"state": "waiting", "label": "Not scanned yet", "why": "Run a website check: New scan, then Live URL."}
    if not code:
        return {"state": "waiting", "label": "Not scanned yet", "why": "Run a code scan with the code check on."}
    if code["langs"] is None:
        return {"state": "waiting", "label": "Not scanned yet", "why": "The last scan was made by an older version. Scan again to fill this in."}
    could = set().union(*map(reads, rules)) & set(code["langs"])
    if could:
        return {"state": "waiting", "label": "Not scanned yet", "why": "The Semgrep engine did not run in the last scan."}
    return {"state": "person", "label": "Needs a person", "why": f"There is no automatic check for {names(code['langs'])} code." if code["langs"] else "The last scan had no code that this check can read."}


def tally(rows: list[dict]) -> dict:
    """How many have a person's result, only a scan result, or nothing yet."""
    hand = sum(t["status"] != "todo" for t in rows)
    scan = sum(t["status"] == "todo" and t["scan"]["state"] in ("found", "clear") for t in rows)
    return {"hand": hand, "scan": scan, "left": len(rows) - hand - scan}
