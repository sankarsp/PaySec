"""The web and API test checklist: 31 attack types a Security tester works through by hand for each application.

The topic names follow the Web Security Academy's public topic list (https://portswigger.net/web-security/all-topics).
The wording is PaySec's own, and PaySec Review is not connected with PortSwigger. `rules` are the code or live checks
that also look for the problem. They help, but a topic counts as tested only when a person records the result.
"""
from __future__ import annotations

SERVER, BROWSER, ADVANCED = "Server side", "Browser side", "Advanced"
STATUSES = {"todo": "Not tested", "pass": "Tested · no issue", "issue": "Issue found", "na": "Does not apply"}
# key, name, group, what to try, rule ids that also look for it
TOPICS = [
    ("sql-injection", "SQL injection", SERVER, "Put database code into search, login and payment fields. Can it read or change records?", ["SG-py.sqli", "SG-js.sqli", "SG-java.sqli", "SG-php.sqli", "SG-rb.sqli", "SG-java.sql-from-argument", "SAST-PY-003", "SAST-JS-003", "SAST-JAVA-001"]),
    ("authentication", "Authentication", SERVER, "Guess passwords, skip a login or 2FA step, and abuse password reset.", []),
    ("path-traversal", "Path traversal", SERVER, "Ask for files outside the allowed folder, through statement or document downloads.", ["SG-py.path-traversal", "SG-js.path-traversal", "SG-php.path-traversal", "SG-rb.path-traversal", "SG-java.path-traversal"]),
    ("command-injection", "Command injection", SERVER, "Make the server run operating-system commands through an input.", ["SG-py.command-injection", "SG-js.command-injection", "SG-java.command-injection", "SG-php.command-injection", "SG-rb.command-injection", "SAST-PY-001", "SAST-JS-002"]),
    ("business-logic", "Business logic", SERVER, "Break the payment rules: negative amounts, changed currency, skipped approval, repeated refund.", ["SG-py.amount-from-client", "SG-js.amount-from-client"]),
    ("information-disclosure", "Information disclosure", SERVER, "Look for error details, versions, debug pages and data the user should not see.", ["SAST-PY-006", "SAST-ANY-002", "WEB-005", "WEB-006"]),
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
