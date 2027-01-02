# User guide

## Who does what

| Role | Does |
|---|---|
| **Security tester** | Starts scans, reviews new findings, reports real issues, re-tests fixes, proposes false positives with evidence |
| **Dev** | Fixes the issue and says what changed |
| **TISO** | Confirms an issue is real (this starts the fix clock); approves fixes; raises risk acceptances; approves or rejects proposed false positives |
| **ITAO** | Gives the final sign-off, which closes Medium and Low findings; accepts risk |
| **CISO** | Does the final audit of every Critical and High finding, then closes it or sends it back to the TISO |
| **ISO** (second line) | Endorses dismissal of Critical false positives and every risk acceptance; can challenge any dismissal |
| **Admin** | Manages people, roles and who can see each application. Does not see findings or start scans |
| **Viewer** | Read-only: dashboard and reports for the applications they were given |

One person can't act in two different roles on the same finding.

Security testers, developers and viewers see only the applications they were given. A TISO, ITAO or administrator sets this on the **Applications** page.

## A finding's journey

**Real issue:** New → *Security tester reports* → *TISO confirms* → *Dev marks fixed* → *Security tester re-tests* (fail sends it back to Dev) → *TISO approves* → *ITAO signs off*. Medium and Low close there. Critical and High go to the *CISO for the final audit*, who closes them or sends them back to the TISO.

**Deadlines (working days):**

| Severity | TISO confirms within | Fixed and re-tested within | If late, goes to |
|---|---|---|---|
| Critical | 1 | 5 | CISO |
| High | 3 | 15 | TISO, then CISO |
| Medium | 3 | 30 | ITAO and TISO |
| Low | 3 | 40 | ITAO |

The fix clock starts when the TISO confirms the issue and stops when the re-test passes. A failed re-test does not reset it. The sign-offs after that have 5 working days in total. Overdue items are marked on the dashboard, in the lists and in the reports. PaySec shows who to escalate to; it does not send the escalation itself.

**Risk acceptance:** if a fix can't make its date, *TISO raises it* with a reason and an end date (90 days at most by default) → *ITAO accepts* → *ISO endorses*. When the date passes it shows as overdue, and the TISO ends it, which sends the finding back to Dev.

**False positive:** *Security tester proposes* (reason + evidence) → *TISO approves or rejects*. A Critical also needs the *ISO to endorse*. The ISO can challenge any dismissal, which sends it back to the TISO. Dismissed findings stay on the record and are suppressed on later scans while their code is unchanged.

## Everyday tasks

- **Start a scan:** New scan → choose the application and what to scan → fill in the authorisation → Run security scan.
- **See what's waiting on you:** My queue.
- **Find something:** Findings → filter by scan, severity, area or status, or search.
- **Bring in network results:** open **New scan → Network results** and choose a Nessus (`.nessus`) or Nmap (`-oX`) file. Each problem on each machine becomes a finding with the same deadlines and sign-off. PaySec does not scan the network itself.
- **Add a finding by hand:** as a Security tester, open **Findings** → **Add a finding by hand**. Use it for the areas a scanner can't test: DAST & API, 2FA, Data localization, Runtime, On-prem and Legacy. It goes straight to the TISO with the same deadlines and sign-off, and stays with the application when you scan again. Real keys and card numbers are refused.
- **See the web and API tests:** open **Web & API tests**. It puts 31 attack types into groups: with a problem, checked with no problem found, and not tested yet. Each line says what was checked. The scans cover up to 19 of them, depending on the language of the code. For the rest, a Security tester tries the attack, presses **Add a result** and picks *No problem* (with what you tried), *Problem found* (opens the finding form) or *Does not apply* (with the reason). The results go into the assessment report. The topic names follow the public list at https://portswigger.net/web-security/all-topics, which also has free lessons. PaySec Review is not connected with PortSwigger.
- **See what is covered:** **New scan** → **All 19 review areas**.
- **Raise a ticket:** open a finding → Create Jira issue / ServiceNow ticket (if your admin has connected them).
- **Reports:** Reports → CTO report, Assessment report (both with a risk map by likelihood and impact; Print / Save PDF), Board summary, SBOM, SARIF, CSV.

## Glossary

- **SAST**: checking source code for unsafe patterns without running it.
- **SCA**: checking open-source libraries for known vulnerabilities.
- **SBOM**: software bill of materials, the list of components an app is built from.
- **CVE**: a public ID for a known vulnerability.
- **IaC**: infrastructure as code (Terraform, Kubernetes files).
- **SARIF**: standard format for scan results, read by GitHub and Azure DevOps.
- **False positive**: a finding that turns out not to be a real risk.
- **Suppression**: an approved false positive that isn't raised again while its code stays the same.
- **TISO / ITAO / CISO / ISO**: Technology Information Security Officer / IT Application Owner / Chief Information Security Officer / Information Security Officer (second line of defence).
- **Risk score**: 10 × critical + 5 × high + 2 × medium + 1 × low.
