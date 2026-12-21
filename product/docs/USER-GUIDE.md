# User guide

## Who does what

| Role | Does |
|---|---|
| **Pen tester** | Starts scans, reviews new findings, reports real issues, re-tests fixes, proposes false positives with evidence |
| **Dev** | Fixes the issue and says what changed |
| **TISO** | Approves fixes; approves or rejects proposed false positives |
| **ITAO** | Gives the final sign-off that closes a fixed finding |
| **ISO** (second line) | Endorses dismissal of Critical false positives; can challenge any dismissal |
| **Admin** | Manages people, roles and settings |
| **Viewer** | Read-only: dashboard and reports |

One person can't act in two different roles on the same finding.

## A finding's journey

**Real issue:** New → *Pen tester reports* → with Dev → *Dev marks fixed* → *Pen tester re-tests* (fail sends it back to Dev) → *TISO approves* → *ITAO closes*.

**False positive:** *Pen tester proposes* (reason + evidence) → *TISO approves or rejects*. A Critical also needs the *ISO to endorse*. The ISO can challenge any dismissal, which sends it back to the TISO. Dismissed findings stay on the record and are suppressed on later scans while their code is unchanged.

## Everyday tasks

- **Start a scan:** New scan → choose the application and what to scan → fill in the authorisation → Run security scan.
- **See what's waiting on you:** My queue.
- **Find something:** Findings → filter by scan, severity, area or status, or search.
- **Raise a ticket:** open a finding → Create Jira issue / ServiceNow ticket (if your admin has connected them).
- **Reports:** Reports → Assessment report (Print / Save PDF), Board summary, SBOM, SARIF, CSV.

## Glossary

- **SAST**: checking source code for unsafe patterns without running it.
- **SCA**: checking open-source libraries for known vulnerabilities.
- **SBOM**: software bill of materials, the list of components an app is built from.
- **CVE**: a public ID for a known vulnerability.
- **IaC**: infrastructure as code (Terraform, Kubernetes files).
- **SARIF**: standard format for scan results, read by GitHub and Azure DevOps.
- **False positive**: a finding that turns out not to be a real risk.
- **Suppression**: an approved false positive that isn't raised again while its code stays the same.
- **TISO / ITAO / ISO**: Technology Information Security Officer / IT Application Owner / Information Security Officer (second line of defence).
- **Risk score**: 10 × critical + 5 × high + 2 × medium + 1 × low.
