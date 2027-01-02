# PaySec Review

PaySec Review is a payments security review platform by SP Sankar. This repository holds the live website demo and sample reports published at https://paymentconsultant.top/PaySec/, and the real product in `product/` (see [product/README.md](product/README.md)).

**Latest version: 1.9.0** (1 January 2027) · [Architecture](#architecture) · [Change log](#change-log) · [Upgrade steps](product/docs/OPERATIONS.md)

## Architecture

PaySec Review runs on the client's own server. Their code and the results stay there.

![PaySec Review architecture: people reach the web app in a browser. The web app, a sealed scanner with no network, and the database run on the client's own server. Only the web app connects to services outside, and each of those is optional.](product/docs/images/architecture.svg)

### The parts

| Part | What it does | Network |
|---|---|---|
| **Web app** | The screens, sign-off, deadlines and reports. Starts scans, checks live web pages, and decides who may see or sign what. Python (FastAPI) with React screens. | The client's network, and outside only where a connection is turned on |
| **Sealed scanner** | Reads the code and looks for problems. It never runs the code it reads, and can't change it. | **None** |
| **Database** | Findings, sign-offs, people and the audit log. PostgreSQL, or Amazon RDS on AWS. | Internal only |
| **Backup** | Saves a copy of the bundled database every night and keeps 30 days. | Internal only |

### The engines inside the scanner

| Engine | What it looks for |
|---|---|
| **PaySec rules** | Payment mistakes, such as card numbers in logs or encryption keys in code, plus checks on code, cloud, mobile and GitHub settings |
| **Semgrep** | Unsafe paths through the code, such as typed text that reaches the database. It uses PaySec's own rules. |
| **Trivy** | Old packages with known weaknesses, and unsafe container or cloud set-up |
| **Gitleaks** | Passwords, keys and tokens left in the code |

If two engines find the same problem, it appears once and says which engines confirmed it.

### What happens in a scan

1. A Security tester picks what to scan and records who authorised it.
2. The web app gets the code from Git, a zip file or a folder on the server, and leaves a job for the scanner in a shared folder.
3. The scanner reads the code and writes its results back. It has no network, so even a harmful file could not send anything out.
4. Passwords, keys and card numbers are hidden, and the findings are saved.
5. People confirm, fix, re-test and sign off. Every step goes into the audit log.

A check of a live website runs in the web app instead, because it needs the network. It looks at one page and does not attack it.

### What can leave the server

No findings leave the server unless the client connects a tool below, and the code itself is never sent to any of them.

| Connection | What is sent |
|---|---|
| Git, live websites | A request for the code or the page |
| Company sign-in (Microsoft, Okta, Google) | The sign-in request. PaySec never sees the company password. |
| Jira, ServiceNow | When someone creates a ticket: the finding's title, location, meaning and fix. Not the code. |
| Splunk, Microsoft Sentinel | A short event for each finished scan, each finding added by hand and each sign-off step: counts, names and status |
| Known-weakness updates | Nothing about the client. A public list is downloaded. This is on by default and can be turned off. |
| OSV.dev lookup (off by default) | The names and versions of open-source packages |

### Other set-ups

- **Laptop demo:** everything runs as one program with a small built-in database, without the separate sealed scanner. Use it to try PaySec, not for a client's code.
- **AWS:** set-up files are included for EC2 with RDS, and for EKS. They have not been tried on a live AWS account yet.

More detail: [security design](product/docs/SECURITY-DESIGN.md), [installation](product/docs/INSTALL.md), [AWS](product/docs/AWS.md).

## Change log

What changed for the people who use it. The details and upgrade steps for each version are in [product/docs/OPERATIONS.md](product/docs/OPERATIONS.md).

### 1.9.0 · 1 January 2027
- **Fixed:** the live website check missed a common mistake that lets any other website read a signed-in customer's data.
- **New:** it also reads the page for old script libraries with known weaknesses, unsafe password forms, scripts over plain HTTP, and error pages that show technical details. Scan your websites again.

### 1.8.0 · 1 January 2027
- **New:** a risk map in the assessment report and the CTO report. It places the open findings by likelihood and business impact, and prints the rule it uses.
- **Changed:** the findings tables in the assessment report show each finding's number.

### 1.7.0 · 1 January 2027
- **New:** sign in with Google, for people an Admin has added.
- **Fixed:** with Microsoft sign-in, everyone became a Viewer. People now get the role of their company group.
- **Safer:** every sign-in answer is fully checked, and a password account is never joined to single sign-on by itself.
- **Clearer:** Web & API tests is now in three groups: with a problem, checked with no problem found, and not tested yet.
- **New guide:** [single sign-on](product/docs/SINGLE-SIGN-ON.md) for IT teams.

### 1.6.1 · 1 January 2027
- **Changed:** the Web & API tests page fills itself in after each scan, and says what was checked and what needs a person. Scan each application once after upgrading.

### 1.6.0 · 1 January 2027
- **New:** CTO report, with the position, what to decide, what to fix first and what was not tested.
- **Fixed:** short passwords and card numbers could be readable in some code examples. They are now hidden everywhere, and stored ones are cleaned. Check PDFs saved before this version before you share them.
- **Fixed:** the assessment report and board summary count open findings only.
- **Changed:** the Dashboard also shows Medium and Low, so the boxes add up.

### 1.5.7 · 1 January 2027
- **Fixed after using the product as all nine people:** the menu and My queue show only what is yours, a double click no longer starts two scans, empty folders and broken zip files are refused, and every page fits a phone.

### 1.5.6 · 1 January 2027
- **Fixed:** the Dashboard numbers and the lists they open always match.

### 1.5.5 · 1 January 2027
- **New:** "Does this application need a Security Test?" questions for every application.
- **Fixed:** scanning again keeps the sign-off progress. It used to start over.
- **Fixed:** the Dashboard goes down when something is fixed, times are shown in your own time zone, and New scan recovers after a wrong address.
- **Changed:** dark blue and white colours, the same as the website.

### 1.5.4 · 31 December 2026
- **Changed:** reports are named after what was scanned.

### 1.5.3 · 31 December 2026
- **Safer:** single sign-on can't give one person both Admin and a review role.

### 1.5.2 · 31 December 2026
- **Fixed:** starting and updating on Windows and Mac, tested on both.

### 1.5.1 · 31 December 2026
- **New:** an Admin can change roles, reset passwords, remove access and delete unused accounts.
- **Changed:** website findings are rated more fairly.

### 1.5.0 · 31 December 2026
- **New:** network results from Nessus and Nmap go through the same sign-off. The audit log shows where people act from.

### 1.4.2 · 31 December 2026
- **Safer:** PaySec scans every change to its own code, and any finding stops the change.

### 1.4.1 · 31 December 2026
- **Fixed:** everything PaySec found when it scanned itself, from 69 findings to 0.

### 1.4.0 · 31 December 2026
- **New:** about 36,000 known weaknesses in open-source packages, checked offline. New code checks for PHP, Ruby, Java and Django.
- **Changed:** far fewer false alarms.

### 1.3.2 · 31 December 2026
- **Changed:** "pen test" is now called Security Test, and "Pen tester" is now Security tester.

### 1.3.1 · 31 December 2026
- **Fixed:** good websites were reported as "TLS certificate not trusted" on some Macs. Fewer false alarms in code.

### 1.3.0 · 31 December 2026
- **New:** findings can be added by hand, so all 19 review areas go through the sign-off. A list of 31 web and API attack types, and a check for fake packages.

### 1.2.0 · 31 December 2026
- **Safer:** code can't hide from the scanners, website checks refuse internal addresses, and people see only the applications they were given.

### 1.1.0 · 31 December 2026
- **New:** final audit by the CISO for Critical and High, fix deadlines, and time-limited risk acceptance.

### Website demo

**1 January 2027**
- **New:** "See the real product" on the demo page, with the Dashboard, a finding, Web & API tests and the CTO report. They are copies of real screens from the practice application.
- **Removed:** the unused code for a demo video and a product sheet that were never uploaded.

**20 December 2026**
- Fixed the risk matrix overlapping "Detailed findings" (screen and PDF); report layout now works on phones and tablets.
- Heat map labels in dark blue for readability.
- Added the false-positive flow: Pen tester proposal form with evidence, TISO approve/reject, ISO endorsement for Criticals, ISO challenge, suppression on re-scan.
- Added ISO to the role menu, the workflow diagram, the reports and the segregation-of-duties table.
- Guided tour now shows the false-positive steps (about 70 seconds).
- Sample drive report: added "Dismissed as false positives" and "Suppressed on this scan" sections, and phone-friendly tables.

## What's here

```
site/PaySec/                  The website pages
  index.html                  Interactive demo: scan, findings, sign-off, guided tour
  sample-report.html          Sample assessment report (fictional client)
  security.html               Security and trust page
  trial.html                  30-day trial request page
  assets/                     Scripts and styles of the demo and the sample report (compiled)
  product/                    Copies of real product screens (screens.html), the drive scanner sample report, and its styles
product/                      The real product
  backend/                    Server, scanners and tests (Python)
  frontend/                   Screens (React)
  docs/                       Installation, operations, user guide and more
  deploy/                     AWS set-up and the GitHub pull-request check
  start-demo.sh, .bat         Try it on a Mac, Linux or Windows computer
```

The demo's scripts in `site/PaySec/assets/` are compiled bundles. Their original React source was not kept, so they are changed directly. The product in `product/` has its full source.

## Sign-off workflow

One person can't sign two steps of the same finding.

- **Real issue:** Security tester reports it → TISO confirms it, and the fix deadline starts → Dev fixes → Security tester re-tests → TISO approves → ITAO signs for the business → CISO does a final audit of Critical and High findings. A failed re-test goes back to Dev.
- **False positive:** the Security tester proposes it with evidence → TISO approves or rejects. A Critical also needs the ISO (second line). The ISO can challenge any dismissal.
- **Next scan:** an approved false positive isn't raised again while its code is unchanged. It comes back if the code changes.
- Dismissed findings stay on the record and in the reports.

## Deploying

Upload the contents of `site/PaySec/` to `public_html/PaySec/` on the hosting account (cPanel File Manager or FTP). When a script or stylesheet changes, save it under a new version name (for example `main-r44.js`) and update the reference in the HTML, so browsers don't keep showing a cached copy.
