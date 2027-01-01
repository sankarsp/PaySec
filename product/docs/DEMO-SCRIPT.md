# PaySec Review: VP / CTO demo script (about 15 minutes)

**Two ways to run it**

- **Guided tour (hands-free):** on the sign-in page click **▶ Watch the guided tour**, or use **▶ Guided tour** at the top of any page. It runs the real app through the whole story below in 21 steps, about 5 minutes (8 minutes with **Slower** ticked). **Space** pauses, **← →** steps, **Esc** exits. Good for opening the meeting, or for sending to people who couldn't attend.
- **Live, click by click:** follow the steps below. Better when the CTO wants to drive the questions.

**Before the meeting (5 minutes, once):**

1. On your laptop, run `start-demo.sh` (Mac/Linux) or `start-demo.bat` (Windows). It opens http://127.0.0.1:8090.
2. Keep this page open on a second screen or printed.
3. To start over from a clean slate at any time, run the start script with `--reset`.

Everything runs on your laptop. No internet is needed during the demo.

---

## 1. Frame the problem (1 min, no clicking)

> "Every payments release needs a security sign-off. Today that's spreadsheets, emails and screenshots, and auditors ask who approved what. PaySec Review runs the checks, and records every sign-off by the right person, on your own servers."

## 2. Sign in as the Security tester (30 sec)

- On the sign-in page, click **Sree, Security tester**.
- Point out: in production this is your single sign-on (Entra ID, Okta). Roles come from your directory groups.

## 3. Triage the application (1 min)

- **Applications** → SamplePay is already set up. Point at **Security Test needed?**: *Critical risk, full Security Test*. Open **Change answers** to show the questions and the live score.
- Say: "Thirteen questions decide how deep the review goes: internet-facing, moves money, card data, keys outside an HSM…"

## 4. Run a scan (2 min)

- **New scan** → keep **Sample app** selected.
- Fill in *Authorised by*: "Head of Payments Technology", reference: "CHG-1001", tick the confirmation.
- Say: "It won't scan without the system owner's written authorisation, and it records it on the report."
- Click **Run security scan**. It takes a few seconds.
- Point out the other tabs: **Drive or folder**, **Upload code**, **Live URL / API**.

## 5. The dashboard (2 min)

- **Dashboard**: 23 critical, 36 high across 3 projects.
- *Where the risk is*: third-party libraries (Log4Shell, Spring4Shell), hardcoded passwords and keys, public S3 bucket.
- *Projects ranked by risk*: payments-api is the one to fix first.
- Click a bar to jump to those findings.

## 6. One finding, explained in plain English (2 min)

- **Findings** → open **SQL injection (request data reaches a query)**. Point at **Found by Semgrep · data-flow · confirmed by PaySec rules**: "It traced the payment ID from the web request into the database query. That's proof, not a pattern match."
- Then open **S3 bucket open to the public**.
- Read out *What it means*, *Real impact*, *How to fix*. Note that secrets are masked in the code snippet.
- Click **Report to TISO**.

## 7. The sign-off chain, live (4 min). This is the part that sells it.

Use the **Acting as** menu at the top right to switch people. On each step, open the same finding from **My queue**.

| Switch to | What to click | What to say |
|---|---|---|
| Tara Singh · TISO | **Confirm it is real** | "This starts the clock: 5 working days for a critical, 15 for a high." |
| Diego Alvarez · Dev | **Mark as fixed** → "Moved bucket to private, PR 1234" | "Dev must say what changed." |
| Sree · Security tester | **Re-test passed** (or **Re-test failed** to show it bounces back to Dev) | "Independent re-test." |
| Tara Singh · TISO | **Approve the fix** | "First-line security approval." |
| Ian Brooks · ITAO | **Final sign-off** | "The application owner signs off. A medium or low would close here." |
| Karin Lind · CISO | **Pass final audit · close** | "Critical and high need the CISO's final audit. Done, on the record." |

**Segregation of duties:** Say "One person can't sign two different roles on the same finding. The platform blocks it, and the report proves it."

## 8. False positive with second-line oversight (2 min)

- As **Sree (Security tester)**, open a *critical* such as **Private key committed** → **Propose as a false positive** → reason *Test or sample data* → evidence "Demo key, never deployed".
- As **Tara (TISO)** → **Approve dismissal**. Because it's Critical, it now waits for the ISO.
- As **Grace Lin (ISO)** → **Endorse dismissal**.
- Say: "Dismissed findings stay on the record. On the next scan it's suppressed automatically, but only while that code is unchanged. Change the code and it comes back."
- Optional: switch back to Sree and run the sample scan again. The scan result says *1 known false positive suppressed*.

## 9. Reports (1 min)

- **Reports** → **Board summary**: one page, Red/Amber/Green, top risks in plain English. "This goes to the board."
- **Assessment report**: heat map, ranked projects, every finding with fix, false-positive table with Security tester/TISO/ISO names, sign-off record. **Print / Save PDF**.
- Mention **SBOM** (CycloneDX), **SARIF** (GitHub/Azure DevOps code scanning), **CSV**.

## 10. Close: how it fits their bank (1 min)

- Runs on their own Linux server with Docker Compose and PostgreSQL. Code and findings never leave the network. The licence works offline.
- Scans run in a **sealed sandbox container with no network access**.
- Connectors: **Jira, ServiceNow, Splunk, Sentinel**. A **GitHub pull-request check** blocks risky merges.
- Next step: "A 30-day trial on your systems. About an hour to install, starting with this sample app."

---

### Likely CTO questions

- **"Is this a replacement for a pen test?"** No. It's the automated layer plus the sign-off system of record. Manual pen testing findings can be tracked through the same workflow.
- **"What does it scan?"** Code (Python, JavaScript/TypeScript, Java/Kotlin), passwords and keys, open-source libraries with known CVEs and an SBOM, Dockerfiles/Kubernetes/Terraform/cloud, GitHub workflows, Android/iOS settings, and live HTTPS/API configuration.
- **"How does this compare to Snyk, Checkmarx or Aikido?"** The scanning uses the same open-source engines many of those tools build on: Semgrep for data-flow code analysis, Trivy for libraries and infrastructure, Gitleaks for secrets. On top, PaySec adds payments-specific rules and the part those tools don't have: role-based sign-off with segregation of duties, ISO oversight of dismissals, and an audit-ready record. Open a finding and show the **Found by Semgrep · data-flow · confirmed by PaySec rules** line.
- **"Where does vulnerability data come from?"** Trivy's advisory database, refreshed every 12 hours from a mirror the bank controls, plus a built-in offline list. It works fully air-gapped.
- **"Does it phone home?"** No. No telemetry, and the licence is checked offline with a digital signature.
- **"How do we get findings into our tools?"** Jira and ServiceNow tickets from any finding; every scan and sign-off event goes to Splunk or Sentinel.
