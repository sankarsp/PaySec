# Operations and upgrade guide

## Services

| Service | Role | Network |
|---|---|---|
| `app` | Web app and API, port 8080 | internal + edge |
| `scanner` | Sealed scan sandbox. Reads code read-only, writes results to a shared job folder | **none** |
| `db` | PostgreSQL 16 | internal only |
| `backup` | Nightly `pg_dump` to `./backups`, keeps 30 days | internal only |

Live URL scans run in `app`, because they need the network. All code scans run in `scanner`.

## Monitoring

- Health: `GET /api/health` (used by the container health check).
- Logs: `docker compose logs -f app scanner`.
- With Splunk or Sentinel configured, every finished scan and every sign-off step is sent as an event (`kind`: `scan_finished`, `finding_signoff`).
- The **Audit log** page (TISO, ISO, ITAO, CISO, Admin) records sign-ins, scans with their authorisation, every workflow step, report generation and user changes.

## Backup and restore

Backups: `./backups/paysec-YYYY-MM-DD.dump`.

Restore:

```
docker compose stop app scanner
docker compose exec -T db pg_restore -U paysec -d paysec --clean < backups/paysec-2027-01-15.dump
docker compose start app scanner
```

Also back up the `data` volume (licence and uploaded archives) with your normal volume backup.

## Upgrade

1. Read the release notes.
2. Take a backup (above).
3. Replace the package files, keeping `.env`, then `docker compose up -d --build`.
4. Tables are created automatically. Schema changes are listed in the release notes.

## Connectors

All credentials are environment variables in `.env`, never typed into the browser. After changing them, run `docker compose up -d`. The **Settings** page shows which connectors are configured.

## Licence

`docker compose exec app paysec licence status`. When the licence ends, everything keeps working and a reminder is shown.

## Deadlines (SLA) settings

All optional. Set them as server environment variables and restart.

| Variable | Default | Meaning |
|---|---|---|
| `PAYSEC_SLA_FIX` | `critical=5,high=15,medium=30,low=40` | Working days from TISO confirmation to a passed re-test |
| `PAYSEC_SLA_CONFIRM` | `critical=1,high=3,medium=3,low=3` | Working days for the TISO to confirm a reported finding |
| `PAYSEC_SLA_SIGNOFF` | `5` | Working days for all sign-offs after the re-test |
| `PAYSEC_HOLIDAYS` | none | Dates that don't count, e.g. `2027-01-01,2027-01-18` |
| `PAYSEC_MAX_RISK_ACCEPTANCE_DAYS` | `90` | Longest a risk acceptance can run (calendar days) |

## Who can see what

On the **Applications** page, a TISO, ITAO or administrator ticks who may see each application. Security testers, developers and viewers see nothing until they are ticked. Someone who adds an application gets access to it. People who arrive through single sign-on with no mapped group become viewers, and also see nothing until they are given an application.

## Live website checks on internal systems

Refused by default. To allow a network, set `PAYSEC_LIVE_ALLOW` on the server, for example `10.20.0.0/16,192.168.5.10`, and restart. List only what your testers are authorised to check.

## Network results and addresses in the audit log

**Network results.** PaySec does not scan networks. On **New scan → Network results**, import a Nessus export (`.nessus`) or an Nmap file (`-oX`). Each problem on each machine becomes one finding under **On-prem**. For Nmap, 25 or so risky open ports become findings; other open ports are only counted. Importing again keeps work in progress. A finding whose machine was scanned again but that wasn't seen is marked "Re-test it", never closed by itself. The file is not stored, because Nessus files can hold scan log-in details. Limits: 100 MB and 5,000 problems a file.

**Addresses.** The audit log records the address a person signed in or acted from. Settings:

| Setting | Default | Meaning |
|---|---|---|
| `PAYSEC_IP_DAYS` | `90` | Days to keep addresses. The log entry stays. `0` never records them. Addresses can be personal data, so check your own policy. |
| `PAYSEC_PROXY_HOPS` | `0` | How many load balancers or proxies are in front of PaySec. With `0`, the log shows the address that connected. Behind one load balancer, set `1`, and make sure people can't reach PaySec around it. |

## Upgrading from 1.8.0 to 1.9.0

No database change. **Live URL checks find more, so scan your websites again.**

- **Access from other websites (CORS):** PaySec asked only with a pre-check request. Many sites answer that one correctly and make the mistake on the page itself, so it was missed. Both are now asked. If a harmful site could read a signed-in customer's data, it is High.
- **New, read from the one page that is opened anyway:** old script libraries with published weaknesses (such as an old jQuery), scripts asked for over plain HTTP, password forms that put the password in the address or send it unencrypted, and error pages that show technical details.

It is still one page, with three ordinary requests (more if the site redirects). It does not attack, sign in, follow links or fill in forms. Use **Web & API tests** and **Add a finding** for what a Security tester finds by hand.

## Upgrading from 1.7.0 to 1.8.0

No database change. The assessment report and the CTO report have a **Risk overview**: a map of the open findings by likelihood and business impact. Each box shows how many there are and, in the assessment report, their numbers, which are now also in the findings tables.

- **Impact** is the severity.
- **Likelihood** follows a fixed rule that is printed under the map. It uses the internet question on the **Applications** page, where the problem was found, and the kind of problem. Answer the questions for each application, or that step is left out and the report says so.

It is an estimate to help decide what comes first. Severity, deadlines and sign-off do not change.

## Upgrading from 1.6.1 to 1.7.0

No database change. One new package (`PyJWT`) is installed with the update.

**Single sign-on** (see [SINGLE-SIGN-ON.md](SINGLE-SIGN-ON.md)):

- **Microsoft Entra ID:** groups now give the right role. Before, everyone arrived as a Viewer, because Microsoft sends groups in the sign-in token only and PaySec did not read it.
- **Google:** new. Only people an Admin has added can use it.
- The token is now checked in full: signature, sender, receiver, time and a one-time value. The issuer address must be exactly the one your sign-in service gives for itself. Microsoft's shared `common` address is refused, because it lets any company in.
- If no groups are mapped, roles are set in PaySec and are no longer reset at each sign-in.
- Someone who arrives with the name of an existing password account is refused, not joined to it. An Admin can switch that account under **Settings → People and roles → Reset password → No password: single sign-on only**.

**Web & API tests** is now in groups: with a problem, checked with no problem found, and not tested yet. Each line says what was checked.

## Upgrading from 1.6.0 to 1.6.1

No database change. The **Web & API tests** page fills itself in after each scan.

- **Scan found 3** or **Scanned, nothing found:** a check ran and read this kind of code, or the live website.
- **Not scanned yet:** a check exists but has not run. The line says which scan to run.
- **Needs a person:** PaySec has no check for it, or none for the language the application is written in.

Results recorded by a person stay as they were, and are always shown apart from scan results. Both reports use the same words. **Scan each application once after upgrading:** older scans did not note which languages they read, so their lines say "Not scanned yet" unless something was found.

## Upgrading from 1.5.7 to 1.6.0

No database change. The Dashboard shows Medium and Low next to Critical and High, so the four add up to **All open**.

**CTO report:** open **Reports**, choose all applications or one, and press **Open the CTO report**. It gives the position, what to decide, what to fix first, progress and deadlines, who has the next step, each critical and high problem explained, and what was not tested.

**Values are hidden everywhere.** Before, a short password, or a card number in a finding about something else, could be readable in the code example. They are now hidden in every finding. Examples already stored are cleaned at the first start. Reports saved as PDF before this version are not changed, so check them before you share them, and change any password that was readable.

**Older reports:** the assessment report and the board summary count open findings only, so the board position turns from Red once the critical ones are closed. Fixed findings are listed on their own.

## Upgrading from 1.5.6 to 1.5.7

No database change. Found by using the product as each of the nine people.

- **Menu:** shows only the pages a person can use. An administrator no longer sees empty review pages.
- **My queue:** lists only what waits on you. It used to keep items that were with someone else.
- **New scan:** a second click does not start a second scan, and a scan you left running can be watched again. A missing repository, an empty folder or a broken zip is refused before anything is created. A scan that could read nothing now fails; it used to look clean.
- **If PaySec stops:** the screens say so and come back by themselves. In laptop mode, a scan that was cut off is marked as failed.
- **Two people on one finding:** the second is told that someone else has just acted.
- **Application names:** blank names and names already in use are refused.
- **Findings:** refresh and Back keep your filters, and Esc closes a finding.
- **Settings** opens quickly, and every page fits a phone.

## Upgrading from 1.5.5 to 1.5.6

No database change. The Dashboard numbers and the lists they open now always match. **Findings** opens on the newest scan of every application, and you can still choose one application or one scan.

## Upgrading from 1.5.4 to 1.5.5

No database change. **Scanning an application again no longer starts the sign-off over.** A finding someone has worked on keeps its number, status, deadline, comments and ticket:

- **Still there:** it carries on where it was.
- **Not seen this time:** it is marked "Re-test it". PaySec never closes it by itself, and says so only if that check ran.
- **Closed, but back:** it gets a new finding that points to the closed one.
- **Approved false positives** on a website stay dismissed, as they already did for code.

Each earlier scan keeps its own copy, so old reports don't change. The first scan after this upgrade also picks up work left under earlier scans. **My queue** no longer lists new findings from scans that were replaced.

**Dashboard:** the totals, areas and projects count open findings only, so they go down when something is fixed and signed off. Choose one application, or all of them added together. It refreshes by itself.

**New scan:** a wrong repository address is refused before the scan starts, with what to do instead. If a scan does fail, you can change it and try again, and **New scan** in the menu always opens a fresh form.

**Does it need a Security Test?** The Applications page now has the same questions and score as the demo page, for every application. One added by a scan says "Not answered yet" until someone answers; before, it was wrongly shown as Tier 3. Earlier answers are kept and scored again, so a level may change: review them. Every change is in the audit log. Reports use the current answers.

**Colours:** dark blue and white, the same as paymentconsultant.top, on the screens and in the reports.

**Times:** with the built-in SQLite database, screens showed UTC as if it were local time. They now show your own time, and reports say UTC.

## Upgrading from 1.5.3 to 1.5.4

No database change. A scan is now filed under, and its report titled with, the name of what was scanned: the repository, website, folder or zip file. The application is added automatically the first time and re-used after that. You can still choose another application. Scans already done keep their name.

## Upgrading from 1.5.2 to 1.5.3

No database change. With single sign-on, a person who is in both an Admin group and a review group in your directory now gets the review roles only, and the audit log says so. Check that at least one person is only in the Admin group.

## Upgrading from 1.5.1 to 1.5.2

No database change. Files whose name starts with a dot (`.env`, `.github`) are now named correctly in Semgrep, Trivy and Gitleaks results, so those few findings come back once as new. On Windows, `start-demo.bat` installs updates after a `git pull`, and results no longer count some problems twice. On a Mac, Semgrep in PaySec's own folder is always found.

## Upgrading from 1.5.0 to 1.5.1

No database change. Website findings are rated more fairly, so totals can differ:

- **Missing HSTS** is medium, or low if the site is on the list built into browsers ([Chromium's preload list](https://hstspreload.org), BSD licence, as of 31 December 2026; refresh it with `tools/build_hsts_list.py`).
- **Content-Security-Policy that only reports** is low and named as such.
- **Cookies** are named, grouped into one finding, and medium only if the name looks like a sign-in cookie. Anti-forgery cookies are not asked to be HttpOnly.

**Web & API tests** now shows what the scans already found for each test.

**People.** Under **Settings**, an Admin can now change roles, reset a password, remove access and give it back. An account can be deleted only if it was never used for a scan or sign-off, so the audit history stays complete. The last Admin can't be removed, and an Admin can't also hold a review role. Everyone with a PaySec password can change it under **Settings**. In the demo, people you add also appear on the sign-in page and in the "Acting as" list. A real installation never lists names there.

## Upgrading from 1.4.2 to 1.5.0

One column is added to the audit log automatically. New: network results and addresses, above. A website check or network results now show **next to** the newest code scan, instead of replacing it on the Dashboard. Behind a load balancer, set `PAYSEC_PROXY_HOPS`.

## Upgrading from 1.4.1 to 1.4.2

No database change. Package files that try to overload the scanner with XML entities are made harmless. In this repository, every change and a weekly run are now scanned with PaySec itself, and any finding, even a low one, fails the check.

## Upgrading from 1.4.0 to 1.4.1

No database change. The tool that builds the screens (Vite) is updated, because PaySec found a known weakness in the old one when it scanned itself. Outgoing firewall rules and public web ports are no longer reported as open admin ports.

Everything PaySec found in its own code is fixed, so a scan of this repository now shows no findings:

- **First sign-in:** the admin password is written to `first-sign-in.txt` in the data folder, readable only by that user, instead of the log.
- **Terraform:** two new required settings, `outbound_https_cidrs` and `access_log_bucket`. Package bucket access is logged, database insights use your own key, and every firewall rule has a description.
- **Kubernetes:** the image has a fixed version, and the pods run with their own group.
- **Python:** code quoted in text or comments is no longer reported as running code. Card numbers and keys are still found wherever they are.

## Upgrading from 1.3.2 to 1.4.0

No database change. **The next scan will show more findings**, mostly weak open-source packages that were there before but not known to PaySec.

- **Weak packages:** the offline list grew from 21 to about 36,000 published weaknesses. Ruby, PHP and .NET packages are now read, and so are `yarn.lock`, `poetry.lock`, `Pipfile.lock`, `Gemfile.lock` and `composer.lock`. You get one finding per package, with the one upgrade that fixes it. Package findings have new identities, so past false-positive decisions on packages need to be made again.
- **Code:** new data-flow rules for PHP, Ruby on Rails, Java, Django and database filters. These need Semgrep.
- **Fewer false alarms:** translation files, sample settings, guides, build files and copied-in libraries.

### Updating the list of weak packages

It is correct as of the date on the **Settings** page. To refresh it, follow the steps at the top of `tools/build_advisories.py`. On servers with Trivy, its own list is refreshed automatically as well.

## Upgrading from 1.3.1 to 1.3.2

Wording only: the Pen tester role is now called Security tester. People, access and history are unchanged, and single sign-on mappings still use `pentester`.

## Upgrading from 1.3.0 to 1.3.1

No database change. The next scan may show a different total:

- **Fewer false alarms:** in code, only a quoted value counts as a hardcoded password. Weaknesses and made-up passwords in test files are kept but rated low. Real key formats keep their rating.
- **New checks:** `SAST-PY-011` (JWT signature not checked) and `SAST-JS-013` to `017` (unescaped page values, unsafe deserialisation, formulas from the request, session cookie over HTTP, weak hash).
- **Live URL:** the result lists what was checked and what was not. A site that can't be read now shows as a failed scan, not a finished one.
- **Trusted certificates:** PaySec now brings its own list of public issuers. Before, a Mac without one reported good sites as "TLS certificate not trusted".
- **Board summary:** says what was not checked, always fills in "What could happen", and asks for password changes only when one was found.

## Upgrading from 1.2.0 to 1.3.0

One table is added automatically (`web_tests`); nothing else changes. New: a checklist of 31 web and API attack types, seven more code checks (`SAST-ANY-010` to `012`, `SAST-PY-010`, `SAST-JS-010` to `012`), findings can be added by hand, and the open-source check also looks for fake packages (`MAL-001` known fakes, `MAL-002` names that look like a copy of a popular package). A look-alike name is a warning to check, not proof.

## Upgrading from 1.1.0 to 1.2.0

1. Take a backup. One table is added automatically (`application_access`); nothing else changes.
2. People who already scanned or acted on a finding keep access to that application. **Give everyone else access** on the Applications page.
3. Administrators no longer see findings or start scans. If a person does both jobs, give them a review role as well.
4. The first scan may show new findings: issues that ignore comments used to hide, and the comments themselves.
5. If your testers check internal websites, set `PAYSEC_LIVE_ALLOW`.

## Upgrading from 1.0.0 to 1.1.0

No database change is needed; back up first as usual. Before you upgrade:

1. **Give someone the CISO role** (Settings → People and roles, or map a directory group to `ciso` in `PAYSEC_OIDC_GROUP_ROLES`). Without one, Critical and High findings wait at the final audit.
2. Findings that were "with Dev" in 1.0.0 will wait for the **TISO to confirm** them once, which starts their deadline.
