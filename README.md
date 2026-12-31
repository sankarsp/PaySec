# PaySec Review

PaySec Review is a payments security review platform by SP Sankar. This repository holds the live website demo and sample reports published at https://paymentconsultant.top/PaySec/, and the real product in `product/` (see `product/README.md`).

## What's here

```
site/PaySec/
  index.html                  Interactive demo: scan, findings, role-based sign-off, guided tour
  sample-report.html          Sample assessment report (fictional client)
  security.html               Security & trust page
  trial.html                  30-day trial request page
  assets/
    main-r15.js               Demo app (React, compiled)
    main-CSoD9xGc.css         Demo styles
    report-r6.js              Report renderer and shared React runtime (compiled)
    report-r6.css             Report styles (desktop, phone and print/PDF)
    report-page-r6.js         Loads the sample report
    roles-r5.js               "Roles & sign-off" section of the sample report
  product/
    sample-drive-report.html  Sample report from the drive scanner
    product.css               Styles for the product section and drive report
```

The `.js` files are compiled bundles. The original React source was not kept, so changes so far have been made directly in these files.

## Sign-off workflow in the demo

Each finding moves through role-based steps, and one person can't sign two steps of the same finding.

- **Real issue:** Pen tester identifies → Dev fixes → Pen tester re-tests → TISO approves → ITAO closes. A failed re-test goes back to Dev.
- **False positive:** Pen tester proposes it with evidence → TISO approves or rejects. A Critical also needs the ISO (second line) to endorse the dismissal. The ISO can challenge any dismissal, which sends it back to the TISO.
- **Suppression:** an approved false positive isn't raised again on the next scan while its code is unchanged. It comes back automatically if the code changes.
- Dismissed findings stay on the record. Reports show "raised / dismissed / confirmed" counts and a "Dismissed as false positives" table with Pen tester, TISO and ISO review.

## Deploying

Upload the contents of `site/PaySec/` to `public_html/PaySec/` on the hosting account (cPanel File Manager or FTP). When a script or stylesheet changes, save it under a new version name (for example `main-r16.js`) and update the reference in the HTML, so browsers don't keep showing a cached copy.

Missing: the demo page links to `media/paysec-review-demo.mp4` and `media/PaySec-Review-product-sheet.pdf`, but the `media/` folder on the server is empty, so those links are broken until the files are uploaded.

## Change log

**2026-12-31 · PaySec Review 1.3.0**
- Findings can be added by hand, so all 19 review areas go through the sign-off. New checklist of 31 web and API attack types, with results in the report, and seven more code checks. New fake-package check. The scan screen lists what each check covers.

**2026-12-31 · PaySec Review 1.2.0**
- Code can't hide from the scanners, live checks refuse internal addresses, and people see only the applications they were given. See `product/docs/OPERATIONS.md` before upgrading.

**2026-12-31**
- Moved the page from `/pen-test/` to `/PaySec/`. `/pen-test/` and `/paysec/` on the server each have an `.htaccess` that redirects to `/PaySec/`, so old links keep working.

**2026-12-20**
- Fixed the risk matrix overlapping "Detailed findings" (screen and PDF); report layout now works on phones and tablets.
- Heat map labels in dark blue for readability.
- Added the false-positive flow: Pen tester proposal form with evidence, TISO approve/reject, ISO endorsement for Criticals, ISO challenge, suppression on re-scan.
- Added ISO to the role menu, the workflow diagram, the reports and the segregation-of-duties table.
- Guided tour now shows the false-positive steps (about 70 seconds).
- Sample drive report: added "Dismissed as false positives" and "Suppressed on this scan" sections, and phone-friendly tables.
