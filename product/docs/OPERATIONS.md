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

## Upgrading from 1.0.0 to 1.1.0

No database change is needed; back up first as usual. Before you upgrade:

1. **Give someone the CISO role** (Settings → People and roles, or map a directory group to `ciso` in `PAYSEC_OIDC_GROUP_ROLES`). Without one, Critical and High findings wait at the final audit.
2. Findings that were "with Dev" in 1.0.0 will wait for the **TISO to confirm** them once, which starts their deadline.
