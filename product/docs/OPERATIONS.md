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
- The **Audit log** page (TISO, ISO, ITAO, Admin) records sign-ins, scans with their authorisation, every workflow step, report generation and user changes.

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
