# Install guide

About an hour, including loading the sample app.

## What you need

- A Linux server or VM with Docker Engine 26+ and Docker Compose v2. For a typical team: 4 CPUs, 16 GB RAM, 100 GB disk.
- The trial package and your `licence.json` (sent after the scoping call).
- Written authorisation from the system owner for any scanning of real systems. PaySec Review records it but does not replace it.
- SSO, Jira, ServiceNow, Splunk and Sentinel are optional and can be added later.

## Steps

1. **Unpack** the package on the server, for example to `/opt/paysec`.
2. **Configure:** `cp .env.example .env` and set at least:
   - `POSTGRES_PASSWORD` and `PAYSEC_ADMIN_PASSWORD` (long random values)
   - `PAYSEC_SCAN_SOURCE`: the folder on the server that holds code to scan (mounted read-only)
   - `PAYSEC_BIND`: `127.0.0.1` behind your reverse proxy, or the server's internal IP
3. **Images:** if the server can't reach Docker Hub, load the images supplied with the package (`docker load -i paysec-images.tar`), or point the `FROM` lines in `Dockerfile` and `image:` lines in `docker-compose.yml` at your internal registry. Pin them to digests for production.
4. **Start:** `docker compose up -d --build`, then `docker compose ps`. All services should be healthy.
5. **Licence:** `docker compose cp licence.json app:/data/licence.json`, then `docker compose restart app`.
6. **Sign in** at `http://<server>:8080` as `admin` with your admin password. Under **Settings**, add people and roles, or configure SSO.
7. **Sample app first:** sign in as a Security tester → **New scan** → **Sample app**. Walk one finding through the full sign-off to confirm everything works.
8. **Your code:** put a copy (or a read-only mount) of the repositories under `PAYSEC_SCAN_SOURCE`, then scan `/scan/<folder>`.

## Scan engines and air-gapped networks

The image includes Semgrep, Trivy and Gitleaks. Check them with `docker compose exec app paysec engines`.

Trivy needs its vulnerability database. By default the app downloads it at start-up and every 12 hours (outbound HTTPS to `ghcr.io` / `mirror.gcr.io`). For networks with no internet access, do one of these:

- Mirror the databases into your internal registry and set `TRIVY_DB_REPOSITORY` and `TRIVY_JAVA_DB_REPOSITORY` in `.env`.
- Or, on a machine with internet, run `trivy image --download-db-only --cache-dir ./trivy-cache` and `trivy image --download-java-db-only --cache-dir ./trivy-cache`, copy `trivy-cache/` into the data volume at `/data/trivy-cache`, and set `PAYSEC_TRIVY_DB_UPDATE=0`. Refresh it weekly.

Until the database is loaded, Trivy still checks infrastructure files, and the built-in advisory list covers the best-known library CVEs.

## TLS

Put the app behind your standard reverse proxy or load balancer (TLS 1.2+), and keep `PAYSEC_SECURE_COOKIE=1`. Set `PAYSEC_PROXY_HOPS` to the number of proxies in front (usually `1`), so the audit log shows each person's own address. Use `0` if there is none.

## Single sign-on

Register an OpenID Connect web app in Entra ID, Okta or similar, with redirect URI `https://<your-host>/api/auth/oidc/callback`. Include the `groups` claim. Set the `PAYSEC_OIDC_*` values in `.env`, map groups to roles in `PAYSEC_OIDC_GROUP_ROLES`, and restart.

## Uninstall

`docker compose down -v` removes containers and data volumes. Backups in `./backups` are kept until you delete them.
