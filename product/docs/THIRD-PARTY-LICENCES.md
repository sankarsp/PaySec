# Open-source licence list

PaySec Review is SP Sankar's own code. It bundles or calls these open-source components.

## Scan engines (run as separate programs)

| Component | Version | Licence | How it's used |
|---|---|---|---|
| Semgrep CE | 1.190 or later | LGPL-2.1 | Installed from PyPI and run as a separate process with PaySec's own rule files. The Semgrep Registry rules (separate licence) are **not** bundled. |
| Trivy | 0.77.0 | Apache-2.0 | Official binary copied from the `aquasec/trivy` image |
| Trivy vulnerability DB | rolling | Data from upstream advisory sources under their own terms | Downloaded at run time from the configured repository, not redistributed in the package |
| Gitleaks | 8.30.1 | MIT | Official binary copied from the `zricethezav/gitleaks` image |

## Server (Python)

FastAPI (MIT), Starlette (BSD-3), Uvicorn (BSD-3), SQLAlchemy (MIT), Pydantic (MIT), Jinja2 (BSD-3), MarkupSafe (BSD-3), cryptography (Apache-2.0 / BSD), httpx (BSD-3), python-multipart (Apache-2.0), psycopg (LGPL-3.0, used as an unmodified library).

## Web app (JavaScript)

React and React DOM (MIT), Recharts (MIT) and its dependencies (MIT / ISC / BSD), built with Vite (MIT).

## Containers

python:3.12-slim (Python Software Foundation License plus Debian packages), postgres:16-alpine (PostgreSQL License), node:22-alpine for the build stage only (MIT plus Alpine packages).

Generate the exact list for a release with `pip-licenses` in the image and `npx license-checker --summary` in `frontend/`.
