# PaySec Review: one image for the web app/API and the sealed scan sandbox worker.
# For production, pin both base images to the digests your registry mirrors (FROM image:tag@sha256:...).
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npx vite build --outDir /ui/dist

# Official open-source engine binaries, pinned. Trivy: Apache-2.0. Gitleaks: MIT.
FROM aquasec/trivy:0.77.0 AS trivy
FROM zricethezav/gitleaks:v8.30.1 AS gitleaks

FROM python:3.12-slim AS app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PAYSEC_DATA=/data PAYSEC_HOST=0.0.0.0 PAYSEC_PORT=8080 \
    SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true
WORKDIR /opt/paysec
COPY backend/ ./
COPY --from=ui /ui/dist ./paysec/static
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir ".[engines]" && useradd --uid 10001 --create-home paysec && mkdir -p /data /sandbox && chown -R paysec /data /sandbox
USER paysec
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/api/health')"
CMD ["paysec", "serve"]
