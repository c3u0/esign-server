# ESign backend — image autonome multi-utilisateurs (Debian 13 "trixie")
# Les binaires bin/plumesign et bin/esign-export exigent GLIBC_2.38 : bookworm (2.36) est trop ancien.
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      nodejs npm openssl zip unzip tar \
      ca-certificates curl bash libgcc-s1 procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY web/package.json web/package-lock.json /app/web/
RUN cd /app/web && npm ci --omit=dev --no-audit --no-fund

COPY bin/ /app/bin/
COPY run.sh /app/run.sh
COPY web/ /app/web/
RUN chmod +x /app/run.sh /app/bin/plumesign /app/bin/esign-export \
    && mkdir -p /app/persist /app/sessions /app/data /app/data/acme /app/out /app/cache/anisette

ENV HOST=0.0.0.0 \
    PORT=10000 \
    PUBLIC_ACCESS=1 \
    PUBLIC_URL=https://esign-proxy.sarhan85.workers.dev \
    ACME_EMAIL=sarhan85@mail.grokbot.com \
    MAX_CONCURRENT_JOBS=5 \
    SESSION_TTL_DAYS=30 \
    LANG=C.UTF-8

EXPOSE 10000
HEALTHCHECK --interval=60s --timeout=10s --start-period=20s \
  CMD curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null || exit 1

CMD ["node", "/app/web/server.js"]
