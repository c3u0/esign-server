# ESign backend — image autonome (Debian 13 "trixie")
# Les binaires bin/plumesign et bin/esign-export exigent GLIBC_2.38 : bookworm (2.36) est trop ancien.
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      nodejs npm openssl zip unzip tar \
      python3 python3-venv \
      ca-certificates dpkg curl bash libgcc-s1 procps \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir lief

WORKDIR /app
COPY web/package.json web/package-lock.json /app/web/
RUN cd /app/web && npm install --omit=dev && npm cache clean --force

COPY bin/ /app/bin/
COPY run.sh /app/run.sh
COPY web/ /app/web/
RUN chmod +x /app/run.sh /app/bin/plumesign /app/bin/esign-export \
    && mkdir -p /app/data /app/out

ENV HOST=0.0.0.0 \
    PORT=10000 \
    PUBLIC_ACCESS=1 \
    PUBLIC_URL=https://esign-proxy.sarhan85.workers.dev \
    PYTHON=/opt/venv/bin/python3 \
    LANG=C.UTF-8

EXPOSE 10000
HEALTHCHECK --interval=60s --timeout=10s --start-period=20s \
  CMD curl -fsS "http://127.0.0.1:${PORT}/api/status" >/dev/null || exit 1

CMD ["node", "/app/web/server.js"]
