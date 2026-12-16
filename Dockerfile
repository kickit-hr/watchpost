# Watchpost: web console + worker (collectors and scheduled reports). Platforms: linux/amd64, linux/arm64.
# Docker Hub's official python image through Google's public mirror (GitHub runners were refused by Docker Hub).
FROM mirror.gcr.io/library/python:3.12-slim-bookworm

ARG VERSION=dev
LABEL org.opencontainers.image.title="Watchpost" \
      org.opencontainers.image.description="Security analytics and reports for Symantec Email Security.cloud and Endpoint Security" \
      org.opencontainers.image.vendor="Kick IT d.o.o." \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/kickit-hr/watchpost" \
      org.opencontainers.image.version="${VERSION}"

# Chromium for PDF reports, fonts with extended Latin characters, tzdata for schedule local time
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-dejavu-core fonts-liberation tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
COPY static ./static
COPY tools ./tools
COPY LICENSE NOTICE ./
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN mkdir -p /data /secrets

# The entrypoint starts as root, fixes ownership of /data and drops to PUID:PGID.
ENV WATCHPOST_DATA_DIR=/data \
    WATCHPOST_REPORT_DIR=/data/reports \
    WATCHPOST_HOST=0.0.0.0 \
    WATCHPOST_PORT=8765 \
    WATCHPOST_BROWSER=/usr/bin/chromium \
    WATCHPOST_CHROMIUM_NO_SANDBOX=1 \
    WATCHPOST_VERSION=${VERSION} \
    PUID=1000 \
    PGID=1000 \
    TZ=UTC \
    HOME=/tmp \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["python", "server.py"]
