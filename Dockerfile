# Watchpost: web console + worker (collectors and scheduled reports). Platform: linux/amd64.
FROM python:3.12-slim-bookworm

# Chromium for PDF reports, fonts with extended Latin characters, tzdata for schedule local time
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-dejavu-core fonts-liberation tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
COPY static ./static
COPY LICENSE NOTICE ./

RUN useradd --system --uid 1026 --home /app esc && mkdir -p /data && chown esc /data
USER esc

ENV WATCHPOST_DATA_DIR=/data \
    WATCHPOST_REPORT_DIR=/data/reports \
    WATCHPOST_HOST=0.0.0.0 \
    WATCHPOST_PORT=8765 \
    WATCHPOST_BROWSER=/usr/bin/chromium \
    WATCHPOST_CHROMIUM_NO_SANDBOX=1 \
    TZ=Europe/Zagreb \
    PYTHONUNBUFFERED=1

EXPOSE 8765
CMD ["python", "server.py"]
