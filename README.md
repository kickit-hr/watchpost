# Watchpost

Self-hosted security reporting for **Symantec Email Security.cloud** and **Symantec Endpoint Security**
(Carbon Black and ZTNA planned). One console for many clients and tenants, scheduled HTML/PDF reports by e-mail
(SMTP or Microsoft 365 Graph), encrypted credentials, no cloud dependency.

> **Personal side project, provided as-is.** Watchpost is a tool I built for problems I meet in my own daily work
> and share in case it helps others. There is no support, no SLA and no guaranteed roadmap; issues and pull requests
> may get an answer, or not. It comes without warranty or liability, see sections 7 and 8 of the
> [Apache License 2.0](LICENSE). Test it before you rely on it.

> Status: preparing the first public release. Full installation docs and the first-run wizard are on the way.
> The console has **no login yet**: expose port 8765 only to your admin network.

## Run with Docker

```
mkdir watchpost && cd watchpost
curl -fsSLO https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/.env.example
# edit .env: WATCHPOST_PUBLIC_HOST, TZ, PUID/PGID
docker compose up -d
```

Open `http://<server>:8765` and add tenants, mail and report schedules in the console. On first start a master key is
created in `./secrets/master_key`: **back it up separately from `./data`**. Images: `ghcr.io/kickit-hr/watchpost`
(linux/amd64, linux/arm64). Optional login in front of the console: `docker compose --profile auth up -d`
(oauth2-proxy, Entra ID or any OIDC provider; see comments in `compose.yaml` and `.env.example`).

## Quick look with demo data (no credentials needed)

```
pip install -r requirements.txt
python demo_data.py            # demo Email Security tenant "demo"
python ses_demo.py             # demo Endpoint data for the same client
python server.py               # http://127.0.0.1:8765
```

Data is stored in `%LOCALAPPDATA%\watchpost` (Windows) or `./data`; override with `WATCHPOST_DATA_DIR`.

## Configuration (environment)

| Variable | Default | Purpose |
| --- | --- | --- |
| `WATCHPOST_DATA_DIR` | see above | SQLite databases, reports, logs |
| `WATCHPOST_HOST` / `WATCHPOST_PORT` | `127.0.0.1` / `8765` | Web console address |
| `WATCHPOST_ALLOWED_HOSTS` | – | Host names/IPs the console answers to (DNS-rebinding protection) |
| `WATCHPOST_MASTER_KEY_FILE` | Docker: `/secrets/master_key`; otherwise `DATA_DIR/master.key` | AES-256-GCM key for stored credentials |
| `WATCHPOST_PROXY` | – | Outbound HTTP proxy |
| `PUID` / `PGID` | `1000` / `1000` | Docker: owner of `./data` and `./secrets`, the app runs as this user |
| `TZ` | `UTC` | Time zone for report schedules |
| `WATCHPOST_REPORT_DIR` | `./reports` (Docker: `/data/reports`) | Generated reports |

Older `ESC_*` names are still accepted.

## Licence

Apache License 2.0 – see [LICENSE](LICENSE) and [NOTICE](NOTICE). © 2026 Kick IT d.o.o.

Symantec, Broadcom and Carbon Black are trademarks of their respective owners. Watchpost is not affiliated with
or endorsed by Broadcom Inc.
