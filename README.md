# Watchpost

Self-hosted security reporting for **Symantec Email Security.cloud** and **Symantec Endpoint Security**
(Carbon Black and ZTNA planned). One console for many clients and tenants, scheduled HTML/PDF reports by e-mail
(SMTP or Microsoft 365 Graph), encrypted credentials, no cloud dependency.

> **Personal side project, provided as-is.** Watchpost is a tool I built for problems I meet in my own daily work
> and share in case it helps others. There is no support, no SLA and no guaranteed roadmap; issues and pull requests
> may get an answer, or not. It comes without warranty or liability, see sections 7 and 8 of the
> [Apache License 2.0](LICENSE). Test it before you rely on it.

> The console requires a login with permissions per client (admin, full or read, optionally pseudonymised). Keep it on
> an internal network or VPN. See [docs/INSTALL.md](docs/INSTALL.md#access-to-the-console).

## Run with Docker

On a Linux host with Docker and Compose v2, one command installs and starts Watchpost in `/opt/watchpost`:

```
curl -fsSL https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/install.sh | sh
```

It detects the host address, file owner, time zone and latest release, writes `.env`, starts the stack and prints
the console address. Read the script first if you prefer; options are listed at its top. Manual installation:

```
mkdir watchpost && cd watchpost
curl -fsSLO https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/.env.example
# edit .env: WATCHPOST_PUBLIC_HOST, TZ, PUID/PGID
docker compose up -d
```

Open `http://<server>:8765` and create the first admin with the one-time setup token from
`docker compose logs web`; a setup wizard then guides through the first steps. On first start a master key is
created in `./secrets/master_key`: **back it up separately from `./data`**. Images: `ghcr.io/kickit-hr/watchpost`
(linux/amd64, linux/arm64). Optional HTTPS with a Let's Encrypt certificate that renews itself:
`docker compose --profile tls up -d` (see [docs/INSTALL.md](docs/INSTALL.md#https-optional)).

## Documentation

- [Installation](docs/INSTALL.md): Docker, setup wizard, Email Security.cloud and Endpoint access, mail, backup,
  [troubleshooting](docs/INSTALL.md#troubleshooting), [uninstall](docs/INSTALL.md#uninstall)
- [Upgrading](docs/UPGRADE.md), [Changelog](CHANGELOG.md)
- [Privacy and GDPR](PRIVACY.md), [Security policy](SECURITY.md)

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
| `WATCHPOST_AUTH` | `on` | `off` switches the login off (everyone is admin; not recommended) |
| `WATCHPOST_SESSION_IDLE_HOURS` / `WATCHPOST_SESSION_MAX_HOURS` | `8` / `24` | Session ends after inactivity / at most after login |
| `WATCHPOST_COOKIE_SECURE` | `auto` | Secure session cookie: `auto` behind HTTPS (`X-Forwarded-Proto`), `1` always, `0` never |
| `WATCHPOST_TRUSTED_PROXIES` | – | Reverse proxy addresses/networks whose `X-Forwarded-For` is used for the client address |

Older `ESC_*` names are still accepted.

## Licence

Apache License 2.0 – see [LICENSE](LICENSE) and [NOTICE](NOTICE). © 2026 Kick IT d.o.o.

Symantec, Broadcom and Carbon Black are trademarks of their respective owners. Watchpost is not affiliated with
or endorsed by Broadcom Inc.
