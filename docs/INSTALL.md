# Installing Watchpost

Watchpost is a personal side project, provided as-is without support or warranty (see the README). Test it in your
environment before you rely on it.

- [Requirements](#requirements)
- [Install with Docker](#install-with-docker)
- [First start and the setup wizard](#first-start-and-the-setup-wizard)
- [Access to the console](#access-to-the-console)
- [Connect Symantec Email Security.cloud](#connect-symantec-email-securitycloud)
- [Connect Symantec Endpoint Security](#connect-symantec-endpoint-security)
- [Outgoing mail](#outgoing-mail)
- [Backup and restore](#backup-and-restore)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)
- [Run without Docker](#run-without-docker)

## Requirements

- Docker Engine 24+ with Compose v2 (Linux, Synology Container Manager, or Docker Desktop for a test), amd64 or arm64.
  On Ubuntu or Debian install it from Docker's own repository ([Ubuntu](https://docs.docker.com/engine/install/ubuntu/),
  [Debian](https://docs.docker.com/engine/install/debian/)); the distribution's `docker.io` package may lack Compose v2.
  To run `docker` without `sudo`, add your user to the `docker` group (`sudo usermod -aG docker $USER`, then log in
  again); note that this group is equivalent to root on that host.
- About 1 GB RAM and a few GB of disk per client; size depends on mail volume and retention.
- Outbound HTTPS (443), directly or through a proxy, to the services you use:

| Service | Host |
| --- | --- |
| Email Security.cloud Data Feeds | `datafeeds.emailsecurity.symantec.com` |
| Symantec Endpoint Security (ICDm) | `api.sep.securitycloud.symantec.com` (US), `api.sep.eu.securitycloud.symantec.com` (EU) |
| Symantec ZTNA | `api.<tenant>.luminatesec.com` |
| Microsoft 365 mail (optional) | `login.microsoftonline.com`, `graph.microsoft.com` |
| SMTP mail (optional) | your SMTP server |

- A correct clock (NTP). API sign-ins fail when the clock is several minutes off.

## Install with Docker

### Quick install (Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/install.sh | sh
```

The script uses `sudo` only where needed and changes nothing outside the install folder. It:

1. checks Docker, Compose v2, CPU architecture, the console port and the clock;
2. creates `/opt/watchpost` with `compose.yaml`, `.env`, `data/` and `secrets/`, owned by the user who runs it;
3. fills `.env`: latest release, host IP and host name as `WATCHPOST_PUBLIC_HOST`, the host's time zone, `PUID`/`PGID`;
4. pulls the image, starts `web` and `worker` and prints the console address and the master key location.

Change the defaults with environment variables in front of `sh`, for example
`curl -fsSL .../install.sh | WATCHPOST_DIR=/srv/watchpost WATCHPOST_PORT=8080 WATCHPOST_PUBLIC_HOST=watchpost.example.com sh`.
On an existing installation it stops without changes; upgrade as described in [UPGRADE.md](UPGRADE.md).
On Synology, use the manual steps below (Container Manager project, `PUID`/`PGID` of the shared folder owner).

If the browser shows *Forbidden: the host name ... is not allowed*, add that name or IP to
`WATCHPOST_PUBLIC_HOST` in `.env` and run `docker compose up -d`.

### Manual install

```sh
mkdir watchpost && cd watchpost
curl -fsSLO https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/.env.example
```

Edit `.env`:

| Setting | What to enter |
| --- | --- |
| `WATCHPOST_VERSION` | the release to run, e.g. `1.0.0` (avoid `latest` in production) |
| `WATCHPOST_PUBLIC_HOST` | the host name or IP you type in the browser; other `Host` headers are refused |
| `WATCHPOST_BIND`, `WATCHPOST_PORT` | listen address and port, default `0.0.0.0:8765` |
| `TZ` | time zone for report schedules, e.g. `Europe/Berlin` |
| `PUID`, `PGID` | owner of `./data` and `./secrets` on the host (`id -u`, `id -g`); on Synology the user that owns the shared folder |
| `WATCHPOST_PROXY` | outbound proxy, if required |

Start it:

```sh
docker compose up -d
docker compose logs -f web     # Ctrl+C to leave the log
```

Two containers run from the same image: `web` (console) and `worker` (collection, retention, scheduled reports).

On first start the log shows that a master key was created in `./secrets/master_key`. It encrypts every stored
password and API secret. **Copy it to a safe place now, apart from the data backup**, for example into a password
manager or to your workstation:

```sh
cat /opt/watchpost/secrets/master_key          # copy the single line into a password manager entry
scp user@dockerhost:/opt/watchpost/secrets/master_key ./watchpost-master_key   # or copy the file (run on your PC)
```

To build the image yourself instead of pulling it: `docker compose -f compose.yaml -f compose.build.yaml up -d --build`
from a clone of the repository (`deploy/` folder).

## First start and the setup wizard

Open `http://<WATCHPOST_PUBLIC_HOST>:8765`. On a new installation the setup wizard opens:

1. **Check the environment**: folders, master key, disk, PDF browser, connections, clock. Red lines must be fixed;
   yellow connection lines matter only for the platforms you use. *Create test PDF* proves that PDF reports work.
2. **Organisation and logo**: your name, website, colour, report footer and logo (PNG recommended; e-mail clients do
   not show SVG).
3. **Outgoing mail**: SMTP or Microsoft 365, or skip and only download reports.
4. **First client and tenant**: a client is the organisation a report is for; add its Email Security and/or Endpoint
   tenant, *Test connection*, then *Collect now*.
5. **First report schedule**: weekly or monthly, format, language, recipients, pseudonymisation.

Everything can be changed later under Settings. The wizard can be opened again from Settings › Status › About.

## Access to the console

This version has **no login**. Anyone who can reach the port can see all data and change all settings.

- Expose the port only to an admin network (VLAN, firewall rule, VPN). Never publish it to the internet.
  The simplest control is a network firewall or VLAN in front of the host.
- On the host itself: **ports published by Docker bypass `ufw` and `firewalld` rules**, so `ufw allow/deny 8765` has no
  effect. Either bind the console to one interface address in `.env` (`WATCHPOST_BIND=10.0.0.5`), or filter in the
  `DOCKER-USER` chain, for example to allow only the admin subnet `10.0.0.0/24`:

  ```sh
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8765 ! -s 10.0.0.0/24 -j DROP
  ```

  This rule is lost on reboot unless you save it (e.g. `iptables-persistent` on Ubuntu/Debian).
- Or put the optional login in front: set `WATCHPOST_BIND=127.0.0.1`, create `./secrets/auth_client_secret` and
  `./secrets/auth_cookie_secret` (`openssl rand -base64 32 | tr -- '+/' '-_'`), fill the `AUTH_*` values in `.env`
  (for Entra ID: an app registration with redirect URI `https://<WATCHPOST_PUBLIC_HOST>/oauth2/callback`) and run
  `docker compose --profile auth up -d`. Put an HTTPS reverse proxy in front of port 4180 (Synology DSM 7: Control
  Panel › Login Portal › Advanced › Reverse Proxy).

## Connect Symantec Email Security.cloud

Watchpost reads the **Email Data Feeds** (ETDR). You need:

1. An Email Threat Detection and Response (ETDR) subscription for the domain.
2. In the Email Security.cloud portal, for **each** client: **Platform › Email Data Feed Settings** turned on. This is a
   separate switch from the user rights below; the right alone does not enable it. Without it the `all` feed carries
   only isolation records (`fireglass_log`) and no messages (`emailInfo`). The feed only contains data from the moment
   the setting is turned on (nothing older) and keeps about 7 days, so collect regularly.
3. A dedicated portal user for Watchpost with the **View Statistics** right for ETDR (add Click-time and Isolation if
   you use them) and nothing else. Do not reuse a personal admin account.

In Watchpost: Settings › Clients (add the client), then Settings › Email Security tenants: user name, password,
collection interval, *Test connection*, *Collect now*. If the feed returns only isolation records and no messages,
the Data Feed setting or the View Statistics right is missing (see [Troubleshooting](#troubleshooting)).

After turning the Data Feed setting on, wait 10–15 minutes and move the collector's cursor so it picks up the new data
right away (replace `acme` with the tenant ID):

```
docker compose exec worker python esc_collector.py --tenant acme --reset 2
```

## Connect Symantec Endpoint Security

Watchpost uses the ICDm REST API with read-only rights.

1. Sign in to the Endpoint Security console of the tenant (`sep.securitycloud.symantec.com`, EU:
   `sep.eu.securitycloud.symantec.com`) with an Administrator role.
2. **Integration › Client Applications › Add Client Application**, a name such as `watchpost-read-only`.
3. Grant only view/read rights for events (Event Search), incidents (needs SES Complete) and devices. Do not grant
   commands, policies, quarantine or any manage/delete right.
4. Save, then **⋯ › Client Secret** and copy the **OAuth Credentials** value. Store it in a password manager.
5. In Watchpost: Settings › Symantec Endpoint tenants: region (US/EU from the console address), the OAuth
   credentials, *Test connection*, *Collect now*.

The API allows 500 event searches per hour per tenant, shared with other integrations of that tenant; Watchpost
stays below a configurable budget (default 200 per hour). To revoke access, delete the client application.

## Connect Symantec ZTNA

Watchpost reads the Forensics (access) and Audit logs and the list of sites, connectors and applications through the
ZTNA management API ([reference](https://api.luminate.io/), also under Help › API Doc in the admin portal).

1. Sign in to the admin portal (`admin.<tenant>.luminatesec.com`) as a tenant admin.
2. **Settings › Local Directory › API Clients › New**, a name such as `watchpost`, type **Token** (or OAuth 2.0).
   Copy the token (or Client ID and Client Secret): it is shown only once. Store it in a password manager.
3. **Settings › Tenant Roles**: give the API client the **Tenant viewer** role. For a Token client, click
   **Enforce Roles** on the client's page. Do not add the client to any access policy.
4. In Watchpost: Settings › Symantec ZTNA tenants: the tenant name (the part before `.luminatesec.com`), the token
   (or `ClientID:ClientSecret`), *Test connection*, *Collect now*.

*Test connection* also runs one log search. Log search is a POST request: if the test reports HTTP 403 for
`/v2/logs/forensics`, the role does not allow it. The first collection fetches the last 30 days. The API allows
5 requests per second per tenant for all API clients together; Watchpost uses at most 4. To revoke access, delete
the API client.

## Outgoing mail

Settings › Outgoing mail; one setting for the whole installation.

**SMTP**: server, port, STARTTLS or SSL/TLS, user and password (stored encrypted), or no login for an internal relay.
For Microsoft 365 over SMTP: `smtp.office365.com`, STARTTLS, port 587, SMTP AUTH enabled on the mailbox.

**Microsoft 365 (Graph, recommended)**: the app sends as one mailbox only, with a certificate instead of a secret.

1. Settings › Outgoing mail › Microsoft 365 › *Generate certificate*, then download `watchpost-mailer.cer`.
2. Download `Setup-WatchpostMailer.ps1` (setup wizard, step 3, or `tools/` in the repository) and run it in
   PowerShell 7 with the modules `Microsoft.Graph.Applications` and `ExchangeOnlineManagement`, as an admin who may
   create app registrations and manage Exchange:

   ```powershell
   .\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -CertFile .\watchpost-mailer.cer -WhatIf
   .\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -CertFile .\watchpost-mailer.cer -TestOtherMailbox someone@example.com
   ```

   It creates the Entra app with the certificate (no API permission in Entra), sets `CustomAttribute10` on the
   sender mailbox (refuses if it is already used), creates a management scope and assigns **Application Mail.Send**
   limited to that scope (Exchange Online RBAC for Applications), then tests it.
   **Risk:** it changes one attribute of the named mailbox and adds an app, a scope and a role assignment.
   **Rollback:** `.\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -Remove`.
3. Enter the printed Tenant ID and Client ID and the sender address, *Save and test connection*, then send a test
   message. Exchange applies the new right within 30 minutes to 2 hours.

Do not add `Mail.Send` as an application permission in Entra: it would allow sending as every mailbox and makes the
Exchange scope pointless. Renew the certificate before it expires (the home page warns 30 days ahead): generate a
new one, run the script again with the new `.cer`.

*Automatic sending* must be switched on in Outgoing mail before schedules send e-mail; until then reports are only
stored and can be downloaded.

## Backup and restore

Back up two things, separately:

| What | Where | Contains |
| --- | --- | --- |
| Data | `./data` | SQLite databases (settings, encrypted credentials, collected data), reports, logo, logs |
| Master key | `./secrets/master_key` | the key for the encrypted credentials |

For a consistent copy stop the stack first (`docker compose stop`), or use a file-system snapshot (Btrfs, ZFS).
Restore: put both back, check the owner (`PUID`/`PGID`), `docker compose up -d`. Without the master key the data is
readable, but every stored password and API secret must be entered again.

## Troubleshooting

Logs first: `cd /opt/watchpost && docker compose logs --tail=100 web worker` (add `-f` to follow).

| Symptom | Cause and fix |
| --- | --- |
| Browser shows *Forbidden: the host name ... is not allowed* (older versions: a bare *Forbidden*) | The name or IP in the address bar is not in `WATCHPOST_PUBLIC_HOST`. Add it to `.env` (comma-separated), then `docker compose up -d`. A missing `.env` has the same effect: only `localhost` is allowed. |
| Page does not load at all | Container not running (`docker compose ps`), wrong port, or a firewall between you and the host. On the host: `curl -I http://127.0.0.1:8765/` should return `200`. |
| `port is already allocated` / installer says the port is in use | Another service uses 8765. Set `WATCHPOST_PORT=8080` (or another free port) in `.env`, then `docker compose up -d`. |
| `unauthorized` or `denied` when pulling the image | Wrong image name or version in `.env`, or an old `docker login ghcr.io` with an expired token: run `docker logout ghcr.io` and pull again. The image is public and needs no login. |
| Container status keeps restarting | See the log of that container. Most often the owner of `./data` cannot be changed (network share without chown): set `PUID`/`PGID` to the folder's owner. |
| Report schedules run at the wrong hour | `TZ` in `.env` is `UTC` or missing. Set e.g. `TZ=Europe/Berlin`, then `docker compose up -d`. |
| API sign-in fails although the credentials are right | Clock off by minutes (`timedatectl`), or outbound HTTPS blocked: set `WATCHPOST_PROXY` or open the hosts listed under [Requirements](#requirements). Setup wizard step 1 checks both. |
| Email Security tenant shows `all: HTTP 204, 0 records` or only isolation events, although the portal shows thousands of scanned emails | **Platform › Email Data Feed Settings** is off for that client in the Email Security.cloud portal (it is per client, and the View Statistics right does not turn it on). Turn it on, wait 10–15 minutes, then reset the cursor: `docker compose exec worker python esc_collector.py --tenant <id> --reset 2`. Messages from before the switch was turned on are never delivered. If it is on, check that the service user has View Statistics for ETDR, then run a `--reset 24` to rule out a stale cursor. |
| Docker warns *Found multiple config files* | Another compose file is in the same folder. Install Watchpost in its own folder (the installer uses `/opt/watchpost`). |

## Uninstall

This deletes all collected data, settings and the master key. Make a backup first if you may need it again.

```sh
cd /opt/watchpost && docker compose down --remove-orphans
docker image rm $(docker images ghcr.io/kickit-hr/watchpost -q)
cd / && sudo rm -rf /opt/watchpost
```

Then remove the Microsoft 365 app and Exchange scope if you set up Graph mail
(`.\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -Remove`) and delete the Watchpost API users or client
applications in Email Security.cloud and Endpoint Security.

## Run without Docker

Python 3.12+, the `cryptography` package and Chromium or Microsoft Edge for PDF reports:

```sh
pip install -r requirements.txt
python server.py                      # console on http://127.0.0.1:8765, also runs schedules
```

Data goes to `%LOCALAPPDATA%\watchpost` on Windows or `./data` elsewhere (`WATCHPOST_DATA_DIR`), the master key to
`master.key` in the data folder. Without Docker the scheduler runs inside the console process, so schedules run only
while it is running. For a quick look without any credentials: `python demo_data.py` and `python ses_demo.py`.
