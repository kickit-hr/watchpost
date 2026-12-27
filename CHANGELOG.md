# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Guided setup (Settings › Add client or tenant): client, platform, access data, connection test, collection and
  retention, first collection of the last 7 days, report. Every step saves and opens the next one; a failed test
  blocks the next step, and the tenant can be saved as inactive and continued later. The first-run setup wizard
  shows the settings inside its steps instead of sending the user to other pages and back.
- Pages with data refresh 60 seconds after their last load and show when that was. Filters, list page, open details
  and forms are kept; when the server does not answer, the old numbers stay and the time turns red.
- Settings › Status lists the collection state of all visible tenants of both platforms.

### Changed
- The whole navigation is in the left sidebar and is the same on every page; the header holds filters, language and
  the user menu. On phones the sidebar opens from a button.
- Automatic collection of a tenant added with the guide starts when its first collection has ended.
- Confirmations are dialogs of the application instead of browser prompts.
- API: saving a tenant with `is_new: false` and an unknown ID, or a new Email Security tenant without a client, is
  refused.

### Fixed
- The form for a new Email Security tenant could overwrite an existing tenant with the same ID, and its client list
  was empty, which created an extra client.
- A message addressed to several organisations no longer adds the domains and addresses of the others to the client's
  inbound domains, top recipients, quarantine recipients and reports. "Affected recipients" counts single own
  recipients of inbound threats (before: different recipient lists, outbound included), as on the Top lists page.
- The tile that opens the Threats page counted malware and phishing messages while the page lists every incident. It
  is now "Incidents (all detections)" with the number of the page. On the home page "malware + phishing" opens those messages.
- The action of a message with a PEN ID reads "Block · quarantined": the feed reports only "Block" for messages that
  Anti-Malware keeps in the administrator quarantine.
- The tiles of the Quarantine page filter its message list.
- Rows of the bar lists on Click-time, Quarantine and Threats filter the list below them, and a sender domain on
  Authentication opens its inbound messages, so the number of rows is the number shown. Before, all messages of the
  recipient or sender were opened (and none for a malware name).
- A row on the Top lists page opened every message of that recipient, sender domain or address. It now opens exactly
  the messages the list counted; countries can be opened too.
- "All clear" was shown without data. The home page now says "Incomplete data" when collection failed, is late or no
  platform is connected, and names a platform that is not part of the status.
- The sign-out after 8 h without activity did not work while a page was open: automatic requests no longer count.
- A server error in a background request no longer empties the client and tenant lists.
- The status dot takes the collection frequency into account (tenants collected every 6 h or less often were always late).
- Contrast of "saved", "yes" and the Spam / Clean / Other labels; fields outside their card at 1280–1440 px; KPI tiles
  in one row; no quota line for an unconnected Symantec Endpoint tenant.

## [1.1.0] – 2026-12-17

### Breaking
- **The console requires a login.** After the upgrade the web log shows a one-time setup token for creating the first
  admin (`docker compose logs web`). `WATCHPOST_AUTH=off` keeps the old behaviour without a login (not recommended).
  See [docs/UPGRADE.md](docs/UPGRADE.md#upgrading-to-11-login).
- The optional `auth` profile (oauth2-proxy) is removed, and the `X-Forwarded-Email` header is no longer trusted for
  the audit log (anyone reaching the port could set it).

### Added
- Users and permissions per client: admin (everything), **full** on a client (tenants, credentials, collection,
  schedules, retention per tenant, privacy requests, deleting tenants and the client, users of that client) and
  **read** (views data and reports), optionally **pseudonymised** (addresses and user names masked, subjects hidden,
  raw events left out, text search off). Settings › Users; user menu with Change password and Sign out.
- Local accounts with scrypt password hashes, a password change at the first login, lockout after 5 failed logins,
  limits per client address, sessions that end after 8 h without activity or 24 h after login.
- Every API request is checked on the server against the user's clients; lists show only allowed clients, and a
  response without an authorisation check is refused (default deny). Tests in `tests/` run in CI.
- `manage.py`: `create-admin`, `reset-password`, `unlock`, `list-users` for recovery.
- Audit log: user name and client address on every entry; logins, logouts, user and permission changes, password
  changes and refused requests. Users with full access see the audit log of their clients.
- Optional `tls` compose profile: Traefik with a Let's Encrypt certificate (DNS-01 through acme-dns by default) that
  renews itself; Secure cookie behind HTTPS (`WATCHPOST_COOKIE_SECURE`), `WATCHPOST_TRUSTED_PROXIES`.
- `/healthz` for the container health check.
- Users have a kind (own staff / client staff) and an authentication source, prepared for client access and
  Entra ID sign-in later.

### Fixed
- Email Security: records received twice (a cursor reset, or Collect now during automatic collection) no longer
  create duplicate incidents, clicks, isolation events or attachments when a field such as the malware name is
  empty. Existing duplicates are removed on the first start; the first copy is kept.

## [1.0.4] – 2026-12-16

### Fixed
- The image builds without Docker Hub: the base image, BuildKit and QEMU (binfmt) come through `mirror.gcr.io`.
  1.0.3 has the same code but its image could not be built because Docker Hub refused GitHub's runners.

## [1.0.3] – 2026-12-16

### Added
- Lists show 25, 50 or 100 rows with page navigation: Email Security (latest incidents, incidents, message search,
  quarantine, clicks, authentication) and Symantec Endpoint (latest incidents, events, incidents, devices).
  The server returns `total` and accepts `limit`/`offset` for these lists.
- Message lists (latest incidents, incidents, message search, quarantine) have the same columns – time, sender,
  recipient, subject, category, verdict, action, policy – and filters for category, verdict, action and policy.
  Columns can be shown, hidden and reordered (one setting for all these lists, kept in the browser).
- New endpoint `/api/facets` (verdict, action and policy values for the filters); index `ix_incident_ref`.

### Changed
- The KPI tiles stay above every Email Security and Symantec Endpoint subpage; the content below changes.
- Period, domain, direction, tenant and list filters are menus like Threats / Messages instead of native drop-downs.
- Symantec Endpoint menu: Events and Incidents under Threats, Settings as a drop-down; pages opened from it keep the menu.
- SES import filter: type 8031 (File Detection, e.g. `CUSTOM_APPLICATION_BEHAVIORS` policy hits) without a threat is
  now dropped at any severity. On a real tenant this was about 90 % of the events that passed the filter. File
  detections with a threat are kept. `ses_prune.py` removes the same events from existing databases
  (dry run by default, `--apply` deletes and runs `VACUUM`). `SES_EVENT_FILTER=0` still stores everything.

### Fixed
- Reports in the Email Security menu no longer replaces the menu with a single Reports button.

## [1.0.2] – 2026-12-07

### Added
- `deploy/install.sh`: one-command installation on a Linux Docker host (checks requirements, writes `.env` with the
  host address, owner, time zone and latest release, starts the stack, prints the console address and master key).

### Fixed
- Sidebar: the organisation name (or "Watchpost" when none is set) now stays next to an uploaded logo
  instead of disappearing; long names are shortened with an ellipsis and shown in full on hover.
- The container hands a root-owned `./secrets` folder (created by Docker on first start) to `PUID:PGID`.

### Changed
- A request with a host name that is not in `WATCHPOST_PUBLIC_HOST` now gets an explanation (which host was refused,
  what is allowed, how to fix it) instead of a bare `Forbidden`, and the log names the refused host once.

## [1.0.1] – 2026-12-07

### Added
- Category filters in Email Security › Threats and Messages › Search are now multiple choice with checkboxes
  (e.g. all except Clean), with an "only" shortcut per category.
- Symantec Endpoint › Devices: filter by device group.
- API: `category` on `/api/messages` and `/api/incidents` accepts a comma-separated list.

### Fixed
- Settings › Outgoing mail: the Microsoft 365 Tenant ID now accepts the tenant's domain (e.g. `contoso.onmicrosoft.com`)
  as well as a GUID, so settings migrated from `GRAPH_TENANT_ID=<domain>` can be saved in the console.
- Symantec Endpoint: after new API credentials are saved, the web and worker processes no longer keep using the old
  token for up to an hour (the token cache key now includes the credentials).

### Changed
- Symantec Endpoint collection status shows new events against events received (e.g. `0 new of 5234 received`),
  so a tenant whose events are all filtered low-level telemetry no longer looks like a broken connection.

## [1.0.0] – 2026-12-07

First public release of Watchpost (previously an internal tool).

### Added
- Email Security.cloud collection from the Data Feeds API: overview, threats, click-time, authentication, search,
  quarantine and top lists per client and tenant.
- Symantec Endpoint Security collection (event search, incidents, devices) with an hourly API budget.
- Multiple clients, each with one or more Email Security and Endpoint tenants.
- Scheduled HTML/PDF reports for Email Security and Endpoint, in English or Croatian, with optional pseudonymisation;
  sending by SMTP or Microsoft 365 Graph (certificate, Exchange RBAC for Applications).
- Settings › Organisation: own name, logo, colour, report footer and sender name (white-label).
- Configurable retention globally and per tenant; 6 and 12 month periods from daily counts.
- Privacy tools: search, export and deletion per e-mail address or user name; audit of reads and changes.
- First-run setup wizard with environment checks; home page alerts for certificate expiry, failed collection and
  failed sending.
- Docker image for linux/amd64 and linux/arm64 on GHCR, `PUID`/`PGID`, master key created on first start, optional
  login profile (oauth2-proxy), `tools/Setup-WatchpostMailer.ps1`.
- English console and reports with Croatian translation.

### Changed (compared with the internal version)
- English is the source language of code, logs and API messages; stored categories `Ostalo`/`Čisto` are migrated to
  `Other`/`Clean` automatically.
- Environment variables are named `WATCHPOST_*`; the old `ESC_*` names still work.
- Mail settings live only in the console; `GRAPH_*` variables are read only as a fallback.
