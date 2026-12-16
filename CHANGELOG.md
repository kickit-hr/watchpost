# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Symantec Endpoint lists get the same tools as the Email Security lists: filters (events: type, feature, device, user;
  incidents: severity, priority; devices: operating system, status, online, agent version) and a Columns menu to show,
  hide and reorder columns (one setting per kind of list: events, incidents, devices). New endpoint `/api/ses/facets`;
  `/api/ses/events` and `/api/ses/incidents` accept the filters as `a|b` lists.
- Optional event columns: IP, file path, SHA-256, message, type ID; incident: type, conclusion, resolution; device: IP, domain, user.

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
