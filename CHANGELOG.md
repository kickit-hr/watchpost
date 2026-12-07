# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## [1.0.1] – 2026-12-07

### Added
- Category filters in Email Security › Threats and Messages › Search are now multiple choice with checkboxes
  (e.g. all except Clean), with an "only" shortcut per category.
- Symantec Endpoint › Devices: filter by device group.
- API: `category` on `/api/messages` and `/api/incidents` accepts a comma-separated list.

### Fixed
- Settings › Outgoing mail: the Microsoft 365 Tenant ID now accepts the tenant's domain (e.g. `contoso.onmicrosoft.com`)
  as well as a GUID, so settings migrated from `GRAPH_TENANT_ID=<domain>` can be saved in the console.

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
