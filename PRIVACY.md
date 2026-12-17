# Privacy and GDPR

Watchpost stores security logs that contain personal data. This page describes what is stored, where it is stored,
for how long, and which tools help you meet the GDPR. It is technical documentation, not legal advice.

## Roles

- **You run Watchpost, so you are responsible for the data in it.** Watchpost is software that you install, and
  the publisher has no access to your installation or to its data.
- If you are a managed service provider and you run Watchpost for your clients, you are usually a **processor** acting for
  each client, who is the **controller**. You need a data processing agreement (GDPR art. 28) that covers security log
  analysis and reporting.
- If you run it for your own organisation, you are the controller.
- Add the processing to your record of processing activities (art. 30). A template entry is at the end of this page.

## What is collected

| Source | Data | Personal data |
|---|---|---|
| Email Security.cloud Data Feeds | per message: sender, recipients, From and Reply-To, subject, sender IP and country, size, SPF/DKIM/DMARC, attachment names and hashes, URLs, detections, actions; click-time clicks (who clicked which URL, from which IP); raw JSON as received | e-mail addresses, names in From headers, subjects, IP addresses, file names, URLs |
| Symantec Endpoint Security (ICDm) API | events (time, type, severity, device, user, threat, file name and path, action), incidents, device inventory (name, OS, IP, last user, agent version) | user names, device names, IP addresses, file paths with user folders |
| Console | audit log (time, user from the reverse proxy or `local`, action, record id or fingerprint) | administrator identity |
| Outgoing mail | report recipients, sender address, SMTP user | e-mail addresses |

Watchpost does not collect message bodies or attachment contents. Low-level SES telemetry (process, file, registry and
network activity and file-detection policy hits without a threat) is dropped on import (see `ses_db.py`, `SES_EVENT_FILTER`).

## Where it is stored

Everything is stored in the data folder (`WATCHPOST_DATA_DIR`, in Docker `/data`):

- `control.sqlite`: clients, tenants, schedules, settings, audit log. Passwords, OAuth credentials, the SMTP password and
  the private key of the mail certificate are encrypted with AES-256-GCM. The master key is outside the database
  (Docker: `./secrets/master_key`, or `WATCHPOST_MASTER_KEY_FILE`, or `master.key` in the data folder).
- `tenants/<id>/esc.sqlite`: Email Security data, one database per tenant.
- `ses/<id>/ses.sqlite`: Symantec Endpoint data, one database per tenant.
- `reports/` (`WATCHPOST_REPORT_DIR`; in Docker `/data/reports`): generated reports (HTML and PDF).
- `collector.log`: collection log (tenant ids, counts, errors; no message content).

The SQLite databases themselves are **not encrypted**. Put the data folder on an encrypted volume (for example an
encrypted Synology shared folder, LUKS or BitLocker). Back up the master key separately from the data, and protect
backups the same way as the data.

Watchpost sends data only to the Symantec APIs it collects from and to the mail server you configure. There is no
telemetry and no call to the publisher.

## How long it is kept

Settings › Data retention:

| Data | Default | Range |
|---|---|---|
| Email Security details (messages, items, incidents, clicks, raw JSON) | 90 days | 7–365 |
| Email Security daily counts (per day, category, direction; no personal data) | 400 days | 90–1100 |
| Symantec Endpoint details (events, incidents) | 90 days | 7–365 |
| Symantec Endpoint daily counts (per day and severity; no personal data) | 400 days | 90–1100 |
| Audit log | 365 days | 30–3650 |

Each ESC and SES tenant can override the detail retention, for example when a client's contract requires a shorter one.
Retention is applied every hour and after each collection. Shortening it permanently deletes older data and asks for
confirmation. Generated reports in `reports/` are not deleted automatically, so delete them according to your own policy.

## Data subject requests (art. 15 and 17)

Settings › Privacy:

- **Search** finds everything about one e-mail address or user name in the selected client or in all clients, and shows
  the count per tenant and table.
- **Export (JSON)** downloads the records (messages, items, incidents, clicks, SES events, devices) to answer an access
  request. Review the export before you hand it over, because it can contain data about other people (for example
  other recipients of the same message).
- **Delete** removes the messages that involve the address (with their items, incidents, clicks and raw JSON),
  the person's SES events, and the link between a device and the person. Daily counts stay.
  Data that is still in the Data Feed (last 7 days) can return on the next collection, so repeat the deletion after
  a week if needed.

Searches, exports and deletions are written to the audit log with a short SHA-256 fingerprint of the address, never the
address itself.

## Pseudonymised reports (art. 25 and 32)

Each report schedule has a **Privacy** option, which is on by default for new schedules. When it is on, the report masks
e-mail addresses and user names (`a***@example.com`, `DOMAIN\j***`), hides subjects, and masks user folders in file paths.
Domains, counts, threat names and device names stay visible. Use it when the report goes beyond the client's IT
security team.

## Access and audit

The console requires a login; permissions are given per client (admin, full or read). Read access can be
**pseudonymised**: addresses and user names are masked, subjects hidden and raw events left out, as in pseudonymised
reports, and text search is off. Keep the console on an internal network or VPN.

The audit log records, with the user name and client address: logins (also failed ones), logouts, changes to users
and permissions, password changes, refused requests, setting changes and reads of personal data (message details,
text searches, SES event and incident details, data subject requests). A user with full access on a client sees the
audit entries of that client; admins see all.

## Record of processing activities (template)

- **Purpose:** detection and analysis of e-mail and endpoint security threats; security reporting to the client.
- **Legal basis:** legitimate interest in network and information security (art. 6(1)(f), recital 49); for a processor,
  the controller's instructions under the DPA.
- **Data subjects:** employees and other users of the client's e-mail and endpoints; external senders and recipients.
- **Categories of data:** e-mail addresses, names in headers, subjects, IP addresses, user and device names, file names
  and paths, URLs, security events.
- **Recipients:** the controller's IT and security staff; report recipients named in the schedules.
- **Transfers outside the EU/EEA:** none by Watchpost. Broadcom's own services are covered by your contract with Broadcom.
- **Retention:** as configured in Settings › Data retention (defaults above).
- **Security measures:** encrypted credentials, network-restricted console, audit log, pseudonymised reports, encrypted
  storage volume and backups (your responsibility).
