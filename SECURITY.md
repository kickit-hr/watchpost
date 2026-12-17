# Security policy

Watchpost is a personal side project, provided as-is (see the README and the Apache License 2.0, sections 7 and 8).
Security reports are welcome and read, but there is no guaranteed response time or fix.

## Reporting a vulnerability

Please report privately through GitHub: **Security › Report a vulnerability** in this repository. Do not open a
public issue for a vulnerability. Include the version, how to reproduce it and the impact you expect.

## Supported versions

Only the latest release gets fixes.

## Design notes for operators

- The console requires a login: local accounts (scrypt password hashes), sessions in an HttpOnly, SameSite=Strict
  cookie (only a SHA-256 of the token is stored), lockout after failed logins, permissions per client checked on the
  server for every request (a response without a check is refused). Keep the console on an internal network or VPN,
  and use the `tls` profile for HTTPS. See [docs/INSTALL.md](docs/INSTALL.md#access-to-the-console).
- The first admin needs a one-time setup token from the log, so nobody else on the network can claim the console.
- Requests that change data need a custom header and JSON (CSRF protection); the `Host` header is checked against
  `WATCHPOST_ALLOWED_HOSTS` (DNS rebinding protection).
- Stored credentials (portal passwords, API secrets, SMTP password, mail certificate key) are encrypted with
  AES-256-GCM. The master key is kept outside the database; protect and back it up separately.
- The container drops root after fixing folder ownership and runs as `PUID:PGID`.
- Use read-only API accounts: View Statistics for Email Security.cloud, view-only client applications for Endpoint
  Security, and Exchange RBAC for Applications limited to one mailbox for Microsoft 365.
- Collected data contains personal data (e-mail addresses, user names). See [PRIVACY.md](PRIVACY.md) for retention,
  data subject requests and the audit log.
