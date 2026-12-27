# Upgrading Watchpost

Releases follow semantic versioning: `1.x.y` updates keep the data format, and database changes run automatically
on start. Read [CHANGELOG.md](../CHANGELOG.md) before you upgrade.

## Docker

1. Back up `./data` and `./secrets/master_key` (see [INSTALL.md](INSTALL.md#backup-and-restore)):

   ```sh
   docker compose stop
   tar czf watchpost-backup-$(date +%Y%m%d).tgz data secrets .env
   ```

2. Set the new version in `.env` (`WATCHPOST_VERSION=1.0.4`), then:

   ```sh
   docker compose pull
   docker compose up -d
   docker compose logs --tail=50 web worker
   ```

3. Check Settings › Status and the home page alerts; run *Collect now* on one tenant.

Code that is merged but not released yet is published as `WATCHPOST_VERSION=main` (moves with every build) and
`sha-<commit>` (fixed). With `main`, step 2 is only `pull` and `up -d`.

**Rollback:** set the previous `WATCHPOST_VERSION`, restore the backup (`docker compose down`, unpack the archive over
the folder), `docker compose up -d`. Restore the data together with the version: a newer database may not open in an
older release.

## Upgrading to 1.1 (login)

From 1.1 the console requires a login. After `docker compose up -d` with the new version:

1. Read the setup token: `docker compose logs web | grep -A1 "setup token"` (or `cat data/setup_token`).
2. Open the console, enter the token and create the first admin. Then add users under Settings › Users.
3. If you used the old `auth` profile (oauth2-proxy), it is gone: remove `AUTH_*` from `.env`, stop it
   (`docker compose --profile auth down` before the upgrade) and use the built-in login. Entra ID sign-in comes later.

To keep working without a login for now, add `WATCHPOST_AUTH=off` to `.env` (not recommended). Version 1.0.x ignores
the new user tables, so a rollback to 1.0.4 works with the same data, only without a login.

## Moving from an older self-built installation

Older installations built the image locally (`build:` in `compose.yaml`), ran as a fixed UID and used the Docker
secret `esc_master_key` and `ESC_*` variables. All of that still works; to switch to the published image:

1. Back up `data/` and `secrets/` as above.
2. Find the current owner of the data folder: `ls -ln data` (numbers in the 3rd and 4th column).
3. Take the new `compose.yaml` and `.env.example`; in `.env` set `PUID`/`PGID` to that owner, otherwise the container
   changes the owner of `data/` to 1000:1000 on start.
4. Keep the existing master key: either copy it to `secrets/master_key`, or keep mounting it as the secret
   `esc_master_key` (a compose override with a `secrets:` entry). The legacy secret always takes priority.
5. Move mail settings that were only in environment variables (`GRAPH_*`) into Settings › Outgoing mail and save;
   the certificate can be generated there and replaced in Entra (or with `Setup-WatchpostMailer.ps1`).
6. `docker compose up -d`, then check Settings › Status. The setup wizard does not appear for installations that
   already have tenants.
7. Enter your organisation name, logo and colour in Settings › Organisation; earlier builds had them in the code.
