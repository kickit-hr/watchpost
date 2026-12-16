# Upgrading Watchpost

Releases follow semantic versioning: `1.x.y` updates keep the data format, and database changes run automatically
on start. Read [CHANGELOG.md](../CHANGELOG.md) before you upgrade.

## Docker

Run the commands in the installation folder (`/opt/watchpost` when installed with `install.sh`). Prefix `docker` with
`sudo` if your user is not in the `docker` group. The image is public; no `docker login` is needed.

1. Back up `./data` and `./secrets/master_key` (see [INSTALL.md](INSTALL.md#backup-and-restore)):

   ```sh
   cd /opt/watchpost
   docker compose stop
   tar czf watchpost-backup-$(date +%Y%m%d).tgz data secrets .env
   ```

2. Set the new version in `.env` (`WATCHPOST_VERSION=1.0.4`), then:

   ```sh
   sed -i 's/^WATCHPOST_VERSION=.*/WATCHPOST_VERSION=1.0.4/' .env
   docker compose pull
   docker compose up -d
   docker compose logs --tail=50 web worker
   ```

   With `WATCHPOST_VERSION=latest` leave `.env` as it is; `pull` fetches the newest release.
   `compose.yaml` rarely changes between releases; when the changelog says it did, download the new one
   (`curl -fsSLO https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/compose.yaml`) and keep your `.env`.

3. Check Settings › Status and the home page alerts; run *Collect now* on one tenant.

**Rollback:** set the previous `WATCHPOST_VERSION`, restore the backup (`docker compose down`, unpack the archive over
the folder), `docker compose up -d`. Restore the data together with the version: a newer database may not open in an
older release.

## Notes for specific versions

### 1.0.3 / 1.0.4: optional clean-up of SES events

From 1.0.3 the SES import drops type 8031 (File Detection) events without a threat. Events already stored stay until
retention removes them; to remove them now (1.0.3 was never published as an image, so upgrade straight to 1.0.4):

```sh
docker compose exec worker python ses_prune.py                       # dry run: shows what would be deleted
docker compose stop worker                                           # VACUUM locks the database
docker compose run --rm --no-deps worker python ses_prune.py --apply
docker compose start worker
```

Back up `./data` first. Add `--tenant <id>` to clean one SES tenant only. On large databases `--apply` with `VACUUM`
can take several minutes and needs free disk space about the size of the database.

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
