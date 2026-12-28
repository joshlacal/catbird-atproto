# Running atproto-spacesd

`atproto-spacesd.service` runs one container from an image pinned by digest, as
an unprivileged user, with a read-only file system, no capabilities and no port
open beyond `127.0.0.1:4100` on the host. A reverse proxy or tunnel on the host
publishes it over HTTPS.

Run exactly **one** instance. Used request signatures are remembered in memory,
so a second instance would accept a signed request again.

## Before you start

- Docker, `curl` and `openssl` on the host.
- The image digest. `.github/workflows/release.yml` publishes the image.
- A public HTTPS name. The unit uses `did:web:spaces.catbird.blue`. **Settle the
  name before the first real account uses it:** tokens and credentials name the
  service's DID, and accounts publish its address.
- A nightly backup of the database, see [Backups](#backups).

## Install

Run as root from a checkout of this repository.

1. Create the user and directories:

   ```bash
   useradd --system --no-create-home --shell /usr/sbin/nologin atproto-spacesd
   install -d -m 0755 /etc/atproto-spacesd
   install -d -m 0700 -o atproto-spacesd -g atproto-spacesd \
     /etc/atproto-spacesd/keys /var/lib/atproto-spacesd
   ```

2. Create the two keys, once. This refuses to replace a key that exists:

   ```bash
   new_key() {
     local path="/etc/atproto-spacesd/keys/$1"
     [ ! -e "$path" ] || { echo "$path already exists"; return 1; }
     (umask 077 && openssl rand -out "$path" 32) && chown atproto-spacesd: "$path"
   }
   new_key signing.key
   new_key kem.key
   ```

   Copy both into the password manager now (`base64 < file`), and do not put
   them in the backup bucket. A new signing key gives the service a new
   identity: credentials it issued before stop working.

3. Install the unit, and set the two values that belong to this host:

   ```bash
   install -m 0644 atproto-spacesd/deploy/atproto-spacesd.service /etc/systemd/system/
   install -d /etc/systemd/system/atproto-spacesd.service.d
   printf '[Service]\nEnvironment=IMAGE=%s\nEnvironment=RUN_AS=%s\n' \
     '<IMAGE>@sha256:<DIGEST>' "$(id -u atproto-spacesd):$(id -g atproto-spacesd)" \
     > /etc/systemd/system/atproto-spacesd.service.d/host.conf
   systemctl daemon-reload
   systemctl enable --now atproto-spacesd
   ```

   `systemctl start` returns only once `/health` answers. A service that stays
   down says why in `journalctl -u atproto-spacesd`.

4. Point the reverse proxy at `127.0.0.1:4100`, and check from outside:

   ```bash
   curl -fsS https://spaces.catbird.blue/health
   curl -fsS https://spaces.catbird.blue/.well-known/did.json
   ```

   The DID document must name the public `https://` address, never a local one.

5. Restart the service and fetch the DID document again. Its keys must not change.

## Monitoring

`GET /health` answers `200 {"status":"ok"}` when the service can read its
database, and `503` when it can't. Check it on the host, and through the public
name so that a broken proxy or certificate shows up too.

## Backups

Back up `/var/lib/atproto-spacesd/spaces.sqlite` every night with SQLite's online
backup. Never copy the live file with `cp` or a file backup: recent writes sit in
the `-wal` file next to it. Nest's backup kit (`ops/backups` in
`joshlacal/nest`) takes the copy with `BACKUP_SQLITE_DBS` and has the restore
steps.

A restored copy does not hold what changed after it was made. Records written
since are gone, and a read capability revoked since works again until its owner
revokes it again.

## Updating and rolling back

Take a backup, change `IMAGE` in `host.conf` to the new digest, then:

```bash
systemctl daemon-reload && systemctl restart atproto-spacesd
```

To roll back, put the previous digest back and do the same.
