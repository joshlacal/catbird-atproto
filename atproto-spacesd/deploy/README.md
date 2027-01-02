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

## Storage

Every account with a DID can store data here, so two limits in the unit protect
the disk: `SPACESD_ACCOUNT_STORAGE_LIMIT_BYTES` for one account and
`SPACESD_TOTAL_STORAGE_LIMIT_BYTES` for all of them. Change them in `host.conf`.

- Keep more disk free than the total. The database can be about 10% larger than
  what is charged, and deleting an account needs room for its data a second time
  until the deletion is written back.
- Deleting an account that is full takes several seconds, and other writes wait
  for it.
- The database file does not shrink after a deletion. SQLite overwrites the
  deleted data and uses the space for later writes.
- When the total is reached, every account's writes are refused with
  `507 HostStorageFull`, and `journalctl -u atproto-spacesd` says so.

## Backups

Back up `/var/lib/atproto-spacesd/spaces.sqlite` every night with SQLite's online
backup. Never copy the live file with `cp` or a file backup: recent writes sit in
the `-wal` file next to it. Nest's backup kit (`ops/backups` in
`joshlacal/nest`) takes the copy with `BACKUP_SQLITE_DBS` and has the restore
steps.

A restored copy does not hold what changed after it was made. Records written
since are gone, and a read capability revoked since works again until its owner
revokes it again. An account that deleted its data since then has it back, and
has to delete it again. Backups also hold that data until they expire.

## Updating and rolling back

Take a backup, run any required preflight against the offline backup copy,
change `IMAGE` in `host.conf` to the new digest, then:

```bash
systemctl daemon-reload && systemctl restart atproto-spacesd
```

To roll back, put the previous digest back and do the same. A version from before
the storage limits runs on the newer database and keeps the charges right, but it
enforces no limits.

### Revision preflight before upgrading to canonical 53-bit TIDs

Older `atproto-spacesd` builds could accept explicit revisions with leading
characters `c` through `j` (outside the canonical 53-bit ATProto TID range
`234567ab`..`bzzzzzzzzzzzz`). The updated server enforces canonical
`petrel_core::Tid` parsing and fails closed on writes whenever a writer's stored
head is non-canonical or already at the maximum canonical TID (`bzzzzzzzzzzzz`).
A writer with one of those stored revisions cannot progress by either explicit
or automatic writes, and the server intentionally performs **no automatic
rewrites** of existing data.

Before rolling out the updated image, run a strictly read-only preflight against
an **offline backup copy** of `spaces.sqlite` (produced via SQLite online
backup, never `cp` of a live `-wal` database) or while the service is stopped.

#### Option 1: Built-in read-only CLI preflight

Using the new image (no keys or network required):

```bash
docker run --rm --read-only \
  --mount type=bind,source=/path/to/backup-dir,target=/data,readonly \
  <NEW_IMAGE> atproto-spacesd preflight-revisions /data/spaces.sqlite
```

Or with the standalone binary:

```bash
atproto-spacesd preflight-revisions /path/to/backup/spaces.sqlite
```

The command opens the SQLite file with `SQLITE_OPEN_READ_ONLY` and
`PRAGMA query_only = ON`, inspects both `space_writers.latest_rev` and
`space_inventory_state.latest_rev`, prints a JSON report to stdout, and exits:

- `0`: safe to roll out (`affected_count == 0` in both tables).
- `2`: **stop condition triggered** (one or more non-canonical or exhausted
  revisions found; affected rows are listed in the JSON output).
- `1`: usage, I/O, or database read error.

#### Option 2: Read-only `sqlite3` query

If `sqlite3` is installed on the host, run the equivalent read-only summary
query against the offline backup copy:

```bash
sqlite3 -readonly /path/to/backup/spaces.sqlite <<'SQL'
WITH tables(table_name) AS (
  VALUES ('space_inventory_state'), ('space_writers')
),
classified AS (
  SELECT 'space_writers' AS table_name, latest_rev FROM space_writers
  UNION ALL
  SELECT 'space_inventory_state' AS table_name, latest_rev FROM space_inventory_state
)
SELECT
  t.table_name,
  COUNT(c.latest_rev) AS total_rows,
  COALESCE(SUM(CASE
    WHEN length(c.latest_rev) = 13
     AND substr(c.latest_rev, 1, 1) GLOB '[234567ab]'
     AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
     AND c.latest_rev <> 'bzzzzzzzzzzzz'
    THEN 1 ELSE 0
  END), 0) AS canonical_ok_count,
  COALESCE(SUM(CASE
    WHEN length(c.latest_rev) = 13
     AND substr(c.latest_rev, 1, 1) GLOB '[cdefghij]'
     AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
    THEN 1 ELSE 0
  END), 0) AS legacy_c_to_j_count,
  COALESCE(SUM(CASE
    WHEN c.latest_rev IS NOT NULL AND NOT (
      length(c.latest_rev) = 13
      AND substr(c.latest_rev, 1, 1) GLOB '[234567abcdefghij]'
      AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
    )
    THEN 1 ELSE 0
  END), 0) AS other_noncanonical_count,
  COALESCE(SUM(CASE
    WHEN c.latest_rev IS NOT NULL AND NOT (
      length(c.latest_rev) = 13
      AND substr(c.latest_rev, 1, 1) GLOB '[234567ab]'
      AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
    )
    THEN 1 ELSE 0
  END), 0) AS noncanonical_count,
  COALESCE(SUM(CASE WHEN c.latest_rev = 'bzzzzzzzzzzzz' THEN 1 ELSE 0 END), 0) AS exhausted_count,
  COALESCE(SUM(CASE
    WHEN c.latest_rev IS NOT NULL AND (
      c.latest_rev = 'bzzzzzzzzzzzz'
      OR NOT (
        length(c.latest_rev) = 13
        AND substr(c.latest_rev, 1, 1) GLOB '[234567ab]'
        AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
      )
    )
    THEN 1 ELSE 0
  END), 0) AS affected_count
FROM tables t
LEFT JOIN classified c ON c.table_name = t.table_name
GROUP BY t.table_name
ORDER BY t.table_name;
SQL
```

#### Operator stop condition

**STOP the rollout** if the preflight exits non-zero or reports any non-zero
`affected_count` (`noncanonical_count > 0` or `exhausted_count > 0`) in **either**
`space_writers` or `space_inventory_state`. Proceed with upgrading only when
`affected_count = 0` for both tables.

#### Recovery decision before rollout

Do **not** attempt an automatic or in-place rewrite of `latest_rev` at startup:
rewriting stored revisions invalidates materialized `space_writers` /
`space_inventory_state` LtHash commitments and breaks incremental sync cursors
held by peers.

If the stop condition triggers:

1. **Hold the upgrade**: keep the previous image running (or keep the service
   stopped during a maintenance window) until every affected row is resolved.
2. **Inspect the affected `(space_uri, writer_did, latest_rev)` rows** reported
   by `preflight-revisions` (or query them read-only from `space_writers` and
   `space_inventory_state`).
3. **Choose an explicit recovery path per affected writer/space**:
   - **Disposable / test or owner-approved reset**: have the account clear its
     hosted data via `com.atproto.space.deleteAccountData` or rotate to a new
     Space URI, then re-verify on a fresh backup.
   - **Preserved production data**: execute a reviewed, offline migration into a
     new Space (or a coordinated offline re-index that recomputes `space_writers`
     and `space_inventory_state` commitments and triggers a full snapshot resync
     on peers) rather than mutating revisions in place.
4. **Re-run the read-only preflight** on a fresh backup copy and roll out the
   new image only once both tables report `affected_count = 0` (exit code `0`).
