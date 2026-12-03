#!/usr/bin/env bash
#
# protobay backup: a consistent SQLite snapshot plus the content-addressed
# blob store.
#
# protobay keeps SQLite in WAL mode while the server is live. `VACUUM INTO`
# writes a transactionally consistent, fully defragmented copy without stopping
# the server. Blobs are immutable and content-addressed, so a blob archive
# taken after the database snapshot is always consistent with it.
#
# Install as /usr/local/bin/protobay-backup (chmod 0755) and run as root:
#   sudo install -m 0755 examples/deploy/digitalocean/backup.sh /usr/local/bin/protobay-backup
#
# Schedule it with cron (nightly at 03:15), for example:
#   15 3 * * * /usr/local/bin/protobay-backup >> /var/log/protobay-backup.log 2>&1
#
# or with a systemd timer. /etc/systemd/system/protobay-backup.service:
#   [Unit]
#   Description=protobay nightly backup
#   [Service]
#   Type=oneshot
#   ExecStart=/usr/local/bin/protobay-backup
# /etc/systemd/system/protobay-backup.timer:
#   [Unit]
#   Description=Run the protobay backup nightly
#   [Timer]
#   OnCalendar=*-*-* 03:15:00
#   Persistent=true
#   [Install]
#   WantedBy=timers.target
# then:  sudo systemctl daemon-reload && sudo systemctl enable --now protobay-backup.timer
#
set -euo pipefail

DATA_DIR="${PROTOBAY_STORAGE_DATA_DIR:-/var/lib/protobay}"
BACKUP_DIR="${PROTOBAY_BACKUP_DIR:-/var/backups/protobay}"
KEEP_DAYS="${PROTOBAY_BACKUP_KEEP_DAYS:-14}"

DB="${DATA_DIR}/protobay.db"
BLOBS="${DATA_DIR}/blobs"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${BACKUP_DIR}/${STAMP}"

if [[ ! -f "${DB}" ]]; then
	echo "protobay-backup: database not found: ${DB}" >&2
	exit 1
fi

mkdir -p "${DEST}"

# Online, consistent snapshot. VACUUM INTO requires the target not to exist.
sqlite3 "${DB}" "VACUUM INTO '${DEST}/protobay.db'"

# Archive the blob directory so the snapshot is self-contained.
if [[ -d "${BLOBS}" ]]; then
	tar -C "${DATA_DIR}" -czf "${DEST}/blobs.tar.gz" blobs
else
	echo "protobay-backup: no blob directory at ${BLOBS} (skipping)" >&2
fi

# Prune snapshots older than KEEP_DAYS.
find "${BACKUP_DIR}" -mindepth 1 -maxdepth 1 -type d -mtime "+${KEEP_DAYS}" -exec rm -rf {} +

echo "protobay-backup: wrote ${DEST}"
