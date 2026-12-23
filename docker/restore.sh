#!/bin/sh
# On-premise PostgreSQL + media restore script
set -e

if [ -z "$1" ]; then
    echo "Usage: $0 <backup_timestamp_dir>"
    exit 1
fi

BACKUP_NAME="$1"
case "${BACKUP_NAME}" in
    */*|*..*|*[!A-Za-z0-9._-]*)
        echo "Invalid backup directory name: ${BACKUP_NAME}"
        exit 1
        ;;
esac

BACKUP_DIR="/backups/${BACKUP_NAME}"
if [ ! -f "${BACKUP_DIR}/database.dump" ]; then
    echo "Backup dump not found in ${BACKUP_DIR}"
    exit 1
fi

if [ -f "${BACKUP_DIR}/SHA256SUMS" ]; then
    echo "[EAPMS Restore] Verifying SHA-256 checksums..."
    (cd "${BACKUP_DIR}" && sha256sum -c SHA256SUMS)
fi

echo "[EAPMS Restore] Restoring PostgreSQL from ${BACKUP_DIR}/database.dump..."
PGPASSWORD="${POSTGRES_PASSWORD}" pg_restore \
    --clean --if-exists --single-transaction \
    -h "${POSTGRES_HOST:-db}" \
    -U "${POSTGRES_USER:-eapms_user}" \
    -d "${POSTGRES_DB:-eapms_db}" \
    "${BACKUP_DIR}/database.dump"

if [ -f "${BACKUP_DIR}/media.tar.gz" ]; then
    echo "[EAPMS Restore] Cleaning stale media and restoring media files..."
    find /app/media -mindepth 1 -maxdepth 1 ! -name '.gitkeep' -exec rm -rf {} +
    tar -xzf "${BACKUP_DIR}/media.tar.gz" -C /app
fi

echo "[EAPMS Restore] Completed."
