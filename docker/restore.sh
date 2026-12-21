#!/bin/sh
# On-premise PostgreSQL + media restore script
set -e

if [ -z "$1" ]; then
    echo "Usage: $0 <backup_timestamp_dir>"
    exit 1
fi

BACKUP_DIR="/backups/$1"
if [ ! -f "${BACKUP_DIR}/database.dump" ]; then
    echo "Backup dump not found in ${BACKUP_DIR}"
    exit 1
fi

echo "[EAPMS Restore] Restoring PostgreSQL from ${BACKUP_DIR}/database.dump..."
PGPASSWORD="${POSTGRES_PASSWORD}" pg_restore \
    --clean --if-exists \
    -h "${POSTGRES_HOST:-db}" \
    -U "${POSTGRES_USER:-eapms_user}" \
    -d "${POSTGRES_DB:-eapms_db}" \
    "${BACKUP_DIR}/database.dump"

if [ -f "${BACKUP_DIR}/media.tar.gz" ]; then
    echo "[EAPMS Restore] Restoring media files..."
    tar -xzf "${BACKUP_DIR}/media.tar.gz" -C /app
fi

echo "[EAPMS Restore] Completed."
