#!/bin/sh
# On-premise PostgreSQL + media backup script into backup_data volume
set -e

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
BACKUP_DIR="/backups/${TIMESTAMP}"
mkdir -p "${BACKUP_DIR}"

echo "[EAPMS Backup] Dumping PostgreSQL database..."
PGPASSWORD="${POSTGRES_PASSWORD}" pg_dump \
    -h "${POSTGRES_HOST:-db}" \
    -U "${POSTGRES_USER:-eapms_user}" \
    -d "${POSTGRES_DB:-eapms_db}" \
    -Fc -f "${BACKUP_DIR}/database.dump"

echo "[EAPMS Backup] Archiving local media files..."
tar -czf "${BACKUP_DIR}/media.tar.gz" -C /app media

echo "[EAPMS Backup] Generating SHA-256 checksums..."
(cd "${BACKUP_DIR}" && sha256sum database.dump media.tar.gz > SHA256SUMS)

echo "[EAPMS Backup] Completed: ${BACKUP_DIR}"
