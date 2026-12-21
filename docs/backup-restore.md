# Резервное копирование и восстановление

Все данные хранятся в постоянных именованных Docker volumes:
- `postgres_data` — база данных PostgreSQL 16
- `media_data` — фотографии, QR, сгенерированные PDF и документы
- `static_data` — собранная статика
- `backup_data` — локальные архивы бэкапов (`/backups`)

## Создание резервной копии
```bash
docker compose exec web /app/docker/backup.sh
```
Создаётся каталог `/backups/<YYYYMMDD_HHMMSS>/` с `database.dump` (`pg_dump -Fc`) и `media.tar.gz`.

## Восстановление из резервной копии
```bash
docker compose exec web /app/docker/restore.sh <YYYYMMDD_HHMMSS>
```

Рекомендуется выполнять регулярный cron-бэкап на сервере и периодически проверять восстановление на тестовом стенде.
