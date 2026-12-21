# Enterprise Access Pass Management System (EAPMS)

Корпоративная on-premise система управления постоянными и временными пропусками сотрудников и посетителей на базе **Python 3.12+ / Django 5.2 / DRF / PostgreSQL 16 / Celery / Redis / Nginx / Bootstrap 5.3**.

## Быстрый старт (Docker Compose)

1. Создайте рабочие файлы конфигурации из шаблонов (обязательно перед первым запуском):
   ```bash
   cp .env.example .env
   cp docker-compose-sample.yml docker-compose.yml
   ```
2. Задайте секреты и выберите транспортный режим в `.env`:
   - **HTTPS (по умолчанию, `ENABLE_SSL=True`)**: поместите TLS-сертификаты (`server.crt`, `server.key`) в `docker/certs/` (см. [docs/deployment.md](docs/deployment.md)).
   - **HTTP-only (без SSL)**: укажите `ENABLE_SSL=False`, `EAPMS_PUBLIC_BASE_URL=http://<host>` и `DJANGO_CSRF_TRUSTED_ORIGINS=http://<host>` в `.env` (сертификаты не требуются).
3. Запустите стек:
   ```bash
   docker compose up -d --build
   docker compose logs -f
   ```
4. Создайте первичного администратора (`SYSTEM_ADMIN`):
   ```bash
   docker compose exec web python manage.py bootstrap_eapms --username admin --password "<STRONG_PASSWORD>"
   ```
5. Остановка без удаления данных (volumes сохраняются):
   ```bash
   docker compose down
   ```

## Изменение внешних портов Nginx (например, порт `8888` вместо `80`)

Если порт `80` (или `443`) на сервере уже занят, вы можете вынести внешний порт Nginx на любой свободный (например, `8888`). Внутренний порт контейнера Nginx при этом остаётся `80`.

### Способ 1 (рекомендуемый — через `.env`)
Задайте внешний порт в `.env` (а также обновите `EAPMS_PUBLIC_BASE_URL` и `DJANGO_CSRF_TRUSTED_ORIGINS`, указав новый порт, чтобы корректно работали CSRF и ссылки в QR-кодах):
```env
ENABLE_SSL=False
HTTP_PORT=8888
EAPMS_PUBLIC_BASE_URL=http://access.company.local:8888
DJANGO_CSRF_TRUSTED_ORIGINS=http://access.company.local:8888,http://localhost:8888
```
*(Если используется HTTPS на нестандартном порту, аналогично задайте `HTTPS_PORT=8443` и `https://<host>:8443`.)*

### Способ 2 (напрямую в `docker-compose.yml`)
В секции `services.nginx.ports` файла `docker-compose.yml` измените левую часть маппинга `<ВНЕШНИЙ_ПОРТ>:<ВНУТРЕННИЙ_ПОРТ>`:
```yaml
  nginx:
    ports:
      - "8888:80"
      # Если HTTPS не используется (ENABLE_SSL=False), строку 443 можно удалить/закомментировать
      # - "8443:443"
```
После изменения портов перезапустите стек:
```bash
docker compose up -d
```
После запуска система будет доступна по адресу `http://<host>:8888/`.

## Добавление SSL-сертификатов в Nginx (Docker) при `ENABLE_SSL=True`

Когда в `.env` задано `ENABLE_SSL=True`, контейнер `nginx` автоматически подключает `docker/nginx-ssl.conf` и ожидает два файла внутри контейнера по пути `/etc/nginx/certs/`:
- `/etc/nginx/certs/server.crt` — сертификат сервера (или полная цепочка `fullchain.pem`)
- `/etc/nginx/certs/server.key` — приватный ключ (`privkey.pem`)

В `docker-compose.yml` локальный каталог `./docker/certs` проброшен внутрь контейнера в режиме только чтения (`./docker/certs:/etc/nginx/certs:ro`).

### 1. Разместите сертификаты на хосте
**Корпоративный CA или Let's Encrypt:**
```bash
mkdir -p docker/certs
cp /path/to/fullchain.pem docker/certs/server.crt
cp /path/to/privkey.pem docker/certs/server.key
chmod 644 docker/certs/server.crt
chmod 600 docker/certs/server.key
```

**Самоподписанный сертификат (для внутренней сети / теста):**
```bash
mkdir -p docker/certs
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout docker/certs/server.key \
  -out docker/certs/server.crt \
  -subj "/CN=access.company.local"
```

### 2. Настройте `.env` для HTTPS
```env
ENABLE_SSL=True
HTTP_PORT=80
HTTPS_PORT=443
EAPMS_PUBLIC_BASE_URL=https://access.company.local
DJANGO_CSRF_TRUSTED_ORIGINS=https://access.company.local
```
*(Если внешний HTTPS-порт отличается от `443`, например `8443`, укажите `HTTPS_PORT=8443` и добавьте `:8443` в `EAPMS_PUBLIC_BASE_URL` и `DJANGO_CSRF_TRUSTED_ORIGINS`.)*

### 3. Примените изменения в Docker
```bash
docker compose up -d web nginx
docker compose logs -f nginx
```
При последующем обновлении сертификатов без пересоздания контейнера выполните:
```bash
docker compose exec nginx nginx -t && docker compose exec nginx nginx -s reload
```

> **Примечание:** Файлы в `docker/certs/` (кроме `.gitkeep`) исключены в `.gitignore` и не попадают в Git.

## Документация

- [docs/architecture.md](docs/architecture.md) — архитектура и модули
- [docs/adr.md](docs/adr.md) — архитектурные решения (ADR)
- [docs/deployment.md](docs/deployment.md) — развёртывание, `.env`, миграции, HTTPS/HTTP-only, порты, обновления и логи
- [docs/backup-restore.md](docs/backup-restore.md) — резервное копирование и восстановление
- [docs/qr-security.md](docs/qr-security.md) — динамический и статический QR, ротация ключей
- [docs/integrations-acs-vms.md](docs/integrations-acs-vms.md) — интеграции СКУД и VMS (включая границы Mock-адаптеров)
- [docs/api-webhooks.md](docs/api-webhooks.md) — REST API v1, OpenAPI и HMAC-подпись webhook
- [docs/offline-mode.md](docs/offline-mode.md) — политика Fail Secure и автономного режима

## Запуск тестов

```bash
pytest
```
