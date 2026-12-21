# Руководство по развёртыванию и эксплуатации (On-Premise)

## 1. Подготовка `.env` и `docker-compose.yml`
Скопируйте шаблоны перед первым запуском:
```bash
cp .env.example .env
cp docker-compose-sample.yml docker-compose.yml
```
В `.env` обязательно замените:
- `DJANGO_SECRET_KEY` (случайная строка ≥ 64 символа)
- `POSTGRES_PASSWORD`
- `QR_SIGNING_KEYS` (JSON-карта ключей `{"k1": "..."}` длиной ≥ 32 байт)
- `DJANGO_ALLOWED_HOSTS` и `DJANGO_CSRF_TRUSTED_ORIGINS`

При необходимости сменить внешний порт Nginx (например, использовать `8888` вместо `80`), задайте `HTTP_PORT=8888` в `.env` (или измените `"8888:80"` в `docker-compose.yml`) и добавьте `:8888` в `EAPMS_PUBLIC_BASE_URL` и `DJANGO_CSRF_TRUSTED_ORIGINS`.

## 2. HTTPS-сертификаты или режим HTTP-only (порт 80)

### Режим HTTPS (по умолчанию, `ENABLE_SSL=True`)
Для работы камеры сканера (`html5-qrcode`) на не-localhost доменах требуется HTTPS.
Разместите сертификат корпоративного CA в `docker/certs/server.crt` и `docker/certs/server.key`.

Для локального стенда (самоподписанный сертификат):
```bash
mkdir -p docker/certs
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout docker/certs/server.key -out docker/certs/server.crt \
  -subj "/CN=access.company.local"
```

### Режим без SSL (только порт 80, `ENABLE_SSL=False`)
Для изолированной внутренней сети, тестового стенда или работы за внешним TLS-терминирующим балансировщиком задайте в `.env`:
```env
ENABLE_SSL=False
EAPMS_PUBLIC_BASE_URL=http://access.company.local
DJANGO_CSRF_TRUSTED_ORIGINS=http://access.company.local,http://localhost
```
При `ENABLE_SSL=False` Nginx автоматически выбирает `docker/nginx-http.conf` (слушает только порт 80, сертификаты не требуются), а Django отключает `SECURE_SSL_REDIRECT`, HSTS и флаг `Secure` для cookie. Приватные медиафайлы по-прежнему защищены через `internal; /internal-media/`.

> **Ограничение безопасности и камеры браузера:** при работе без SSL трафик передаётся в открытом виде (если выше нет внешнего HTTPS-прокси). Браузеры блокируют доступ к камере (`html5-qrcode`) на HTTP-адресах, отличных от `localhost`, поэтому на удалённых КПП по HTTP используйте аппаратный USB/HID QR-сканер или ручной ввод токена.

## 3. Миграции, статика и healthchecks
При запуске контейнера `web` скрипт `docker/entrypoint.sh` автоматически выполняет `migrate --noinput` и `collectstatic --noinput`.
Эндпоинты проверки готовности:
- Liveness: `GET /health/`
- Readiness (проверка PostgreSQL): `GET /ready/`

## 4. Обновление и логи
```bash
docker compose pull
docker compose up -d --build
docker compose logs -f web celery_worker celery_beat nginx
```
