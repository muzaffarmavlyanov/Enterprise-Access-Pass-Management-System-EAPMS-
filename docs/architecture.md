# Архитектура Enterprise Access Pass Management System (EAPMS)

## 1. Общая архитектура

EAPMS построена как модульное серверное веб-приложение на базе **Python 3.12 + Django 5.1 + Django REST Framework + PostgreSQL 16 + Celery/Redis + Nginx**, полностью разворачиваемое на собственном сервере организации (on-premise) с использованием Docker Compose.

### Компоненты развёртывания
1. **Nginx** — TLS-терминация (HTTPS), проксирование запросов в Gunicorn, раздача статики (`static_data`), приватная отдача медиафайлов исключительно через `internal;` + `X-Accel-Redirect` после проверки прав в Django.
2. **Django / Gunicorn** — бизнес-логика, серверная валидация, RBAC, TOTP MFA, REST API v1 (`/api/v1/`), OpenAPI 3 (`/api/schema/`, `/api/docs/`), адаптивный интерфейс Bootstrap 5.3.
3. **PostgreSQL 16** — единый транзакционный источник истины (`postgres_data`), обеспечение целостности через `UNIQUE`/`CHECK` ограничения и `SELECT ... FOR UPDATE`.
4. **Redis 7** — брокер Celery, кэш rate-limiting и brute-force защиты.
5. **Celery Worker & Celery Beat** — фоновое истечение пропусков, уведомления, обработка outbox-очереди команд СКУД с exponential backoff, генерация отчётов, проверка целостности и очистка временных файлов.

## 2. Модульная структура (`access_pass_system/apps/`)

| Приложение | Зона ответственности |
|---|---|
| `accounts` | Пользователи, 8 ролей RBAC, TOTP MFA, maker-checker утверждение критических операций |
| `departments` | Иерархия подразделений |
| `employees` | Карточки сотрудников, безопасная загрузка фотографий |
| `visitors` | Карточки посетителей и организаций |
| `passes` | Постоянные и временные пропуска, генерация `APS-<32 hex>`, PDF-бейджи, приватные файлы |
| `qr_validation` | Подпись HMAC-SHA256 с ротацией `kid`, динамические одноразовые nonce, серверная валидация |
| `access_events` | Фактические проходы (`AccessEvent`), anti-passback, статус «внутри/снаружи» |
| `access_control` | Топология (`Site`, `Building`, `AccessZone`, `AccessPoint`, `AccessController`, `Reader`, `AccessPolicy`) |
| `integrations` | Вендор-независимые адаптеры СКУД/VMS, outbox/retry/DLQ, HMAC webhook, mock-адаптеры |
| `notifications` | Системные уведомления с дедупликацией |
| `audit` | Неизменяемый журнал аудита с correlation ID и маскированием секретов |
| `reports` | Поиск, фильтрация и экспорт отчётов (PDF/XLSX/CSV) |
| `dashboard` | Агрегация KPI и графиков для главной панели |

## 3. Ключевые архитектурные инварианты

- **Разделение QR Validation и Access Event:** успешная проверка QR фиксируется в `QRValidation` и не создаёт `AccessEvent` без явного подтверждения оператора или подтверждённого события контроллера.
- **Fail Secure:** при невозможности проверить актуальное состояние пропуска на сервере доступ не подтверждается (`STATUS_UNVERIFIABLE`).
- **Нулевые ПДн в QR-коде:** QR содержит только непрозрачный подписанный токен / URL.
- **Приватное хранилище:** все фото, QR, PDF и документы хранятся на локальном volume `media_data` и выдаются только авторизованным пользователям.
