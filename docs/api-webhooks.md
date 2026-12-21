# REST API v1 и Webhooks

## OpenAPI / Swagger
- OpenAPI 3 схема: `GET /api/schema/`
- Swagger UI: `GET /api/docs/`

## Основные маршруты `/api/v1/`
- `GET/POST /api/v1/passes/`, `/api/v1/passes/permanent/`, `/api/v1/passes/temporary/`
- `POST /api/v1/passes/<public_id>/{block,unblock,revoke,renew,approve,reissue-qr}/`
- `GET /api/v1/passes/<public_id>/pdf/`
- `POST /api/v1/qr/generate/`, `POST /api/v1/qr/validate/`
- `GET/POST /api/v1/access-events/`, `GET /api/v1/access-events/<id>/vms-link/`, `GET /api/v1/access-events/occupancy/<public_id>/`
- `GET/POST /api/v1/access-points/`, `/api/v1/access-control/controllers/`, `/api/v1/access-control/policies/`
- `GET/POST /api/v1/integrations/`, `POST /api/v1/integrations/<id>/{health-check,sync,retry-dlq}/`
- `GET /api/v1/reports/?type=<type>&format={csv,xlsx,pdf,json}`
- `GET /api/v1/audit/` (только чтение)

## Аутентификация Webhook (`POST /api/v1/integrations/<code >/webhook/`)
Заголовки:
- `X-EAPMS-Timestamp`: Unix timestamp (секунды, отклонение ≤ 300 с)
- `X-EAPMS-Signature`: `sha256=<HMAC_SHA256(webhook_secret, "<timestamp>.<raw_body>")>`

Идемпотентность обеспечивается по паре `(integration_code, external_event_id)`.
