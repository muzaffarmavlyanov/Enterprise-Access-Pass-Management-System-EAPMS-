# Non-root production Dockerfile for EAPMS (Python 3.12)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install minimal runtime deps + DejaVu Cyrillic fonts + PostgreSQL client (Debian trixie ships PG 17 client >= PG 16)
RUN apt-get update && apt-get install -y --no-install-recommends \
    fonts-dejavu-core \
    postgresql-client \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --upgrade pip && pip install -r /app/requirements.txt

COPY . /app

RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser \
    && mkdir -p /app/media/employee_photos /app/media/visitor_photos /app/media/qr_codes /app/media/generated_pdfs /app/media/pass_documents /app/staticfiles /backups \
    && chown -R appuser:appgroup /app /backups \
    && chmod +x /app/docker/entrypoint.sh /app/docker/backup.sh /app/docker/restore.sh

USER appuser

EXPOSE 8000

ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "4", "--timeout", "60"]
