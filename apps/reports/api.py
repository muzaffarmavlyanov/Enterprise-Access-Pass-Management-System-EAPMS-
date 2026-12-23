"""Searchable, filterable, RBAC-checked CSV, XLSX, and PDF report export API."""
import csv
import io

from datetime import datetime, time

from django.http import HttpResponse
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from openpyxl import Workbook
from reportlab.lib.pagesizes import A4, landscape
from reportlab.pdfgen import canvas
from rest_framework import status
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.access_events.models import AccessEvent
from apps.accounts.permissions import CanExportReports, CanViewAudit
from apps.audit.models import AuditLog
from apps.audit.services import log_audit_event
from apps.integrations.models import Integration
from apps.passes.models import Pass
from apps.passes.pdf_service import _ensure_cyrillic_font
from apps.qr_validation.models import QRValidation


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_spreadsheet_cell(value):
    """Neutralize spreadsheet formula injection in CSV/XLSX cells."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _parse_date_param(raw_value: str | None, *, end_of_day: bool = False):
    if not raw_value:
        return None
    raw = str(raw_value).strip()
    dt = parse_datetime(raw)
    if dt is not None:
        return timezone.make_aware(dt, timezone.get_current_timezone()) if timezone.is_naive(dt) else dt
    d = parse_date(raw)
    if d is not None:
        t = time(23, 59, 59, 999999) if end_of_day else time(0, 0, 0)
        return timezone.make_aware(datetime.combine(d, t), timezone.get_current_timezone())
    raise ValidationError({"date": f"Некорректный формат даты: '{raw}'. Используйте ISO 8601 (YYYY-MM-DD)."})


def _build_report_rows(report_type: str, params) -> tuple[list[str], list[list[str]]]:
    date_from = _parse_date_param(params.get("date_from"), end_of_day=False)
    date_to = _parse_date_param(params.get("date_to"), end_of_day=True)

    if report_type in {"passes", "permanent_passes", "temporary_passes", "inactive_passes"}:
        qs = Pass.objects.select_related("employee", "visitor", "department").all()
        if report_type == "permanent_passes":
            qs = qs.filter(pass_type=Pass.PassType.PERMANENT)
        elif report_type == "temporary_passes":
            qs = qs.filter(pass_type=Pass.PassType.TEMPORARY)
        elif report_type == "inactive_passes":
            qs = qs.filter(status__in=[Pass.Status.BLOCKED, Pass.Status.REVOKED, Pass.Status.EXPIRED])
        if params.get("status"):
            qs = qs.filter(status=params["status"])
        if date_from:
            qs = qs.filter(created_at__gte=date_from)
        if date_to:
            qs = qs.filter(created_at__lte=date_to)
        headers = ["Public ID", "Номер", "Тип", "Владелец", "Подразделение", "Статус", "Действует до"]
        rows = [
            [
                p.public_id,
                p.pass_number,
                p.pass_type,
                p.holder_name,
                p.department.name if p.department else "",
                p.status,
                p.valid_until.isoformat() if p.valid_until else "Бессрочно",
            ]
            for p in qs[:5000]
        ]
        return headers, rows

    if report_type in {"access_events", "denials"}:
        qs = AccessEvent.objects.select_related("access_pass", "access_point", "operator").all()
        if report_type == "denials":
            qs = qs.filter(result=AccessEvent.Result.DENIED)
        if params.get("event_type"):
            qs = qs.filter(event_type=params["event_type"])
        if params.get("access_point"):
            qs = qs.filter(access_point__code=params["access_point"])
        if date_from:
            qs = qs.filter(timestamp__gte=date_from)
        if date_to:
            qs = qs.filter(timestamp__lte=date_to)
        headers = ["Время", "Тип", "Результат", "Пропуск", "Точка доступа", "Источник", "Оператор", "Причина"]
        rows = [
            [
                e.timestamp.isoformat(),
                e.event_type,
                e.result,
                e.access_pass.public_id if e.access_pass else "",
                e.access_point.code,
                e.source,
                e.operator.username if e.operator else "",
                e.reason_code,
            ]
            for e in qs[:5000]
        ]
        return headers, rows

    if report_type in {"qr_validations", "antipassback_anomalies"}:
        qs = QRValidation.objects.select_related("access_pass", "access_point", "checked_by").all()
        if report_type == "antipassback_anomalies":
            qs = qs.filter(reason_code=QRValidation.ReasonCode.ANTI_PASSBACK_VIOLATION)
        if date_from:
            qs = qs.filter(checked_at__gte=date_from)
        if date_to:
            qs = qs.filter(checked_at__lte=date_to)
        headers = ["Время", "Результат", "Код причины", "Пропуск", "Точка", "Проверил"]
        rows = [
            [
                v.checked_at.isoformat(),
                v.result,
                v.reason_code,
                v.access_pass.public_id if v.access_pass else "",
                v.access_point.code if v.access_point else "",
                v.checked_by.username if v.checked_by else "",
            ]
            for v in qs[:5000]
        ]
        return headers, rows

    if report_type == "audit":
        qs = AuditLog.objects.select_related("actor").all()
        if date_from:
            qs = qs.filter(timestamp__gte=date_from)
        if date_to:
            qs = qs.filter(timestamp__lte=date_to)
        headers = ["Время", "Пользователь", "Действие", "Объект", "ID", "Результат", "Correlation ID"]
        rows = [
            [
                a.timestamp.isoformat(),
                a.actor.username if a.actor else a.service_account,
                a.action,
                a.object_type,
                a.object_id,
                a.result,
                a.correlation_id,
            ]
            for a in qs[:5000]
        ]
        return headers, rows

    if report_type == "integrations":
        qs = Integration.objects.all()
        headers = ["Код", "Название", "Тип", "Режим", "Статус", "Последняя проверка"]
        rows = [
            [
                i.code,
                i.name,
                i.integration_type,
                "MOCK / REFERENCE" if i.is_mock else "PRODUCTION",
                i.health_status,
                i.last_health_check_at.isoformat() if i.last_health_check_at else "",
            ]
            for i in qs
        ]
        return headers, rows

    return [], []


class ReportExportAPIView(APIView):
    permission_classes = [CanExportReports]

    def get(self, request):
        report_type = request.query_params.get("type", "passes")
        fmt = request.query_params.get("format", "json").lower()

        if report_type == "audit" and not CanViewAudit().has_permission(request, self):
            return Response(
                {"detail": "Недостаточно прав для экспорта журнала аудита."},
                status=status.HTTP_403_FORBIDDEN,
            )

        headers, rows = _build_report_rows(report_type, request.query_params)
        if not headers:
            return Response({"detail": "Неизвестный тип отчёта."}, status=status.HTTP_400_BAD_REQUEST)

        log_audit_event(
            actor=request.user,
            action="REPORT_EXPORTED",
            object_type="Report",
            object_id=f"{report_type}:{fmt}",
            new_values={"row_count": len(rows)},
            result="SUCCESS",
            description=f"Экспорт отчёта {report_type} ({fmt})",
            request=request,
        )

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow([sanitize_spreadsheet_cell(h) for h in headers])
            writer.writerows([[sanitize_spreadsheet_cell(cell) for cell in row] for row in rows])
            resp = HttpResponse(buf.getvalue().encode("utf-8-sig"), content_type="text/csv; charset=utf-8")
            resp["Content-Disposition"] = f'attachment; filename="eapms_{report_type}.csv"'
            return resp

        if fmt == "xlsx":
            wb = Workbook()
            ws = wb.active
            ws.title = report_type[:31]
            ws.append([sanitize_spreadsheet_cell(h) for h in headers])
            for row in rows:
                ws.append([sanitize_spreadsheet_cell(cell) for cell in row])
            buf = io.BytesIO()
            wb.save(buf)
            buf.seek(0)
            resp = HttpResponse(
                buf.getvalue(),
                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
            resp["Content-Disposition"] = f'attachment; filename="eapms_{report_type}.xlsx"'
            return resp

        if fmt == "pdf":
            buf = io.BytesIO()
            font_name = _ensure_cyrillic_font()
            c = canvas.Canvas(buf, pagesize=landscape(A4))
            width, height = landscape(A4)
            c.setFont(font_name, 12)
            c.drawString(30, height - 35, f"EAPMS Отчёт: {report_type}")
            y = height - 60
            c.setFont(font_name, 8)
            c.drawString(30, y, " | ".join(headers))
            y -= 14
            for row in rows[:200]:
                if y < 30:
                    c.showPage()
                    c.setFont(font_name, 8)
                    y = height - 40
                c.drawString(30, y, " | ".join(str(x)[:28] for x in row))
                y -= 12
            c.showPage()
            c.save()
            buf.seek(0)
            resp = HttpResponse(buf.getvalue(), content_type="application/pdf")
            resp["Content-Disposition"] = f'attachment; filename="eapms_{report_type}.pdf"'
            return resp

        return Response({"report_type": report_type, "headers": headers, "count": len(rows), "rows": rows[:200]})
