"""Server-side PDF badge generation using ReportLab stored in local media_data."""
import io
from pathlib import Path

import qrcode
from django.conf import settings
from reportlab.lib import colors
from reportlab.lib.pagesizes import A6
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

from apps.passes.models import Pass

_FONT_REGISTERED = False
_FONT_NAME = "Helvetica"


def _ensure_cyrillic_font() -> str:
    global _FONT_REGISTERED, _FONT_NAME
    if _FONT_REGISTERED:
        return _FONT_NAME
    candidates = [
        Path(settings.BASE_DIR) / "static" / "fonts" / "DejaVuSans.ttf",
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("C:/Windows/Fonts/arial.ttf"),
        Path("C:/Windows/Fonts/segoeui.ttf"),
    ]
    for font_path in candidates:
        if font_path.is_file():
            try:
                pdfmetrics.registerFont(TTFont("EAPMSFont", str(font_path)))
                _FONT_NAME = "EAPMSFont"
                _FONT_REGISTERED = True
                return _FONT_NAME
            except Exception:
                continue
    _FONT_REGISTERED = True
    return _FONT_NAME


def _build_qr_image_reader(qr_payload: str) -> ImageReader:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=6, border=2)
    qr.add_data(qr_payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return ImageReader(buf)


def generate_pass_pdf(access_pass: Pass, *, qr_verification_url: str) -> str:
    """Generate a PDF badge for a permanent or temporary pass and persist it in MEDIA_ROOT/generated_pdfs/."""
    font_name = _ensure_cyrillic_font()
    out_dir = Path(settings.MEDIA_ROOT) / "generated_pdfs"
    out_dir.mkdir(parents=True, exist_ok=True)
    rel_path = f"generated_pdfs/{access_pass.public_id}.pdf"
    abs_path = Path(settings.MEDIA_ROOT) / rel_path

    c = canvas.Canvas(str(abs_path), pagesize=A6)
    width, height = A6

    # Header bar
    is_temp = access_pass.pass_type == Pass.PassType.TEMPORARY
    header_color = colors.HexColor("#b45309") if is_temp else colors.HexColor("#1e3a8a")
    c.setFillColor(header_color)
    c.rect(0, height - 22 * mm, width, 22 * mm, fill=1, stroke=0)

    c.setFillColor(colors.white)
    c.setFont(font_name, 11)
    c.drawString(8 * mm, height - 10 * mm, getattr(settings, "ORGANIZATION_NAME", "Enterprise Corp"))
    c.setFont(font_name, 9)
    badge_title = "ВРЕМЕННЫЙ ПРОПУСК" if is_temp else "ПОСТОЯННЫЙ ПРОПУСК"
    c.drawString(8 * mm, height - 17 * mm, badge_title)

    # Holder photo if available
    y_cursor = height - 30 * mm
    photo_field = access_pass.holder_photo
    if photo_field and getattr(photo_field, "path", None) and Path(photo_field.path).is_file():
        try:
            c.drawImage(photo_field.path, 8 * mm, y_cursor - 26 * mm, width=24 * mm, height=30 * mm, preserveAspectRatio=True)
        except Exception:
            pass

    c.setFillColor(colors.black)
    text_x = 36 * mm if photo_field else 8 * mm
    c.setFont(font_name, 10)
    c.drawString(text_x, y_cursor, access_pass.holder_name[:34])
    c.setFont(font_name, 8)
    y_cursor -= 6 * mm

    if is_temp:
        org = access_pass.visitor.organization if access_pass.visitor else "-"
        host = access_pass.host_employee.full_name if access_pass.host_employee else "-"
        c.drawString(text_x, y_cursor, f"Организация: {org[:28]}")
        y_cursor -= 5 * mm
        c.drawString(text_x, y_cursor, f"Цель: {(access_pass.visit_purpose or '-')[:30]}")
        y_cursor -= 5 * mm
        c.drawString(text_x, y_cursor, f"Принимающий: {host[:26]}")
        y_cursor -= 5 * mm
        c.drawString(
            text_x,
            y_cursor,
            f"Период: {access_pass.valid_from.strftime('%d.%m.%Y %H:%M')} - "
            f"{access_pass.valid_until.strftime('%d.%m.%Y %H:%M') if access_pass.valid_until else '-'}",
        )
    else:
        pos = access_pass.employee.position if access_pass.employee else "-"
        dept = access_pass.department.name if access_pass.department else (
            access_pass.employee.department.name if access_pass.employee else "-"
        )
        c.drawString(text_x, y_cursor, f"Должность: {pos[:28]}")
        y_cursor -= 5 * mm
        c.drawString(text_x, y_cursor, f"Подразделение: {dept[:26]}")
        y_cursor -= 5 * mm
        c.drawString(text_x, y_cursor, f"Выдан: {access_pass.issued_at.strftime('%d.%m.%Y')}")
        y_cursor -= 5 * mm
        until_str = access_pass.valid_until.strftime("%d.%m.%Y") if access_pass.valid_until else "Бессрочно"
        c.drawString(text_x, y_cursor, f"Действует до: {until_str}")

    # QR code centered at bottom
    qr_reader = _build_qr_image_reader(qr_verification_url)
    c.drawImage(qr_reader, (width - 42 * mm) / 2, 18 * mm, width=42 * mm, height=42 * mm)

    c.setFont(font_name, 7)
    c.drawCentredString(width / 2, 12 * mm, f"ID: {access_pass.public_id}")
    c.drawCentredString(width / 2, 7 * mm, f"№ {access_pass.pass_number}")

    c.showPage()
    c.save()

    access_pass.pdf_relative_path = rel_path
    access_pass.save(update_fields=["pdf_relative_path", "updated_at"])
    return rel_path
