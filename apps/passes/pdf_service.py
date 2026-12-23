"""Server-side PDF pass generation using ReportLab stored in local media_data.

- PERMANENT passes: print-ready two-sided ISO/IEC 7810 ID-1 (85.60 x 53.98 mm + 3 mm bleed)
  CMYK vector PDF with embedded Cyrillic+Latin fonts and vector QR code on the back side.
- TEMPORARY passes: single-page A6 visitor pass badge.
"""
import io
import os
import tempfile
import threading
from pathlib import Path

import qrcode
from django.conf import settings
from django.utils import timezone
from PIL import Image, ImageOps
from reportlab.lib import colors
from reportlab.lib.colors import CMYKColor
from reportlab.lib.pagesizes import A6
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

from apps.passes.models import Pass

# ISO/IEC 7810 ID-1 physical dimensions + 3 mm print bleed
ID1_CARD_WIDTH = 85.60 * mm
ID1_CARD_HEIGHT = 53.98 * mm
ID1_BLEED = 3.0 * mm
ID1_PAGE_WIDTH = ID1_CARD_WIDTH + (2 * ID1_BLEED)
ID1_PAGE_HEIGHT = ID1_CARD_HEIGHT + (2 * ID1_BLEED)
ID1_CORNER_RADIUS = 3.0 * mm

# Corporate Print Palette in CMYK
# #102A43 (Dark Navy), #1976D2 (Corporate Blue), #FFFFFF (White), #E9EEF3 (Light Gray)
CMYK_NAVY = CMYKColor(0.76, 0.38, 0.00, 0.74)
CMYK_BLUE = CMYKColor(0.88, 0.44, 0.00, 0.18)
CMYK_BLUE_TINT = CMYKColor(0.18, 0.09, 0.00, 0.04)
CMYK_WHITE = CMYKColor(0.00, 0.00, 0.00, 0.00)
CMYK_LIGHT_GRAY = CMYKColor(0.04, 0.02, 0.00, 0.05)
CMYK_BORDER_GRAY = CMYKColor(0.12, 0.06, 0.00, 0.15)
CMYK_MUTED = CMYKColor(0.45, 0.25, 0.05, 0.35)
CMYK_BLACK = CMYKColor(0.00, 0.00, 0.00, 1.00)
CMYK_SAMPLE_BADGE = CMYKColor(0.00, 0.65, 0.85, 0.10)

_FONT_LOCK = threading.Lock()
_FONT_REGISTERED = False
_FONT_REGULAR = "Helvetica"
_FONT_BOLD = "Helvetica-Bold"


def _ensure_cyrillic_fonts() -> tuple[str, str]:
    """Thread-safely register Regular and Bold Cyrillic+Latin TTF fonts."""
    global _FONT_REGISTERED, _FONT_REGULAR, _FONT_BOLD
    if _FONT_REGISTERED:
        return _FONT_REGULAR, _FONT_BOLD
    with _FONT_LOCK:
        if _FONT_REGISTERED:
            return _FONT_REGULAR, _FONT_BOLD

        fonts_dir = Path(settings.BASE_DIR) / "static" / "fonts"
        regular_candidates = [
            fonts_dir / "Inter-Regular.ttf",
            fonts_dir / "Roboto-Regular.ttf",
            fonts_dir / "Montserrat-Regular.ttf",
            fonts_dir / "DejaVuSans.ttf",
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
            Path("C:/Windows/Fonts/arial.ttf"),
            Path("C:/Windows/Fonts/segoeui.ttf"),
        ]
        bold_candidates = [
            fonts_dir / "Inter-Bold.ttf",
            fonts_dir / "Roboto-Bold.ttf",
            fonts_dir / "Montserrat-Bold.ttf",
            fonts_dir / "DejaVuSans-Bold.ttf",
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            Path("C:/Windows/Fonts/arialbd.ttf"),
            Path("C:/Windows/Fonts/segoeuib.ttf"),
        ]

        for font_path in regular_candidates:
            if font_path.is_file():
                try:
                    pdfmetrics.registerFont(TTFont("EAPMSFont", str(font_path)))
                    _FONT_REGULAR = "EAPMSFont"
                    break
                except Exception:
                    continue

        for font_path in bold_candidates:
            if font_path.is_file():
                try:
                    pdfmetrics.registerFont(TTFont("EAPMSFontBold", str(font_path)))
                    _FONT_BOLD = "EAPMSFontBold"
                    break
                except Exception:
                    continue
        else:
            if _FONT_REGULAR == "EAPMSFont":
                _FONT_BOLD = "EAPMSFont"

        _FONT_REGISTERED = True
        return _FONT_REGULAR, _FONT_BOLD


def _ensure_cyrillic_font() -> str:
    """Backward-compatible helper returning the regular embedded Cyrillic font name."""
    regular, _bold = _ensure_cyrillic_fonts()
    return regular


def _fit_text_lines(text: str, font_name: str, font_size: float, max_width: float, max_lines: int = 2) -> list[str]:
    """Wrap text into at most max_lines fitting within max_width, ellipsizing if needed."""
    cleaned = " ".join((text or "-").split())
    if not cleaned:
        return ["-"]
    words = cleaned.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip() if current else word
        if pdfmetrics.stringWidth(candidate, font_name, font_size) <= max_width:
            current = candidate
        else:
            if current:
                lines.append(current)
                current = word
            else:
                lines.append(word)
                current = ""
            if len(lines) >= max_lines:
                break
    if current and len(lines) < max_lines:
        lines.append(current)

    # Truncate final line if it still exceeds max_width
    final_lines: list[str] = []
    for idx, line in enumerate(lines[:max_lines]):
        if pdfmetrics.stringWidth(line, font_name, font_size) > max_width:
            trimmed = line
            while len(trimmed) > 1 and pdfmetrics.stringWidth(trimmed + "...", font_name, font_size) > max_width:
                trimmed = trimmed[:-1]
            line = trimmed.rstrip() + "..."
        elif idx == max_lines - 1 and len(" ".join(lines)) < len(cleaned):
            trimmed = line
            while len(trimmed) > 1 and pdfmetrics.stringWidth(trimmed + "...", font_name, font_size) > max_width:
                trimmed = trimmed[:-1]
            line = trimmed.rstrip() + "..."
        final_lines.append(line)
    return final_lines or ["-"]


def _draw_security_pattern(c: canvas.Canvas) -> None:
    """Draw subtle diagonal vector security lines across the card body."""
    c.saveState()
    c.setStrokeColor(CMYK_BLUE_TINT)
    c.setLineWidth(0.25)
    step = 4.2 * mm
    x = -ID1_PAGE_HEIGHT
    while x < ID1_PAGE_WIDTH + ID1_PAGE_HEIGHT:
        c.line(x, 0, x + ID1_PAGE_HEIGHT, ID1_PAGE_HEIGHT)
        x += step
    c.restoreState()


def _draw_trim_guide(c: canvas.Canvas) -> None:
    """Draw a subtle 3 mm rounded-corner visual guide along the ISO ID-1 trim edge."""
    c.saveState()
    c.setStrokeColor(CMYK_BORDER_GRAY)
    c.setLineWidth(0.25)
    c.setDash(2, 2)
    c.roundRect(ID1_BLEED, ID1_BLEED, ID1_CARD_WIDTH, ID1_CARD_HEIGHT, ID1_CORNER_RADIUS, stroke=1, fill=0)
    c.restoreState()


def _draw_sample_badge(c: canvas.Canvas, font_bold: str, x: float, y: float) -> None:
    """Draw an unobtrusive SAMPLE badge for demonstration cards."""
    c.saveState()
    c.setFillColor(CMYK_SAMPLE_BADGE)
    c.roundRect(x, y, 12.0 * mm, 3.6 * mm, 1.0 * mm, stroke=0, fill=1)
    c.setFillColor(CMYK_WHITE)
    c.setFont(font_bold, 5.2)
    c.drawCentredString(x + 6.0 * mm, y + 1.1 * mm, "SAMPLE")
    c.restoreState()


def _draw_corporate_logo(c: canvas.Canvas, x: float, y: float, size: float) -> None:
    """Draw a minimalist geometric corporate security shield/grid emblem."""
    c.saveState()
    c.setFillColor(CMYK_BLUE)
    c.roundRect(x, y, size, size, 1.3 * mm, stroke=0, fill=1)
    c.setStrokeColor(CMYK_WHITE)
    c.setLineWidth(0.65)
    pad = size * 0.22
    c.roundRect(x + pad, y + pad, size - 2 * pad, size - 2 * pad, 0.7 * mm, stroke=1, fill=0)
    c.setFillColor(CMYK_WHITE)
    c.circle(x + size / 2, y + size / 2, size * 0.13, stroke=0, fill=1)
    c.restoreState()


def _draw_id_photo_or_placeholder(c: canvas.Canvas, photo_path: Path | None, x: float, y: float, w: float, h: float) -> None:
    """Draw a 300-DPI cropped ID photo or a minimalist vector silhouette avatar inside a crisp frame."""
    c.saveState()
    # Outer white card mat + border
    c.setFillColor(CMYK_WHITE)
    c.setStrokeColor(CMYK_BLUE)
    c.setLineWidth(0.65)
    c.roundRect(x, y, w, h, 1.2 * mm, stroke=1, fill=1)

    inset = 0.7 * mm
    ix, iy, iw, ih = x + inset, y + inset, w - 2 * inset, h - 2 * inset

    rendered_photo = False
    if photo_path and photo_path.is_file():
        try:
            with Image.open(photo_path) as img:
                img_rgb = ImageOps.exif_transpose(img).convert("RGB")
                # 300 DPI target pixel size for exact physical photo frame
                target_w_px = max(120, int(round((iw / mm) / 25.4 * 300)))
                target_h_px = max(150, int(round((ih / mm) / 25.4 * 300)))
                fitted = ImageOps.fit(img_rgb, (target_w_px, target_h_px), method=Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                fitted.save(buf, format="PNG")
                buf.seek(0)
                c.drawImage(ImageReader(buf), ix, iy, width=iw, height=ih, preserveAspectRatio=False)
                rendered_photo = True
        except Exception:
            rendered_photo = False

    if not rendered_photo:
        # Clean minimalist vector ID portrait silhouette (no real person photo)
        c.setFillColor(CMYK_LIGHT_GRAY)
        c.rect(ix, iy, iw, ih, stroke=0, fill=1)
        # Clip silhouette cleanly inside photo box
        clip_path = c.beginPath()
        clip_path.rect(ix, iy, iw, ih)
        c.clipPath(clip_path, stroke=0, fill=0)

        cx = ix + iw / 2
        # Subtle background accent circle
        c.setFillColor(CMYK_BLUE_TINT)
        c.circle(cx, iy + ih * 0.56, iw * 0.44, stroke=0, fill=1)
        # Shoulders
        c.setFillColor(CMYK_NAVY)
        c.ellipse(cx - iw * 0.36, iy - ih * 0.14, cx + iw * 0.36, iy + ih * 0.38, stroke=0, fill=1)
        # Head
        c.circle(cx, iy + ih * 0.62, iw * 0.19, stroke=0, fill=1)

    c.restoreState()


def _draw_vector_qr(c: canvas.Canvas, payload: str, box_x: float, box_y: float, box_size: float, quiet_zone: float) -> None:
    """Draw a pure vector CMYK-black QR code inside a white Quiet Zone container."""
    c.saveState()
    # White quiet-zone frame
    c.setFillColor(CMYK_WHITE)
    c.setStrokeColor(CMYK_BLUE)
    c.setLineWidth(0.55)
    c.roundRect(box_x, box_y, box_size, box_size, 1.4 * mm, stroke=1, fill=1)

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=1,
        border=0,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)
    qr_area = box_size - 2 * quiet_zone
    mod = qr_area / n

    c.setFillColor(CMYK_BLACK)
    origin_x = box_x + quiet_zone
    origin_y = box_y + quiet_zone
    for row_idx, row in enumerate(matrix):
        # Row 0 is top of QR -> highest y coordinate in ReportLab
        ry = origin_y + (n - 1 - row_idx) * mod
        for col_idx, cell in enumerate(row):
            if cell:
                rx = origin_x + col_idx * mod
                # Slight 0.04 pt overlap eliminates anti-aliasing hairlines between adjacent modules
                c.rect(rx, ry, mod + 0.04, mod + 0.04, stroke=0, fill=1)
    c.restoreState()


def render_permanent_id1_card_pdf(
    *,
    output_path: Path,
    full_name: str,
    organization: str,
    pass_number: str,
    public_id: str,
    valid_until_label: str,
    qr_verification_url: str,
    photo_path: Path | None = None,
    status_label: str = "PERMANENT",
    is_sample: bool = False,
) -> None:
    """Render a 2-page ISO/IEC 7810 ID-1 (+3 mm bleed) CMYK vector corporate permanent pass PDF."""
    font_regular, font_bold = _ensure_cyrillic_fonts()
    c = canvas.Canvas(str(output_path), pagesize=(ID1_PAGE_WIDTH, ID1_PAGE_HEIGHT))
    c.setTitle(f"Permanent Access Card - {pass_number}")
    c.setAuthor(organization)

    tx = ID1_BLEED
    ty = ID1_BLEED

    # =========================================================================
    # PAGE 1: FRONT SIDE
    # =========================================================================
    c.setFillColor(CMYK_LIGHT_GRAY)
    c.rect(0, 0, ID1_PAGE_WIDTH, ID1_PAGE_HEIGHT, stroke=0, fill=1)
    _draw_security_pattern(c)

    # Full-bleed corporate navy header
    header_bottom = ty + 41.0 * mm
    c.setFillColor(CMYK_NAVY)
    c.rect(0, header_bottom, ID1_PAGE_WIDTH, ID1_PAGE_HEIGHT - header_bottom, stroke=0, fill=1)
    # Corporate blue accent stripe under header
    c.setFillColor(CMYK_BLUE)
    c.rect(0, header_bottom - 0.8 * mm, ID1_PAGE_WIDTH, 0.8 * mm, stroke=0, fill=1)

    # Decorative geometric accent in header right
    c.saveState()
    c.setStrokeColor(CMYK_BLUE)
    c.setLineWidth(0.45)
    for offset in (0, 3.0, 6.0):
        c.line(tx + (68.0 + offset) * mm, header_bottom, tx + (76.0 + offset) * mm, ID1_PAGE_HEIGHT)
    c.restoreState()

    # Logo + Organization + PERMANENT ACCESS CARD
    _draw_corporate_logo(c, tx + 4.2 * mm, ty + 43.4 * mm, 7.2 * mm)
    org_header_lines = _fit_text_lines(organization.upper(), font_bold, 7.0, 52.0 * mm, max_lines=1)
    c.setFillColor(CMYK_WHITE)
    c.setFont(font_bold, 7.0)
    c.drawString(tx + 13.4 * mm, ty + 47.8 * mm, org_header_lines[0])
    c.setFillColor(CMYK_LIGHT_GRAY)
    c.setFont(font_regular, 5.2)
    c.drawString(tx + 13.4 * mm, ty + 44.1 * mm, "PERMANENT ACCESS CARD")

    if is_sample:
        _draw_sample_badge(c, font_bold, tx + 69.5 * mm, ty + 45.2 * mm)

    # Left: ID Photo frame (22 x 27.5 mm)
    _draw_id_photo_or_placeholder(c, photo_path, tx + 4.2 * mm, ty + 10.6 * mm, 22.0 * mm, 27.5 * mm)

    # Right: Holder details (x = 29.5 .. 81.5 mm -> 52.0 mm width)
    col_x = tx + 29.5 * mm
    col_w = 52.0 * mm

    # Field 1: ФИО
    c.setFillColor(CMYK_MUTED)
    c.setFont(font_regular, 5.0)
    c.drawString(col_x, ty + 35.8 * mm, "ФИО / FULL NAME")
    name_lines = _fit_text_lines(full_name, font_bold, 8.0, col_w, max_lines=2)
    c.setFillColor(CMYK_NAVY)
    c.setFont(font_bold, 8.0)
    c.drawString(col_x, ty + 32.1 * mm, name_lines[0])
    if len(name_lines) > 1:
        c.drawString(col_x, ty + 28.9 * mm, name_lines[1])

    # Field 2: Организация
    org_label_y = ty + (25.0 if len(name_lines) > 1 else 26.8) * mm
    org_val_y = org_label_y - 3.2 * mm
    c.setFillColor(CMYK_MUTED)
    c.setFont(font_regular, 5.0)
    c.drawString(col_x, org_label_y, "ОРГАНИЗАЦИЯ / ORGANIZATION")
    org_val = _fit_text_lines(organization, font_bold, 6.4, col_w, max_lines=1)[0]
    c.setFillColor(CMYK_NAVY)
    c.setFont(font_bold, 6.4)
    c.drawString(col_x, org_val_y, org_val)

    # Thin divider
    c.setStrokeColor(CMYK_BORDER_GRAY)
    c.setLineWidth(0.35)
    c.line(col_x, ty + 19.6 * mm, col_x + col_w, ty + 19.6 * mm)

    # Field 3 & 4: Номер пропуска + Срок действия
    c.setFillColor(CMYK_MUTED)
    c.setFont(font_regular, 4.8)
    c.drawString(col_x, ty + 16.5 * mm, "НОМЕР ПРОПУСКА")
    c.drawString(tx + 60.5 * mm, ty + 16.5 * mm, "СРОК ДЕЙСТВИЯ")

    pass_num_text = _fit_text_lines(pass_number, font_bold, 6.8, 29.5 * mm, max_lines=1)[0]
    c.setFillColor(CMYK_BLUE)
    c.setFont(font_bold, 6.8)
    c.drawString(col_x, ty + 13.0 * mm, pass_num_text)

    valid_text = _fit_text_lines(valid_until_label, font_bold, 6.8, 21.0 * mm, max_lines=1)[0]
    c.setFillColor(CMYK_NAVY)
    c.setFont(font_bold, 6.8)
    c.drawString(tx + 60.5 * mm, ty + 13.0 * mm, valid_text)

    # Bottom status & security strip (full-bleed bottom)
    footer_top = ty + 8.4 * mm
    c.setFillColor(CMYK_NAVY)
    c.rect(0, 0, ID1_PAGE_WIDTH, footer_top, stroke=0, fill=1)

    # PERMANENT status badge
    c.setFillColor(CMYK_BLUE)
    c.roundRect(tx + 4.2 * mm, ty + 2.3 * mm, 20.5 * mm, 3.8 * mm, 1.0 * mm, stroke=0, fill=1)
    c.setFillColor(CMYK_WHITE)
    c.setFont(font_bold, 5.4)
    c.drawCentredString(tx + 14.45 * mm, ty + 3.45 * mm, status_label[:16])

    # Unique public ID on right
    c.setFillColor(CMYK_LIGHT_GRAY)
    c.setFont(font_regular, 5.2)
    c.drawRightString(tx + 81.4 * mm, ty + 3.45 * mm, f"ID: {public_id}")

    _draw_trim_guide(c)
    c.showPage()

    # =========================================================================
    # PAGE 2: BACK SIDE (ACCESS VERIFICATION & VECTOR QR CODE)
    # =========================================================================
    c.setFillColor(CMYK_LIGHT_GRAY)
    c.rect(0, 0, ID1_PAGE_WIDTH, ID1_PAGE_HEIGHT, stroke=0, fill=1)
    _draw_security_pattern(c)

    # Top header bar
    back_header_bottom = ty + 46.8 * mm
    c.setFillColor(CMYK_NAVY)
    c.rect(0, back_header_bottom, ID1_PAGE_WIDTH, ID1_PAGE_HEIGHT - back_header_bottom, stroke=0, fill=1)
    c.setFillColor(CMYK_BLUE)
    c.rect(0, back_header_bottom - 0.6 * mm, ID1_PAGE_WIDTH, 0.6 * mm, stroke=0, fill=1)

    c.setFillColor(CMYK_WHITE)
    c.setFont(font_bold, 6.8)
    c.drawCentredString(tx + ID1_CARD_WIDTH / 2, ty + 49.4 * mm, "ACCESS VERIFICATION")

    if is_sample:
        _draw_sample_badge(c, font_bold, tx + 69.5 * mm, ty + 48.5 * mm)

    # Centered high-contrast vector QR code (28.0 x 28.0 mm container with 2.0 mm quiet zone)
    qr_box_size = 28.0 * mm
    qr_box_x = tx + (ID1_CARD_WIDTH - qr_box_size) / 2
    qr_box_y = ty + 16.5 * mm
    _draw_vector_qr(c, qr_verification_url, qr_box_x, qr_box_y, qr_box_size, quiet_zone=2.0 * mm)

    # Captions below QR
    center_x = tx + ID1_CARD_WIDTH / 2
    c.setFillColor(CMYK_NAVY)
    c.setFont(font_bold, 6.2)
    c.drawCentredString(center_x, ty + 13.7 * mm, "SCAN TO VERIFY")

    c.setFillColor(CMYK_MUTED)
    c.setFont(font_regular, 4.9)
    c.drawCentredString(center_x, ty + 11.3 * mm, "Verify pass validity and current status.")

    c.setFillColor(CMYK_BLUE)
    c.setFont(font_bold, 5.4)
    c.drawCentredString(center_x, ty + 8.9 * mm, pass_number)

    # Bottom property & return notice footer
    back_footer_top = ty + 7.5 * mm
    c.setFillColor(CMYK_NAVY)
    c.rect(0, 0, ID1_PAGE_WIDTH, back_footer_top, stroke=0, fill=1)

    prop_line = _fit_text_lines(f"PROPERTY OF {organization.upper()}", font_bold, 5.0, 77.0 * mm, max_lines=1)[0]
    c.setFillColor(CMYK_WHITE)
    c.setFont(font_bold, 5.0)
    c.drawCentredString(center_x, ty + 4.4 * mm, prop_line)

    c.setFillColor(CMYK_LIGHT_GRAY)
    c.setFont(font_regular, 4.4)
    c.drawCentredString(center_x, ty + 1.9 * mm, "In case of loss, return this card to the issuing organization.")

    _draw_trim_guide(c)
    c.showPage()
    c.save()


def _build_qr_image_reader(qr_payload: str) -> ImageReader:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=6, border=2)
    qr.add_data(qr_payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return ImageReader(buf)


def _render_temporary_a6_pdf(access_pass: Pass, *, qr_verification_url: str, output_path: Path) -> None:
    """Render single-page A6 temporary visitor pass badge."""
    font_name = _ensure_cyrillic_font()
    c = canvas.Canvas(str(output_path), pagesize=A6)
    width, height = A6

    c.setFillColor(colors.HexColor("#b45309"))
    c.rect(0, height - 22 * mm, width, 22 * mm, fill=1, stroke=0)

    c.setFillColor(colors.white)
    c.setFont(font_name, 11)
    c.drawString(8 * mm, height - 10 * mm, getattr(settings, "ORGANIZATION_NAME", "Enterprise Corp"))
    c.setFont(font_name, 9)
    c.drawString(8 * mm, height - 17 * mm, "ВРЕМЕННЫЙ ПРОПУСК")

    y_cursor = height - 30 * mm
    photo_field = access_pass.holder_photo
    if photo_field and getattr(photo_field, "path", None) and Path(photo_field.path).is_file():
        try:
            c.drawImage(
                photo_field.path,
                8 * mm,
                y_cursor - 26 * mm,
                width=24 * mm,
                height=30 * mm,
                preserveAspectRatio=True,
            )
        except Exception:
            pass

    c.setFillColor(colors.black)
    text_x = 36 * mm if photo_field else 8 * mm
    c.setFont(font_name, 10)
    c.drawString(text_x, y_cursor, access_pass.holder_name[:34])
    c.setFont(font_name, 8)
    y_cursor -= 6 * mm

    org = access_pass.visitor.organization if access_pass.visitor else "-"
    host = access_pass.host_employee.full_name if access_pass.host_employee else "-"
    c.drawString(text_x, y_cursor, f"Организация: {org[:28]}")
    y_cursor -= 5 * mm
    c.drawString(text_x, y_cursor, f"Цель: {(access_pass.visit_purpose or '-')[:30]}")
    y_cursor -= 5 * mm
    c.drawString(text_x, y_cursor, f"Принимающий: {host[:26]}")
    y_cursor -= 5 * mm
    valid_from_local = timezone.localtime(access_pass.valid_from)
    valid_until_local = timezone.localtime(access_pass.valid_until) if access_pass.valid_until else None
    c.drawString(
        text_x,
        y_cursor,
        f"Период: {valid_from_local.strftime('%d.%m.%Y %H:%M')} - "
        f"{valid_until_local.strftime('%d.%m.%Y %H:%M') if valid_until_local else '-'}",
    )

    qr_reader = _build_qr_image_reader(qr_verification_url)
    c.drawImage(qr_reader, (width - 42 * mm) / 2, 18 * mm, width=42 * mm, height=42 * mm)

    c.setFont(font_name, 7)
    c.drawCentredString(width / 2, 12 * mm, f"ID: {access_pass.public_id}")
    c.drawCentredString(width / 2, 7 * mm, f"№ {access_pass.pass_number}")

    c.showPage()
    c.save()


def _is_cached_pdf_fresh(access_pass: Pass, abs_path: Path, rel_path: str) -> bool:
    if access_pass.pdf_relative_path != rel_path or not abs_path.is_file():
        return False
    file_mtime = abs_path.stat().st_mtime
    if access_pass.updated_at and file_mtime < access_pass.updated_at.timestamp():
        return False
    latest_token = access_pass.qr_tokens.order_by("-created_at").values_list("created_at", flat=True).first()
    if latest_token and file_mtime < latest_token.timestamp():
        return False
    return True


def generate_pass_pdf(access_pass: Pass, *, qr_verification_url: str, force_regenerate: bool = False) -> str:
    """Generate a PDF badge for a permanent (ID-1 two-sided) or temporary (A6) pass and persist atomically."""
    out_dir = Path(settings.MEDIA_ROOT) / "generated_pdfs"
    out_dir.mkdir(parents=True, exist_ok=True)
    is_permanent = access_pass.pass_type == Pass.PassType.PERMANENT
    # Versioned filename for permanent ID-1 layout ensures legacy A6 cached files regenerate cleanly
    rel_path = f"generated_pdfs/{access_pass.public_id}_id1.pdf" if is_permanent else f"generated_pdfs/{access_pass.public_id}.pdf"
    abs_path = Path(settings.MEDIA_ROOT) / rel_path

    if not force_regenerate and _is_cached_pdf_fresh(access_pass, abs_path, rel_path):
        return rel_path

    tmp_fd, tmp_name = tempfile.mkstemp(dir=str(out_dir), suffix=".pdf.tmp")
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)

    try:
        if is_permanent:
            org_name = getattr(settings, "ORGANIZATION_NAME", "Enterprise Corp")
            if access_pass.department and access_pass.department.name:
                org_display = f"{org_name} / {access_pass.department.name}"
            elif access_pass.employee and access_pass.employee.department:
                org_display = f"{org_name} / {access_pass.employee.department.name}"
            else:
                org_display = org_name

            valid_until_label = (
                timezone.localtime(access_pass.valid_until).strftime("%d.%m.%Y")
                if access_pass.valid_until
                else "Бессрочно"
            )
            photo_field = access_pass.holder_photo
            photo_path = Path(photo_field.path) if (photo_field and getattr(photo_field, "path", None)) else None

            render_permanent_id1_card_pdf(
                output_path=tmp_path,
                full_name=access_pass.holder_name,
                organization=org_display,
                pass_number=access_pass.pass_number,
                public_id=access_pass.public_id,
                valid_until_label=valid_until_label,
                qr_verification_url=qr_verification_url,
                photo_path=photo_path,
                status_label="PERMANENT",
                is_sample=False,
            )
        else:
            _render_temporary_a6_pdf(access_pass, qr_verification_url=qr_verification_url, output_path=tmp_path)

        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, abs_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    if access_pass.pdf_relative_path != rel_path:
        Pass.objects.filter(pk=access_pass.pk).update(pdf_relative_path=rel_path)
        access_pass.pdf_relative_path = rel_path
    return rel_path
