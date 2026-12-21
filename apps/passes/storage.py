"""Secure local file upload validation, safe naming, and authorized private file serving."""
import os
import re
import uuid
from pathlib import Path

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import FileResponse, Http404, HttpResponse
from django.utils.translation import gettext_lazy as _

ALLOWED_IMAGE_EXTENSIONS = frozenset({".jpg", ".jpeg", ".png", ".webp"})
ALLOWED_IMAGE_MIMES = frozenset({"image/jpeg", "image/png", "image/webp"})
ALLOWED_DOC_EXTENSIONS = frozenset({".pdf", ".jpg", ".jpeg", ".png"})
ALLOWED_DOC_MIMES = frozenset({"application/pdf", "image/jpeg", "image/png"})

# Magic byte prefixes for content verification
MAGIC_SIGNATURES = {
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/webp": (b"RIFF",),
    "application/pdf": (b"%PDF-",),
}

SAFE_SUBDIRS = frozenset(
    {
        "employee_photos",
        "visitor_photos",
        "qr_codes",
        "generated_pdfs",
        "pass_documents",
    }
)


def _check_path_traversal(filename: str) -> None:
    if not filename or ".." in filename or "/" in filename or "\\" in filename or "\x00" in filename:
        raise ValidationError(_("Недопустимое имя файла (обнаружена попытка обхода пути)."))


def validate_uploaded_file(uploaded_file, *, allow_pdf: bool = False) -> None:
    """Validate uploaded file extension, size, path safety, MIME type, and magic bytes."""
    original_name = getattr(uploaded_file, "name", "")
    _check_path_traversal(original_name)

    ext = Path(original_name).suffix.lower()
    allowed_exts = ALLOWED_DOC_EXTENSIONS if allow_pdf else ALLOWED_IMAGE_EXTENSIONS
    allowed_mimes = ALLOWED_DOC_MIMES if allow_pdf else ALLOWED_IMAGE_MIMES

    if ext not in allowed_exts:
        raise ValidationError(_("Недопустимое расширение файла."))

    max_size = getattr(settings, "MAX_UPLOAD_SIZE_BYTES", 5 * 1024 * 1024)
    if uploaded_file.size > max_size:
        raise ValidationError(_("Размер файла превышает допустимый лимит."))

    content_type = getattr(uploaded_file, "content_type", "")
    if content_type and content_type not in allowed_mimes:
        raise ValidationError(_("Недопустимый MIME-тип файла."))

    pos = uploaded_file.tell() if hasattr(uploaded_file, "tell") else 0
    header = uploaded_file.read(16)
    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(pos)

    if not any(
        header.startswith(sig)
        for mime in allowed_mimes
        for sig in MAGIC_SIGNATURES.get(mime, ())
    ):
        raise ValidationError(_("Содержимое файла не соответствует заявленному типу."))


def build_safe_upload_path(subdir: str, original_filename: str) -> str:
    """Generate a UUID-based safe relative path inside a whitelisted media subdirectory."""
    if subdir not in SAFE_SUBDIRS:
        raise ValidationError(_("Недопустимый каталог хранения."))
    ext = Path(original_filename).suffix.lower()
    ext = re.sub(r"[^a-z0-9.]", "", ext) or ".bin"
    return f"{subdir}/{uuid.uuid4().hex}{ext}"


def employee_photo_upload_to(instance, filename: str) -> str:
    return build_safe_upload_path("employee_photos", filename)


def visitor_photo_upload_to(instance, filename: str) -> str:
    return build_safe_upload_path("visitor_photos", filename)


def pass_document_upload_to(instance, filename: str) -> str:
    return build_safe_upload_path("pass_documents", filename)


def resolve_private_media_path(relative_path: str) -> Path:
    """Resolve a relative path safely inside MEDIA_ROOT, blocking any traversal escape."""
    cleaned = relative_path.lstrip("/\\")
    if ".." in cleaned or "\x00" in cleaned:
        raise PermissionDenied("Path traversal detected.")
    media_root = Path(settings.MEDIA_ROOT).resolve()
    target = (media_root / cleaned).resolve()
    if media_root not in target.parents:
        raise PermissionDenied("Access outside MEDIA_ROOT is forbidden.")
    top_dir = target.relative_to(media_root).parts[0] if target.relative_to(media_root).parts else ""
    if top_dir not in SAFE_SUBDIRS:
        raise PermissionDenied("Unauthorized media directory.")
    if not target.is_file():
        raise Http404("File not found.")
    return target


def serve_private_media(request, relative_path: str, *, content_type: str = "application/octet-stream", as_attachment: bool = False) -> HttpResponse:
    """Serve a private file via Nginx X-Accel-Redirect in prod or FileResponse in dev/test."""
    target = resolve_private_media_path(relative_path)
    media_root = Path(settings.MEDIA_ROOT).resolve()
    safe_rel = target.relative_to(media_root).as_posix()

    if getattr(settings, "USE_X_ACCEL_REDIRECT", False):
        response = HttpResponse(content_type=content_type)
        response["X-Accel-Redirect"] = f"/internal-media/{safe_rel}"
        disposition = "attachment" if as_attachment else "inline"
        response["Content-Disposition"] = f'{disposition}; filename="{os.path.basename(safe_rel)}"'
        return response

    return FileResponse(
        open(target, "rb"),
        content_type=content_type,
        as_attachment=as_attachment,
        filename=os.path.basename(safe_rel),
    )
