"""REST API for Passes, PDF downloads, QR reissue, and authorized private media serving."""
from datetime import datetime

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import mixins, serializers, status, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.models import CriticalActionApproval, UserRole
from apps.accounts.permissions import CanManagePasses
from apps.audit.services import log_audit_event
from apps.passes.models import Pass, PassDocument
from apps.passes.pdf_service import generate_pass_pdf
from apps.passes.services import (
    approve_temporary_pass,
    block_pass,
    create_pass,
    reissue_pass_qr,
    renew_pass,
    revoke_pass,
    unblock_pass,
)
from apps.passes.storage import serve_private_media, validate_uploaded_file
from apps.qr_validation.services import get_active_static_qr_url


class PassSerializer(serializers.ModelSerializer):
    holder_name = serializers.CharField(read_only=True)
    department_name = serializers.CharField(source="department.name", read_only=True, default="")

    class Meta:
        model = Pass
        fields = [
            "id",
            "public_id",
            "pass_number",
            "pass_type",
            "status",
            "usage_mode",
            "qr_mode",
            "employee",
            "visitor",
            "host_employee",
            "visit_purpose",
            "department",
            "department_name",
            "access_policy",
            "holder_name",
            "issued_at",
            "valid_from",
            "valid_until",
            "comment",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "public_id", "created_at", "updated_at"]


class PassDocumentSerializer(serializers.ModelSerializer):
    class Meta:
        model = PassDocument
        fields = ["id", "access_pass", "title", "file", "uploaded_by", "uploaded_at"]
        read_only_fields = ["id", "uploaded_by", "uploaded_at"]

    def validate_file(self, value):
        validate_uploaded_file(value, allow_pdf=True)
        return value


class PassViewSet(
    mixins.CreateModelMixin,
    mixins.RetrieveModelMixin,
    mixins.ListModelMixin,
    viewsets.GenericViewSet,
):
    queryset = Pass.objects.select_related(
        "employee",
        "employee__department",
        "visitor",
        "host_employee",
        "department",
        "access_policy",
    ).all()
    serializer_class = PassSerializer
    permission_classes = [CanManagePasses]
    lookup_field = "public_id"
    filterset_fields = ["pass_type", "status", "usage_mode", "qr_mode", "department"]
    search_fields = [
        "public_id",
        "pass_number",
        "employee__full_name",
        "visitor__full_name",
        "visitor__organization",
        "department__name",
    ]
    ordering_fields = ["created_at", "valid_until", "status", "pass_number"]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            access_pass = create_pass(actor=request.user, request=request, **serializer.validated_data)
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.message_dict if hasattr(exc, "message_dict") else exc.messages)
        return Response(self.get_serializer(access_pass).data, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=["get"], url_path="permanent")
    def permanent(self, request):
        qs = self.filter_queryset(self.get_queryset().filter(pass_type=Pass.PassType.PERMANENT))
        page = self.paginate_queryset(qs)
        if page is not None:
            return self.get_paginated_response(self.get_serializer(page, many=True).data)
        return Response(self.get_serializer(qs, many=True).data)

    @action(detail=False, methods=["get"], url_path="temporary")
    def temporary(self, request):
        qs = self.filter_queryset(self.get_queryset().filter(pass_type=Pass.PassType.TEMPORARY))
        page = self.paginate_queryset(qs)
        if page is not None:
            return self.get_paginated_response(self.get_serializer(page, many=True).data)
        return Response(self.get_serializer(qs, many=True).data)

    @action(detail=True, methods=["post"])
    def block(self, request, public_id=None):
        access_pass = self.get_object()
        try:
            updated = block_pass(
                access_pass=access_pass,
                actor=request.user,
                reason=request.data.get("reason", ""),
                request=request,
            )
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)
        return Response(self.get_serializer(updated).data)

    @action(detail=True, methods=["post"])
    def unblock(self, request, public_id=None):
        access_pass = self.get_object()
        approval = None
        approval_id = request.data.get("approval_id")
        if approval_id:
            approval = CriticalActionApproval.objects.filter(pk=approval_id).first()
            if approval is None:
                raise ValidationError({"approval_id": "Запрос maker-checker не найден."})
        try:
            updated = unblock_pass(
                access_pass=access_pass,
                actor=request.user,
                reason=request.data.get("reason", ""),
                approval=approval,
                request=request,
            )
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)
        return Response(self.get_serializer(updated).data)

    @action(detail=True, methods=["post"])
    def revoke(self, request, public_id=None):
        access_pass = self.get_object()
        approval = None
        approval_id = request.data.get("approval_id")
        if approval_id:
            approval = CriticalActionApproval.objects.filter(pk=approval_id).first()
            if approval is None:
                raise ValidationError({"approval_id": "Запрос maker-checker не найден."})
        try:
            updated = revoke_pass(
                access_pass=access_pass,
                actor=request.user,
                reason=request.data.get("reason", ""),
                approval=approval,
                request=request,
            )
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)
        return Response(self.get_serializer(updated).data)

    @action(detail=True, methods=["post"])
    def renew(self, request, public_id=None):
        access_pass = self.get_object()
        raw_dt = request.data.get("valid_until")
        parsed_dt = parse_datetime(raw_dt) if isinstance(raw_dt, str) else None
        if not isinstance(parsed_dt, datetime):
            raise ValidationError({"valid_until": "Требуется корректная дата/время в формате ISO 8601."})
        if timezone.is_naive(parsed_dt):
            parsed_dt = timezone.make_aware(parsed_dt, timezone.get_current_timezone())
        try:
            updated = renew_pass(
                access_pass=access_pass,
                new_valid_until=parsed_dt,
                actor=request.user,
                reason=request.data.get("reason", ""),
                request=request,
            )
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)
        return Response(self.get_serializer(updated).data)

    @action(detail=True, methods=["post"])
    def approve(self, request, public_id=None):
        access_pass = self.get_object()
        try:
            updated = approve_temporary_pass(access_pass=access_pass, actor=request.user, request=request)
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)
        return Response(self.get_serializer(updated).data)

    @action(detail=True, methods=["post"], url_path="reissue-qr")
    def reissue_qr(self, request, public_id=None):
        access_pass = self.get_object()
        try:
            token_obj, _signed, url = reissue_pass_qr(access_pass=access_pass, actor=request.user, request=request)
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc))
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)
        return Response({"version": token_obj.version, "key_id": token_obj.key_id, "verification_url": url})

    @action(detail=True, methods=["get"], url_path="pdf")
    def download_pdf(self, request, public_id=None):
        access_pass = self.get_object()
        qr_url = get_active_static_qr_url(access_pass)
        rel_path = generate_pass_pdf(access_pass, qr_verification_url=qr_url)
        log_audit_event(
            actor=request.user,
            action="PASS_PDF_DOWNLOADED",
            object_type="Pass",
            object_id=access_pass.public_id,
            result="SUCCESS",
            description="Скачан PDF пропуска",
            request=request,
        )
        return serve_private_media(request, rel_path, content_type="application/pdf", as_attachment=True)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def protected_media_view(request, file_path: str):
    """Authorized private media endpoint with RBAC check and audit logging."""
    if request.user.role not in {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.HR_MANAGER,
        UserRole.RECEPTION,
        UserRole.SECURITY_OFFICER,
        UserRole.AUDITOR,
    }:
        raise PermissionDenied("Нет прав на просмотр приватных файлов.")
    log_audit_event(
        actor=request.user,
        action="PRIVATE_MEDIA_ACCESSED",
        object_type="MediaFile",
        object_id=file_path[:128],
        result="SUCCESS",
        request=request,
    )
    content_type = "application/pdf" if file_path.endswith(".pdf") else "image/jpeg"
    return serve_private_media(request, file_path, content_type=content_type)
