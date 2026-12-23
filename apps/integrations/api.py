"""REST API for ACS/VMS Integrations, Sync, Health Checks, and HMAC-authenticated Webhooks."""
from rest_framework import generics, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.accounts.models import UserRole
from apps.accounts.permissions import CanManageAccessControl, RolePermission
from apps.audit.services import log_audit_event
from apps.integrations.models import Integration, IntegrationCommand
from apps.integrations.services import (
    ingest_external_event,
    process_outbox_command,
    run_health_check,
    run_sync_job,
    verify_webhook_signature,
)


class IntegrationSerializer(serializers.ModelSerializer):
    mode_label = serializers.SerializerMethodField()

    class Meta:
        model = Integration
        fields = [
            "id",
            "name",
            "code",
            "integration_type",
            "adapter_name",
            "is_mock",
            "mode_label",
            "endpoint_url",
            "is_active",
            "health_status",
            "last_health_check_at",
            "last_error",
            "created_at",
        ]
        read_only_fields = ["id", "health_status", "last_health_check_at", "last_error", "created_at"]

    def get_mode_label(self, obj) -> str:
        return "MOCK / REFERENCE" if obj.is_mock else "PRODUCTION"


class IntegrationCommandSerializer(serializers.ModelSerializer):
    integration_code = serializers.CharField(source="integration.code", read_only=True)
    integration_name = serializers.CharField(source="integration.name", read_only=True)

    class Meta:
        model = IntegrationCommand
        fields = [
            "id",
            "integration",
            "integration_code",
            "integration_name",
            "command_type",
            "status",
            "retry_count",
            "max_retries",
            "next_retry_at",
            "last_error",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class CanViewIntegrationCommands(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ACCESS_CONTROL_ADMIN,
    )


class IntegrationCommandListAPIView(generics.ListAPIView):
    """Read-only outbox and DLQ command monitor for access-control administrators."""

    queryset = IntegrationCommand.objects.select_related("integration").order_by("-created_at")
    serializer_class = IntegrationCommandSerializer
    permission_classes = [CanViewIntegrationCommands]
    filterset_fields = ["status", "command_type", "integration"]
    ordering_fields = ["created_at", "updated_at", "retry_count"]


class IntegrationViewSet(viewsets.ModelViewSet):
    queryset = Integration.objects.all()
    serializer_class = IntegrationSerializer
    permission_classes = [CanManageAccessControl]
    filterset_fields = ["integration_type", "is_mock", "is_active", "health_status"]
    search_fields = ["name", "code", "adapter_name"]

    @action(detail=True, methods=["post"], url_path="health-check")
    def health_check(self, request, pk=None):
        integ = self.get_object()
        result = run_health_check(integ, actor=request.user, request=request)
        return Response(result)

    @action(detail=True, methods=["post"], url_path="sync")
    def sync(self, request, pk=None):
        integ = self.get_object()
        job = run_sync_job(integ, actor=request.user)
        return Response(
            {
                "job_id": str(job.id),
                "status": job.status,
                "events_processed": job.events_processed,
                "error_message": job.error_message,
                "is_mock": integ.is_mock,
            }
        )

    @action(detail=True, methods=["post"], url_path="retry-dlq")
    def retry_dlq(self, request, pk=None):
        integ = self.get_object()
        dlq_commands = IntegrationCommand.objects.filter(
            integration=integ,
            status=IntegrationCommand.Status.DEAD_LETTER,
        )
        retried = 0
        for cmd in dlq_commands:
            cmd.retry_count = 0
            cmd.status = IntegrationCommand.Status.PENDING
            cmd.save(update_fields=["retry_count", "status", "updated_at"])
            process_outbox_command(cmd)
            retried += 1
        return Response({"retried": retried})


class IntegrationWebhookAPIView(APIView):
    """HMAC-authenticated, replay-protected, idempotent webhook ingestion endpoint."""

    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "webhook"

    def post(self, request, integration_code: str):
        integ = Integration.objects.filter(code=integration_code, is_active=True).first()
        if integ is None:
            return Response({"detail": "Integration not found."}, status=status.HTTP_404_NOT_FOUND)

        sig = request.META.get("HTTP_X_EAPMS_SIGNATURE", "")
        ts = request.META.get("HTTP_X_EAPMS_TIMESTAMP", "")
        valid, reason = verify_webhook_signature(
            integration=integ,
            raw_body=request.body,
            signature_header=sig,
            timestamp_header=ts,
        )
        if not valid:
            log_audit_event(
                service_account=f"webhook:{integration_code}",
                action="WEBHOOK_AUTH_FAILED",
                object_type="Integration",
                object_id=integration_code,
                new_values={"reason": reason},
                result="DENIED",
                description=f"Rejected webhook: {reason}",
                request=request,
            )
            return Response({"detail": "Webhook authentication failed.", "reason": reason}, status=status.HTTP_401_UNAUTHORIZED)

        event, created, code = ingest_external_event(
            integration=integ,
            event_data=request.data,
            request=request,
        )
        if event is None:
            return Response({"detail": code}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            {
                "event_id": str(event.id),
                "created": created,
                "idempotent_duplicate": not created,
            },
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )
