"""Read-only REST API for AuditLog (POST/PUT/PATCH/DELETE forbidden)."""
from rest_framework import serializers, viewsets

from apps.accounts.permissions import CanViewAudit
from apps.audit.models import AuditLog


class AuditLogSerializer(serializers.ModelSerializer):
    actor_username = serializers.CharField(source="actor.username", read_only=True, default="")

    class Meta:
        model = AuditLog
        fields = [
            "id",
            "actor",
            "actor_username",
            "service_account",
            "action",
            "object_type",
            "object_id",
            "timestamp",
            "ip_address",
            "user_agent",
            "old_values",
            "new_values",
            "result",
            "description",
            "correlation_id",
        ]
        read_only_fields = fields


class AuditLogViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = AuditLog.objects.select_related("actor").all()
    serializer_class = AuditLogSerializer
    permission_classes = [CanViewAudit]
    filterset_fields = ["action", "object_type", "result", "actor"]
    search_fields = ["object_id", "description", "correlation_id", "actor__username"]
    ordering_fields = ["timestamp", "action", "result"]
