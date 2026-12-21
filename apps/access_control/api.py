"""REST API for Physical Access Topology and Policies."""
from rest_framework import serializers, viewsets

from apps.accounts.permissions import CanManageAccessControl
from apps.access_control.models import (
    AccessController,
    AccessPoint,
    AccessPolicy,
    AccessZone,
    Building,
    Reader,
    Site,
)
from apps.audit.services import log_audit_event


class SiteSerializer(serializers.ModelSerializer):
    class Meta:
        model = Site
        fields = "__all__"


class BuildingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Building
        fields = "__all__"


class AccessZoneSerializer(serializers.ModelSerializer):
    class Meta:
        model = AccessZone
        fields = "__all__"


class AccessControllerSerializer(serializers.ModelSerializer):
    class Meta:
        model = AccessController
        fields = "__all__"


class AccessPointSerializer(serializers.ModelSerializer):
    zone_name = serializers.CharField(source="zone.name", read_only=True)

    class Meta:
        model = AccessPoint
        fields = "__all__"


class ReaderSerializer(serializers.ModelSerializer):
    class Meta:
        model = Reader
        fields = "__all__"


class AccessPolicySerializer(serializers.ModelSerializer):
    class Meta:
        model = AccessPolicy
        fields = "__all__"


class AccessPointViewSet(viewsets.ModelViewSet):
    queryset = AccessPoint.objects.select_related("zone", "controller").all()
    serializer_class = AccessPointSerializer
    permission_classes = [CanManageAccessControl]
    filterset_fields = ["zone", "point_type", "direction_mode", "is_active"]
    search_fields = ["name", "code", "zone__name"]


class AccessControllerViewSet(viewsets.ModelViewSet):
    queryset = AccessController.objects.all()
    serializer_class = AccessControllerSerializer
    permission_classes = [CanManageAccessControl]
    filterset_fields = ["vendor", "health_status", "is_active"]
    search_fields = ["name", "code", "vendor"]


class AccessPolicyViewSet(viewsets.ModelViewSet):
    queryset = AccessPolicy.objects.prefetch_related("allowed_zones").all()
    serializer_class = AccessPolicySerializer
    permission_classes = [CanManageAccessControl]
    search_fields = ["name", "description"]

    def perform_create(self, serializer):
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="ACCESS_POLICY_CREATED",
            object_type="AccessPolicy",
            object_id=str(obj.pk),
            new_values={"name": obj.name},
            request=self.request,
        )

    def perform_update(self, serializer):
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="ACCESS_POLICY_UPDATED",
            object_type="AccessPolicy",
            object_id=str(obj.pk),
            new_values={"name": obj.name, "enforce_anti_passback": obj.enforce_anti_passback},
            request=self.request,
        )
