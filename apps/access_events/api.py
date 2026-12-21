"""REST API for AccessEvents, explicit passage confirmation, occupancy, and VMS archive links."""
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from apps.access_control.models import AccessPoint
from apps.access_events.models import AccessEvent
from apps.access_events.services import get_pass_occupancy_status, record_access_event
from apps.accounts.permissions import CanRecordAccessEvent, CanViewVMSVideo
from apps.integrations.services import get_vms_archive_link_for_event
from apps.passes.models import Pass
from apps.qr_validation.models import QRValidation


class AccessEventSerializer(serializers.ModelSerializer):
    pass_public_id = serializers.CharField(source="access_pass.public_id", read_only=True, default="")
    access_point_code = serializers.CharField(source="access_point.code", read_only=True)
    operator_username = serializers.CharField(source="operator.username", read_only=True, default="")

    class Meta:
        model = AccessEvent
        fields = [
            "id",
            "access_pass",
            "pass_public_id",
            "qr_validation",
            "event_type",
            "access_point",
            "access_point_code",
            "controller",
            "operator",
            "operator_username",
            "timestamp",
            "result",
            "reason_code",
            "source",
            "integration_source",
            "external_event_id",
            "vms_camera_id",
            "metadata",
        ]
        read_only_fields = fields


class RecordAccessEventInputSerializer(serializers.Serializer):
    pass_public_id = serializers.CharField(required=False, allow_blank=True)
    qr_validation_id = serializers.UUIDField(required=False, allow_null=True)
    access_point_code = serializers.CharField()
    event_type = serializers.ChoiceField(choices=AccessEvent.EventType.choices)
    result = serializers.ChoiceField(choices=AccessEvent.Result.choices, default=AccessEvent.Result.GRANTED)
    reason_code = serializers.CharField(required=False, allow_blank=True, default="")


class AccessEventViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = AccessEvent.objects.select_related(
        "access_pass",
        "qr_validation",
        "access_point",
        "controller",
        "operator",
    ).all()
    serializer_class = AccessEventSerializer
    permission_classes = [CanRecordAccessEvent]
    filterset_fields = ["event_type", "result", "source", "access_point"]
    search_fields = ["access_pass__public_id", "access_pass__pass_number", "access_point__code", "external_event_id"]
    ordering_fields = ["timestamp", "event_type", "result"]

    def create(self, request, *args, **kwargs):
        """Explicitly confirm and record a physical AccessEvent."""
        inp = RecordAccessEventInputSerializer(data=request.data)
        inp.is_valid(raise_exception=True)
        d = inp.validated_data

        ap = AccessPoint.objects.filter(code=d["access_point_code"], is_active=True).first()
        if ap is None:
            raise ValidationError({"access_point_code": "Точка доступа не найдена."})

        access_pass = None
        if d.get("pass_public_id"):
            access_pass = Pass.objects.filter(public_id=d["pass_public_id"]).first()

        qr_val = None
        if d.get("qr_validation_id"):
            qr_val = QRValidation.objects.filter(pk=d["qr_validation_id"]).first()
            if qr_val and access_pass is None:
                access_pass = qr_val.access_pass

        try:
            event, created = record_access_event(
                access_pass=access_pass,
                access_point=ap,
                event_type=d["event_type"],
                result=d["result"],
                qr_validation=qr_val,
                operator=request.user,
                reason_code=d.get("reason_code", ""),
                source=AccessEvent.Source.OPERATOR_API,
                request=request,
            )
        except DjangoValidationError as exc:
            raise ValidationError(exc.messages)

        return Response(
            self.get_serializer(event).data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    @action(detail=True, methods=["get"], url_path="vms-link", permission_classes=[CanViewVMSVideo])
    def vms_link(self, request, pk=None):
        event = self.get_object()
        data = get_vms_archive_link_for_event(event=event, actor=request.user, request=request)
        return Response(data)

    @action(detail=False, methods=["get"], url_path="occupancy/(?P<public_id>[^/.]+)")
    def occupancy(self, request, public_id=None):
        access_pass = Pass.objects.filter(public_id=public_id).first()
        if access_pass is None:
            return Response({"detail": "Пропуск не найден."}, status=status.HTTP_404_NOT_FOUND)
        return Response(get_pass_occupancy_status(access_pass))
