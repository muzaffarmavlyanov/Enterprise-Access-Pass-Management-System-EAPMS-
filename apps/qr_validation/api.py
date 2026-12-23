"""REST API for Dynamic QR generation and real-time server-side QR validation."""
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.access_control.models import AccessPoint
from apps.accounts.permissions import CanManagePasses, CanValidateQR
from apps.passes.models import Pass
from apps.qr_validation.services import generate_dynamic_qr, validate_qr_token


class QRGenerateRequestSerializer(serializers.Serializer):
    pass_public_id = serializers.CharField(max_length=40)
    ttl_seconds = serializers.IntegerField(required=False, min_value=15, max_value=300)


class QRValidateRequestSerializer(serializers.Serializer):
    token = serializers.CharField()
    access_point_code = serializers.CharField(required=False, allow_blank=True)
    intended_direction = serializers.ChoiceField(choices=["ENTRY", "EXIT"], default="ENTRY")


class QRGenerateAPIView(APIView):
    permission_classes = [IsAuthenticated, CanManagePasses]

    def post(self, request):
        serializer = QRGenerateRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        access_pass = Pass.objects.filter(public_id=serializer.validated_data["pass_public_id"]).first()
        if access_pass is None:
            return Response({"detail": "Пропуск не найден."}, status=status.HTTP_404_NOT_FOUND)
        try:
            data = generate_dynamic_qr(
                access_pass=access_pass,
                actor=request.user,
                session_key=request.session.session_key or "",
                ttl_seconds=serializer.validated_data.get("ttl_seconds"),
                request=request,
            )
        except DjangoValidationError as exc:
            return Response({"detail": exc.messages}, status=status.HTTP_400_BAD_REQUEST)
        return Response(data, status=status.HTTP_200_OK)


class QRValidateAPIView(APIView):
    permission_classes = [CanValidateQR]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "qr_validate"

    def post(self, request):
        serializer = QRValidateRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        ap = None
        ap_code = (serializer.validated_data.get("access_point_code") or "").strip()
        if ap_code:
            ap = AccessPoint.objects.select_related("zone").filter(code=ap_code, is_active=True).first()
            if ap is None:
                return Response(
                    {
                        "validation_id": None,
                        "result": "INVALID",
                        "valid": False,
                        "reason_code": "ACCESS_POINT_INVALID",
                        "detail": "Указанная точка доступа не найдена или неактивна.",
                        "holder": {},
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )

        outcome = validate_qr_token(
            raw_token_or_url=serializer.validated_data["token"],
            checked_by=request.user,
            access_point=ap,
            intended_direction=serializer.validated_data["intended_direction"],
            request=request,
        )
        return Response(
            {
                "validation_id": str(outcome.validation.id) if outcome.validation.pk else None,
                "result": outcome.validation.result,
                "valid": outcome.is_valid,
                "reason_code": outcome.reason_code,
                "checked_at": outcome.validation.checked_at.isoformat() if outcome.validation.checked_at else None,
                "holder": outcome.holder_info if outcome.is_valid else {},
            },
            status=status.HTTP_200_OK,
        )
