"""Vendor-agnostic ACS and VMS adapter interfaces + explicitly labeled Mock/Reference adapters."""
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any
from urllib.parse import urlencode


class AccessControlAdapter(ABC):
    """Abstract base interface for vendor-specific Access Control Systems (ACS)."""

    is_mock: bool = False

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def grant_access(self, access_point_id: str, credential: str) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def deny_access(self, access_point_id: str, reason: str) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def revoke_credential(self, credential_id: str) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def sync_events(self, since: datetime | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError


class VMSAdapter(ABC):
    """Abstract base interface for Video Management Systems (VMS/NVR) archive linking."""

    is_mock: bool = False

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def build_archive_link(self, camera_id: str, timestamp: datetime, window_seconds: int = 30) -> dict[str, Any]:
        """Return an authorized deep-link to the VMS archive without downloading or storing video."""
        raise NotImplementedError


class MockAccessControlAdapter(AccessControlAdapter):
    """
    MOCK / REFERENCE ACS Adapter.
    Used when vendor hardware and official SDK/API documentation are not available.
    Does NOT communicate with physical controllers.
    """

    is_mock: bool = True

    def _should_fail(self) -> bool:
        return bool(self.config.get("simulate_offline", False))

    def health_check(self) -> dict[str, Any]:
        if self._should_fail():
            return {"status": "UNAVAILABLE", "is_mock": True, "mode": "MOCK / REFERENCE", "detail": "Simulated offline"}
        return {"status": "HEALTHY", "is_mock": True, "mode": "MOCK / REFERENCE", "latency_ms": 1}

    def grant_access(self, access_point_id: str, credential: str) -> dict[str, Any]:
        if self._should_fail():
            raise ConnectionError("Mock ACS controller is configured as offline.")
        confirmed = not bool(self.config.get("defer_confirmation", False))
        return {
            "confirmed": confirmed,
            "state": "COMMAND_CONFIRMED" if confirmed else "COMMAND_SENT",
            "access_point_id": access_point_id,
            "is_mock": True,
        }

    def deny_access(self, access_point_id: str, reason: str) -> dict[str, Any]:
        if self._should_fail():
            raise ConnectionError("Mock ACS controller is configured as offline.")
        return {"confirmed": True, "access_point_id": access_point_id, "reason": reason, "is_mock": True}

    def revoke_credential(self, credential_id: str) -> dict[str, Any]:
        if self._should_fail():
            raise ConnectionError("Mock ACS controller is configured as offline.")
        return {"confirmed": True, "credential_id": credential_id, "is_mock": True}

    def sync_events(self, since: datetime | None = None) -> list[dict[str, Any]]:
        if self._should_fail():
            raise ConnectionError("Mock ACS controller is configured as offline.")
        return list(self.config.get("mock_events", []))


class MockVMSAdapter(VMSAdapter):
    """MOCK / REFERENCE VMS Adapter for archive link generation (no video storage, no facial recognition)."""

    is_mock: bool = True

    def health_check(self) -> dict[str, Any]:
        return {"status": "HEALTHY", "is_mock": True, "mode": "MOCK / REFERENCE"}

    def build_archive_link(self, camera_id: str, timestamp: datetime, window_seconds: int = 30) -> dict[str, Any]:
        base_url = self.config.get("base_url", "https://vms.company.local/archive")
        params = urlencode(
            {
                "camera": camera_id,
                "ts": timestamp.isoformat(),
                "window": window_seconds,
            }
        )
        return {
            "archive_url": f"{base_url}?{params}",
            "camera_id": camera_id,
            "timestamp": timestamp.isoformat(),
            "is_mock": True,
            "mode": "MOCK / REFERENCE",
            "facial_recognition_enabled": False,
        }


ADAPTER_REGISTRY: dict[str, type[AccessControlAdapter | VMSAdapter]] = {
    "mock_acs": MockAccessControlAdapter,
    "mock_vms": MockVMSAdapter,
}


def get_adapter(integration) -> AccessControlAdapter | VMSAdapter:
    adapter_cls = ADAPTER_REGISTRY.get(integration.adapter_name)
    if adapter_cls is None:
        raise ValueError(f"Unsupported adapter '{integration.adapter_name}'.")
    return adapter_cls(config=integration.config)
