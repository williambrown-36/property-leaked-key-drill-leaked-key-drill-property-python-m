"""Leaked-key response for a property-management migration."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass
from typing import Any, Mapping

import requests

base_url = "https://api.infrai.cc/v1"


class InfraiError(RuntimeError):
    def __init__(self, code: str, detail: Mapping[str, Any], status: int):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.status = status


class InfraiClient:
    def __init__(self, key: str, base_url: str = base_url):
        self.key = key
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()

    def request(self, method: str, path: str, payload: Mapping[str, Any] | None = None,
                query: Mapping[str, Any] | None = None) -> dict[str, Any]:
        for attempt in range(4):
            response = self.session.request(
                method=method,
                url=f"{self.base_url}{path}",
                headers={"Authorization": f"Bearer {self.key}"},
                json=dict(payload) if payload is not None else None,
                params=dict(query) if query is not None else None,
                timeout=20,
            )
            envelope = response.json()
            if not envelope.get("ok"):
                error = envelope.get("error") or {"code": "REQUEST_REJECTED"}
                if response.status_code == 429 and attempt < 3:
                    retry_after = response.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after else 2**attempt
                    time.sleep(delay)
                    continue
                raise InfraiError(str(error.get("code", "REQUEST_REJECTED")), error, response.status_code)
            return envelope
        raise InfraiError("REQUEST_REJECTED", {"message": "retry budget exhausted"}, 429)


@dataclass(frozen=True)
class MaintenanceRequest:
    request_id: str
    unit: str
    issue: str


@dataclass(frozen=True)
class TenantDocument:
    document_id: str
    tenant_id: str
    kind: str


@dataclass(frozen=True)
class InspectionReminder:
    reminder_id: str
    unit: str
    due_on: str


def verify_webhook_signature(body: bytes, signature: str, secret: str) -> bool:
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def run_drill(client: InfraiClient, key_id: str, search_term: str) -> dict[str, Any]:
    """Report, establish blast radius, rotate a temporary key, then confirm."""
    report = client.request(
        "POST", f"/account/keys/suspected_compromise/{key_id}",
        {"confirmed_leak": True, "auto_rotate": False},
    )
    radius = client.request("GET", "/logs/search", query={"q": search_term})
    temporary = client.request(
        "POST", "/account/keys/create",
        {"name": "property-leak-drill", "scopes": ["logs.search"],
         "idempotency_key": "property-leak-drill-create-v1"},
    )
    temporary_id = temporary["data"]["key_id"]
    try:
        rotated = client.request(
            "POST", f"/account/keys/rotate/{temporary_id}",
            {"grace_hours": 1, "idempotency_key": "property-leak-drill-rotate-v1"},
        )
    finally:
        client.request("DELETE", f"/account/keys/revoke/{temporary_id}")
        keys = client.request("GET", "/account/keys/list")["data"]
        if any(key.get("key_id") == temporary_id for key in keys):
            raise InfraiError("CLEANUP_FAILED", {"key_id": temporary_id}, 500)
    return {"reported": report["ok"], "matches": radius["data"], "rotated": rotated["ok"]}


def main() -> None:
    key = os.environ["INFRAI_API_KEY"]
    result = run_drill(InfraiClient(key), os.environ["INFRAI_KEY_ID"], "property-management")
    print({"status": "confirmed", "matches": result["matches"], "rotated": result["rotated"]})


if __name__ == "__main__":
    main()
