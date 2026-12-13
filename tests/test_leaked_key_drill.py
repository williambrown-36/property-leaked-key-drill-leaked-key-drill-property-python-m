import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from leaked_key_drill import MaintenanceRequest, verify_webhook_signature


def test_maintenance_request_and_signature_confirm_the_business_boundary():
    request = MaintenanceRequest("m-17", "4B", "water leak")
    body = json.dumps({"request_id": request.request_id}).encode()
    import hashlib
    import hmac
    signature = hmac.new(b"tenant-webhook", body, hashlib.sha256).hexdigest()

    assert request.issue == "water leak"
    assert verify_webhook_signature(body, signature, "tenant-webhook")
    assert not verify_webhook_signature(body, signature + "x", "tenant-webhook")
