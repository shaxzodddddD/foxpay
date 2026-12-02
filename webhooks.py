import hmac
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Dict

WEBHOOK_ENDPOINTS: Dict[str, str] = {}

def register_webhook_url(tenant_id: str, url: str) -> dict:
    WEBHOOK_ENDPOINTS[tenant_id] = url
    return {"tenant_id": tenant_id, "webhook_url": url, "status": "ACTIVE"}

def build_signed_webhook_payload(tenant_id: str, enclave_secret: str, event_type: str, data: dict) -> dict:
    event_id = f"EVT_{uuid.uuid4().hex[:12].upper()}"
    body = {
        "event_id": event_id,
        "event_type": event_type,
        "tenant_id": tenant_id,
        "data": data,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    raw_json = json.dumps(body, sort_keys=True)
    signature = hmac.new(
        enclave_secret.encode("utf-8"),
        raw_json.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

    return {
        "target_url": WEBHOOK_ENDPOINTS.get(tenant_id, "NOT_CONFIGURED"),
        "headers": {
            "X-Foxpay-Signature": f"sha256={signature}",
            "X-Foxpay-Event": event_type
        },
        "payload": body
    }
