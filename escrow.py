import uuid
from datetime import datetime, timezone
from typing import Dict, Any

ESCROW_VAULTS: Dict[str, Dict[str, Any]] = {}

def create_escrow_contract(
    tenant_id: str,
    buyer_id: str,
    seller_id: str,
    amount: float,
    currency: str,
    milestone_desc: str
) -> dict:
    escrow_id = f"ESC_{uuid.uuid4().hex[:10].upper()}"
    contract = {
        "escrow_id": escrow_id,
        "tenant_id": tenant_id,
        "buyer_id": buyer_id,
        "seller_id": seller_id,
        "locked_amount": round(amount, 2),
        "currency": currency.upper(),
        "milestone": milestone_desc,
        "status": "LOCKED_IN_ENCLAVE",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    ESCROW_VAULTS[escrow_id] = contract
    return contract

def release_escrow_funds(escrow_id: str, tenant_id: str) -> dict:
    contract = ESCROW_VAULTS.get(escrow_id)
    if not contract or contract["tenant_id"] != tenant_id:
        return {"error": "Escrow shartnomasi topilmadi"}
    if contract["status"] != "LOCKED_IN_ENCLAVE":
        return {"error": "Mablag' allaqachon yechilgan yoki bekor qilingan"}

    contract["status"] = "RELEASED_TO_SELLER"
    contract["released_at"] = datetime.now(timezone.utc).isoformat()
    return contract
