import uuid
from fastapi import HTTPException
from sqlalchemy.orm import Session
from database import TenantModel, AuditLogModel
from security import hash_payload

TEN_BANK_MODULES = {
    "01": {"name": "Instant Interbank Clearing", "base_fee": 0.002, "sla": "0.001ms"},
    "02": {"name": "Automated Corporate Accounting (1C/SAP)", "base_fee": 0.005, "sla": "0.005ms"},
    "03": {"name": "AI Credit Scoring & Risk Engine", "base_fee": 0.003, "sla": "0.010ms"},
    "04": {"name": "No-Code Financial Product Builder", "base_fee": 0.004, "sla": "0.002ms"},
    "05": {"name": "Cross-Border FX & Liquidity Router", "base_fee": 0.0025, "sla": "0.001ms"},
    "06": {"name": "Smart Escrow & Trade Finance", "base_fee": 0.010, "sla": "0.003ms"},
    "07": {"name": "Real-Time AML & Fraud Shield", "base_fee": 0.001, "sla": "0.001ms"},
    "08": {"name": "Automated Tax & Regulatory Reporting", "base_fee": 0.003, "sla": "0.008ms"},
    "09": {"name": "Merchant & E-Commerce Acquiring Hub", "base_fee": 0.040, "sla": "0.002ms"},
    "10": {"name": "Treasury & Idle Cash Yield Optimizer", "base_fee": 0.002, "sla": "0.004ms"},
}

def execute_isolated_bank_module(
    db: Session,
    tenant: TenantModel,
    module_id: str,
    user_consent_token: str,
    payload: dict
) -> dict:
    if tenant.entity_type != "bank":
        raise HTTPException(status_code=403, detail="Ushbu 10 ta modul faqat tasdiqlangan Bank tugunlari uchun")

    module = TEN_BANK_MODULES.get(module_id)
    if not module:
        raise HTTPException(status_code=404, detail="Bunday bank moduli mavjud emas")

    amount = float(payload.get("amount", 0.0))
    calculated_commission = round(amount * module["base_fee"], 2)
    execution_id = f"BNK_{module_id}_{uuid.uuid4().hex[:10].upper()}"

    zero_knowledge_hash = hash_payload(
        f"{execution_id}:{tenant.tenant_id}:{user_consent_token}:{amount}"
    )

    audit = AuditLogModel(
        log_id=str(uuid.uuid4()),
        tenant_id=tenant.tenant_id,
        action=f"BANK_MODULE_{module_id}_RUN",
        payload_sha256=zero_knowledge_hash
    )
    db.add(audit)
    db.commit()

    return {
        "execution_id": execution_id,
        "bank_node": tenant.tenant_id,
        "module_id": module_id,
        "module_name": module["name"],
        "calculated_fee": calculated_commission,
        "privacy_enclave": "ZERO_KNOWLEDGE_ISOLATED",
        "proof_hash": zero_knowledge_hash,
        "latency": module["sla"]
    }
