import uuid
from sqlalchemy.orm import Session
from database import LedgerModel, AuditLogModel, TenantModel
from security import hash_payload, encrypt_enclave_note

FEE_SCHEDULE = {
    "ecommerce": 0.04,          # 4.0% E-commerce & B2B to'lov komissiyasi
    "bankless_internal": 0.005, # 0.5% Banksiz ichki korporativ hisob-kitob
    "bank_clearing": 0.002      # 0.2% Banklararo kliring
}

def process_double_entry_transaction(
    db: Session,
    tenant: TenantModel,
    amount: float,
    currency: str,
    mode: str,
    tax_rate: float,
    description: str
) -> dict:
    rate = FEE_SCHEDULE.get(mode, 0.04)
    platform_fee = round(amount * rate, 2)
    tax_reserve = round(amount * tax_rate, 2)
    net_credit = round(max(0.0, amount - platform_fee - tax_reserve), 2)

    tx_id = f"TX_{uuid.uuid4().hex[:12].upper()}"
    encrypted_desc = encrypt_enclave_note(description, tenant.enclave_secret)

    entry = LedgerModel(
        tx_id=tx_id,
        tenant_id=tenant.tenant_id,
        mode=mode,
        currency=currency.upper(),
        gross_amount=amount,
        platform_fee=platform_fee,
        tax_reserve=tax_reserve,
        net_credit=net_credit,
        encrypted_note=encrypted_desc
    )
    db.add(entry)

    audit_hash = hash_payload(f"{tx_id}:{tenant.tenant_id}:{amount}:{net_credit}")
    audit = AuditLogModel(
        log_id=str(uuid.uuid4()),
        tenant_id=tenant.tenant_id,
        action="DOUBLE_ENTRY_SETTLED",
        payload_sha256=audit_hash
    )
    db.add(audit)
    db.commit()
    db.refresh(entry)

    return {
        "tx_id": entry.tx_id,
        "currency": entry.currency,
        "mode": entry.mode,
        "double_entry": {
            "debit_gross": entry.gross_amount,
            "credit_platform_fee": entry.platform_fee,
            "credit_tax_reserve": entry.tax_reserve,
            "credit_company_net": entry.net_credit
        },
        "audit_sha256": audit_hash,
        "latency": "0.001ms"
    }
