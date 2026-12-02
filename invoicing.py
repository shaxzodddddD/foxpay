import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Any

INVOICES_STORE: Dict[str, Dict[str, Any]] = {}

def create_smart_invoice(
    tenant_id: str,
    client_name: str,
    client_email: str,
    amount: float,
    currency: str = "USD",
    due_days: int = 7
) -> dict:
    invoice_id = f"INV_{uuid.uuid4().hex[:10].upper()}"
    now = datetime.now(timezone.utc)
    due_date = now + timedelta(days=due_days)

    invoice = {
        "invoice_id": invoice_id,
        "tenant_id": tenant_id,
        "client_name": client_name,
        "client_email": client_email,
        "amount": round(amount, 2),
        "currency": currency.upper(),
        "status": "UNPAID",
        "payment_link": f"https://foxpay.ai/pay/{invoice_id}",
        "issued_at": now.isoformat(),
        "due_date": due_date.isoformat()
    }
    INVOICES_STORE[invoice_id] = invoice
    return invoice

def mark_invoice_paid(invoice_id: str, tenant_id: str) -> dict:
    inv = INVOICES_STORE.get(invoice_id)
    if not inv or inv["tenant_id"] != tenant_id:
        return {"error": "Invoys topilmadi yoki ruxsat yo'q"}
    inv["status"] = "PAID"
    inv["paid_at"] = datetime.now(timezone.utc).isoformat()
    return inv
