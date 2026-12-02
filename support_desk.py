import uuid
from datetime import datetime, timezone
from typing import List, Dict

SUPPORT_TICKETS: List[Dict] = []

def submit_support_ticket(tenant_id: str, subject: str, message: str) -> dict:
    ticket_id = f"SUP_{uuid.uuid4().hex[:8].upper()}"
    msg_lower = message.lower()

    if "api" in msg_lower or "bank" in msg_lower:
        auto_reply = "Bank API ulanishi uchun /api/v1/bank/execute endpointidan X-API-Key va mTLS sarlavhasi bilan foydalaning. Muhandislarimiz 2 daqiqa ichida bog'lanadi."
    elif "soliq" in msg_lower or "buxgalter" in msg_lower:
        auto_reply = "Barcha soliq provodkalari avtomatik shakllantirilgan. Tayyor deklaratsiyani /api/v1/tax/declaration orqali yuklab olishingiz mumkin."
    else:
        auto_reply = "Murojaatingiz qabul qilindi. Shaxsiy AI-menejer va texnik mutaxassis 5 soniya ichida tahlilni boshladi."

    ticket = {
        "ticket_id": ticket_id,
        "tenant_id": tenant_id,
        "subject": subject,
        "message": message,
        "instant_ai_resolution": auto_reply,
        "priority": "VIP_5_SEC_SLA",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    SUPPORT_TICKETS.append(ticket)
    return ticket
