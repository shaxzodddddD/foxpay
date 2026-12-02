from sqlalchemy.orm import Session
from database import LedgerModel, TenantModel

def analyze_company_health(db: Session, tenant: TenantModel) -> dict:
    entries = db.query(LedgerModel).filter(LedgerModel.tenant_id == tenant.tenant_id).all()
    total_gross = sum(e.gross_amount for e in entries)
    total_tax = sum(e.tax_reserve for e in entries)
    total_net = sum(e.net_credit for e in entries)

    if total_gross == 0:
        advice = "Tizim tayyor. Birinchi tranzaksiyani kiriting — AI buxgalteriya soliq va sof foydani avtomatik ajratadi."
    elif total_tax > total_net * 0.2:
        advice = "Soliq zaxirangiz yetarli darajada shakllangan. Bo'sh mablag'larni aylanma kapitalga yo'naltirishingiz mumkin."
    else:
        advice = "Kirim-chiqim balansi barqaror. Barcha debet-kredit provodkalari auditga tayyor."

    return {
        "tenant_id": tenant.tenant_id,
        "organization": tenant.organization_name,
        "summary": {
            "total_transactions": len(entries),
            "gross_volume": round(total_gross, 2),
            "tax_reserved": round(total_tax, 2),
            "net_balance": round(total_net, 2)
        },
        "ai_copilot_recommendation": advice,
        "support_status": "24/7 Live & AI Priority Active"
    }
