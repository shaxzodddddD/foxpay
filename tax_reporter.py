from datetime import datetime, timezone
from sqlalchemy.orm import Session
from database import LedgerModel

def generate_tax_declaration(db: Session, tenant_id: str, org_name: str) -> dict:
    records = db.query(LedgerModel).filter(LedgerModel.tenant_id == tenant_id).all()
    gross_revenue = sum(r.gross_amount for r in records)
    platform_fees = sum(r.platform_fee for r in records)
    vat_reserved = sum(r.tax_reserve for r in records)
    taxable_profit = max(0.0, gross_revenue - platform_fees - vat_reserved)
    corporate_profit_tax = round(taxable_profit * 0.15, 2)

    return {
        "report_type": "AUTOMATED_TAX_AND_AUDIT_DECLARATION",
        "organization": org_name,
        "tenant_id": tenant_id,
        "period": datetime.now(timezone.utc).strftime("%Y-%m"),
        "metrics": {
            "total_gross_turnover": round(gross_revenue, 2),
            "deductible_platform_fees": round(platform_fees, 2),
            "vat_12_percent_reserved": round(vat_reserved, 2),
            "estimated_profit_tax_15_percent": corporate_profit_tax,
            "clean_retained_earnings": round(taxable_profit - corporate_profit_tax, 2)
        },
        "compliance_format": "ISO-20022 / XML-ERP-READY",
        "generated_at": datetime.now(timezone.utc).isoformat()
    }
