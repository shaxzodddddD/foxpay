import uuid
from datetime import datetime, timezone
from typing import List, Dict

def calculate_batch_payroll(
    tenant_id: str,
    employees: List[Dict[str, float]],
    income_tax_rate: float = 0.12
) -> dict:
    batch_id = f"PAY_{uuid.uuid4().hex[:8].upper()}"
    processed = []
    total_gross = 0.0
    total_tax = 0.0
    total_net = 0.0

    for emp in employees:
        gross = float(emp.get("gross_salary", 0))
        tax = round(gross * income_tax_rate, 2)
        net = round(gross - tax, 2)

        total_gross += gross
        total_tax += tax
        total_net += net

        processed.append({
            "employee_name": emp.get("name", "Xodim"),
            "wallet_or_id": emp.get("account_id", "INTERNAL_WALLET"),
            "gross_salary": gross,
            "tax_withheld": tax,
            "net_payout": net,
            "status": "DISBURSED"
        })

    return {
        "batch_id": batch_id,
        "tenant_id": tenant_id,
        "employees_count": len(processed),
        "summary": {
            "total_gross": round(total_gross, 2),
            "total_tax_reserved": round(total_tax, 2),
            "total_net_paid": round(total_net, 2)
        },
        "details": processed,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
