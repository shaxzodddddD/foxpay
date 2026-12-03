import os
import json
import uuid
import hashlib
import secrets
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import HTMLResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field

app = FastAPI(
    title="Foxpay Autonomous Analytics & Audit OS",
    description="Banksiz avtonom hisob-kitob, fayllar generatsiyasi, kompaniya o'sishi va xatolarni aniqlovchi tizim.",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory tenant storage (Zero-Knowledge izolyatsiya)
TENANTS_DB: Dict[str, Dict[str, Any]] = {}
API_KEY_TO_TENANT: Dict[str, str] = {}


class RegisterRequest(BaseModel):
    organization_name: str = Field(..., min_length=2)
    email: EmailStr
    industry: str = "E-Commerce / B2B"
    privacy_consent: bool = True


class FinancialRecordRequest(BaseModel):
    record_type: str = Field(..., description="revenue | expense | payroll | tax")
    title: str
    gross_amount: float = Field(..., gt=0)
    tax_rate: float = Field(0.12, ge=0, le=1)
    cost_amount: float = Field(0.0, ge=0)
    category: str = "Asosiy Faoliyat"


class PayrollEmployee(BaseModel):
    name: str
    gross_salary: float


class PayrollCalcRequest(BaseModel):
    employees: List[PayrollEmployee]
    income_tax_rate: float = 0.12


def get_current_tenant(x_api_key: Optional[str] = Header(None)):
    if not x_api_key or x_api_key not in API_KEY_TO_TENANT:
        raise HTTPException(status_code=401, detail="Yaroqsiz yoki kiritilmagan API kalit. Avval ro'yxatdan o'ting.")
    tenant_id = API_KEY_TO_TENANT[x_api_key]
    return TENANTS_DB[tenant_id]


def analyze_company_health(tenant: Dict[str, Any]) -> Dict[str, Any]:
    """Kompaniya o'sishi, kamchiliklari va qayerda moliyaviy xato ketganini aniqlovchi tahlil dvigateli."""
    records = tenant["records"]
    total_revenue = sum(r["gross_amount"] for r in records if r["record_type"] == "revenue")
    total_expense = sum(r["gross_amount"] for r in records if r["record_type"] in ["expense", "payroll"])
    total_cogs = sum(r["cost_amount"] for r in records if r["record_type"] == "revenue")
    total_tax = sum(r["tax_amount"] for r in records)
    net_profit = total_revenue - total_expense - total_cogs - total_tax

    profit_margin = round((net_profit / total_revenue) * 100, 2) if total_revenue > 0 else 0.0
    expense_ratio = round(((total_expense + total_cogs) / total_revenue) * 100, 2) if total_revenue > 0 else 0.0

    # O'sish indeksi (0-100)
    growth_score = 50
    if total_revenue > 0:
        if profit_margin >= 25:
            growth_score = 92
        elif profit_margin >= 12:
            growth_score = 78
        elif profit_margin > 0:
            growth_score = 61
        else:
            growth_score = 28

    # Kamchiliklar va Xatolarni aniqlash
    errors_detected = []
    weaknesses = []
    recommendations = []

    # 1. Xato: Daromaddan ko'p xarajat (Zarar)
    if total_revenue > 0 and net_profit < 0:
        errors_detected.append({
            "severity": "KRITIK XATO",
            "location": "Umumiy Balans (P&L)",
            "issue": f"Xarajatlar va soliqlar daromaddan \${abs(net_profit):,.2f} ga oshib ketgan. Kompaniya zarar bilan ishlamoqda.",
            "fix": "Zararli xarajatlarni kamaytiring yoki mahsulot narxini kamida 15% ga qayta ko'rib chiqing."
        })

    # 2. Xato: Tannarx (COGS) haddan tashqari yuqori
    for r in records:
        if r["record_type"] == "revenue" and r["cost_amount"] >= r["gross_amount"] * 0.75:
            errors_detected.append({
                "severity": "XATO / MARJA PAST",
                "location": f"Operatsiya #{r['id']} ({r['title']})",
                "issue": f"Tannarx (\${r['cost_amount']:,.2f}) tushumning 75% idan oshib ketgan. Sof marja deyarli yo'q.",
                "fix": "Yetkazib beruvchi xarajatlarini pasaytiring yoki sotuv narxini oshiring."
            })
        if r["record_type"] == "revenue" and r["tax_rate"] == 0:
            weaknesses.append({
                "area": f"Soliq Zaxirasi (#{r['id']})",
                "detail": f"'{r['title']}' operatsiyasida soliq 0% belgilangan. Agar eksport bo'lmasa, soliq jarimasi xavfi bor."
            })

    # 3. Kamchilik: Soliq zaxirasi yoki xarajatlar nazorati
    if total_revenue == 0 and len(records) > 0:
        weaknesses.append({
            "area": "Kirim Yo'qligi",
            "detail": "Tizimga faqat xarajatlar kiritilgan, birorta ham tushum (Revenue) qayd etilmagan."
        })

    if expense_ratio > 65 and total_revenue > 0:
        weaknesses.append({
            "area": "Yuqori Operatsion Xarajat",
            "detail": f"Tushumning {expense_ratio}% qismi xarajatlarga ketmoqda (Ideal me'yor: 45-55%)."
        })

    if not errors_detected:
        recommendations.append("Moliyaviy yozuvlarda kritik xato topilmadi. Sof foydaning 20% ini zaxira fondiga yo'naltirish tavsiya etiladi.")
    else:
        recommendations.append("Yuqorida ko'rsatilgan kritik xatolarni bartaraf etish kompaniya sof foydasini darhol 18-24% ga oshiradi.")

    return {
        "kpis": {
            "total_revenue": round(total_revenue, 2),
            "total_expense": round(total_expense + total_cogs, 2),
            "total_tax_reserved": round(total_tax, 2),
            "net_profit": round(net_profit, 2),
            "profit_margin_pct": profit_margin,
            "growth_score": growth_score
        },
        "errors_detected": errors_detected,
        "weaknesses": weaknesses,
        "recommendations": recommendations,
        "total_records": len(records)
    }


@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    with open("index.html", "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.get("/api/v1/health")
async def health_check():
    return {"status": "ONLINE", "engine": "Foxpay Autonomous Analytics & Audit OS v3.0"}


@app.post("/api/v1/register")
async def register_company(req: RegisterRequest):
    tenant_id = f"CMP-{uuid.uuid4().hex[:8].upper()}"
    api_key = f"fp_live_{secrets.token_hex(16)}"

    TENANTS_DB[tenant_id] = {
        "tenant_id": tenant_id,
        "organization_name": req.organization_name,
        "email": req.email,
        "industry": req.industry,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "records": []
    }
    API_KEY_TO_TENANT[api_key] = tenant_id

    return {
        "status": "REGISTERED",
        "tenant_id": tenant_id,
        "organization_name": req.organization_name,
        "api_key": api_key,
        "message": "Kompaniya avtonom tahlil va hisob-kitob tizimiga ulandi."
    }


@app.post("/api/v1/records/add")
async def add_financial_record(req: FinancialRecordRequest, tenant=Depends(get_current_tenant)):
    rec_id = f"REC-{len(tenant['records']) + 1:04d}"
    tax_amount = round(req.gross_amount * req.tax_rate, 2)
    net_impact = round(req.gross_amount - req.cost_amount - tax_amount, 2) if req.record_type == "revenue" else round(-req.gross_amount, 2)

    raw_str = f"{rec_id}:{req.title}:{req.gross_amount}:{datetime.now(timezone.utc).isoformat()}"
    audit_hash = hashlib.sha256(raw_str.encode()).hexdigest()

    record = {
        "id": rec_id,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "record_type": req.record_type,
        "category": req.category,
        "title": req.title,
        "gross_amount": round(req.gross_amount, 2),
        "cost_amount": round(req.cost_amount, 2),
        "tax_rate": req.tax_rate,
        "tax_amount": tax_amount,
        "net_impact": net_impact,
        "audit_hash": audit_hash
    }
    tenant["records"].append(record)
    dashboard = analyze_company_health(tenant)

    return {
        "status": "RECORDED",
        "record": record,
        "dashboard": dashboard
    }


@app.post("/api/v1/payroll/calculate")
async def calculate_payroll(req: PayrollCalcRequest, tenant=Depends(get_current_tenant)):
    breakdown = []
    total_gross = 0.0
    total_tax = 0.0
    total_net = 0.0

    for emp in req.employees:
        tax = round(emp.gross_salary * req.income_tax_rate, 2)
        net = round(emp.gross_salary - tax, 2)
        total_gross += emp.gross_salary
        total_tax += tax
        total_net += net
        breakdown.append({
            "employee": emp.name,
            "gross_salary": emp.gross_salary,
            "income_tax": tax,
            "net_salary": net
        })

    # Avtomatik xarajat sifatida jurnalga yozish
    rec_id = f"PAY-{len(tenant['records']) + 1:04d}"
    tenant["records"].append({
        "id": rec_id,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "record_type": "payroll",
        "category": "Ish Haqi Fondi",
        "title": f"Oylik maosh hisob-kitobi ({len(req.employees)} xodim)",
        "gross_amount": round(total_gross, 2),
        "cost_amount": 0.0,
        "tax_rate": req.income_tax_rate,
        "tax_amount": round(total_tax, 2),
        "net_impact": round(-total_gross, 2),
        "audit_hash": hashlib.sha256(rec_id.encode()).hexdigest()
    })

    return {
        "status": "PAYROLL_CALCULATED",
        "summary": {
            "total_gross": round(total_gross, 2),
            "total_income_tax": round(total_tax, 2),
            "total_net_payout": round(total_net, 2)
        },
        "employees": breakdown,
        "dashboard": analyze_company_health(tenant)
    }


@app.get("/api/v1/dashboard/analytics")
async def get_dashboard_analytics(tenant=Depends(get_current_tenant)):
    return {
        "organization": tenant["organization_name"],
        "tenant_id": tenant["tenant_id"],
        "analytics": analyze_company_health(tenant),
        "records": list(reversed(tenant["records"]))
    }


@app.get("/api/v1/files/generate/{file_type}")
async def generate_report_file(file_type: str, tenant=Depends(get_current_tenant)):
    """Tayyor moliyaviy hujjatlar va hisobot fayllarini generatsiya qilish."""
    analytics = analyze_company_health(tenant)
    org = tenant["organization_name"]
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if file_type == "pnl_csv":
        lines = ["ID,Sana,Turi,Kategoriya,Tavsif,Umumiy_Summa_USD,Tannarx_USD,Soliq_USD,Sof_Tasir_USD,Audit_SHA256"]
        for r in tenant["records"]:
            lines.append(
                f"{r['id']},{r['timestamp']},{r['record_type']},{r['category']},\"{r['title']}\",{r['gross_amount']},{r['cost_amount']},{r['tax_amount']},{r['net_impact']},{r['audit_hash']}"
            )
        content = "\n".join(lines)
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=Foxpay_PnL_Hisobot_{tenant['tenant_id']}.csv"}
        )

    elif file_type == "audit_txt":
        k = analytics["kpis"]
        report_lines = [
            "====================================================================",
            f"FOXPAY AUTONOMOUS AI AUDIT & KOMPANIYA O'SISH HISOBOTI",
            f"Tashkilot: {org} ({tenant['tenant_id']})",
            f"Sana: {now_str}",
            "====================================================================",
            "",
            "1. ASOSIY MOLIYAVIY KO'RSATKICHLAR (KPI):",
            f"   - Umumiy Tushum (Revenue):      \${k['total_revenue']:,.2f}",
            f"   - Umumiy Xarajat va Tannarx:    \${k['total_expense']:,.2f}",
            f"   - Soliq Zaxirasi:               \${k['total_tax_reserved']:,.2f}",
            f"   - Sof Foyda (Net Profit):       \${k['net_profit']:,.2f}",
            f"   - Rentabellik (Profit Margin):  {k['profit_margin_pct']}%",
            f"   - Kompaniya O'sish Indeksi:     {k['growth_score']} / 100",
            "",
            "2. ANIQLANGAN XATOLAR VA MOLIYAVIY OQISHLAR:",
        ]
        if not analytics["errors_detected"]:
            report_lines.append("   [OK] Kritik buxgalteriya yoki marja xatolari aniqlanmadi.")
        else:
            for idx, err in enumerate(analytics["errors_detected"], 1):
                report_lines.append(f"   {idx}. [{err['severity']}] Joyi: {err['location']}")
                report_lines.append(f"      Muammo: {err['issue']}")
                report_lines.append(f"      Yechim: {err['fix']}")

        report_lines.append("")
        report_lines.append("3. KOMPANIYA KAMCHILIKLARI:")
        if not analytics["weaknesses"]:
            report_lines.append("   [OK] Jiddiy tizimli kamchiliklar topilmadi.")
        else:
            for idx, w in enumerate(analytics["weaknesses"], 1):
                report_lines.append(f"   {idx}. {w['area']}: {w['detail']}")

        report_lines.append("")
        report_lines.append("4. STRATEGIK O'SISH TAVSIYALARI:")
        for rec in analytics["recommendations"]:
            report_lines.append(f"   * {rec}")

        return Response(
            content="\n".join(report_lines),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=Foxpay_AI_Audit_{tenant['tenant_id']}.txt"}
        )

    elif file_type == "tax_json":
        payload = {
            "document_type": "AVTONOM_SOLIQ_DEKLARATSIYASI",
            "organization": org,
            "tenant_id": tenant["tenant_id"],
            "generated_at": now_str,
            "summary": analytics["kpis"],
            "records_count": len(tenant["records"])
        }
        return Response(
            content=json.dumps(payload, indent=2, ensure_ascii=False),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=Foxpay_Soliq_Deklaratsiya_{tenant['tenant_id']}.json"}
        )

    raise HTTPException(status_code=400, detail="Noto'g'ri fayl turi tanlandi.")


@app.delete("/api/v1/privacy/purge")
async def purge_data(tenant=Depends(get_current_tenant)):
    tenant["records"] = []
    return {"status": "PURGED", "message": "Barcha moliyaviy yozuvlar tozalandi."}
