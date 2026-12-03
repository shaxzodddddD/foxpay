import os
import re
import io
import csv
import json
import uuid
import sqlite3
import hashlib
import secrets
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any

import uvicorn
from fastapi import FastAPI, HTTPException, Header, Depends, UploadFile, File
from fastapi.responses import HTMLResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

try:
    import openpyxl
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

BASE_DIR = Path(__file__).resolve().parent
INDEX_HTML_PATH = BASE_DIR / "index.html"
DB_PATH = BASE_DIR / "foxpay_autonomous.db"

app = FastAPI(
    title="Foxpay Enterprise Analytics & Audit OS",
    description="High-Ticket B2B moliyaviy tahlil, Excel/CSV avto-audit va korporativ tariflar tizimi.",
    version="4.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- KORPORATIV TARIF REJALARI (HIGH-TICKET TIERS) ---
SUBSCRIPTION_PLANS: Dict[str, Dict[str, Any]] = {
    "free": {
        "code": "free",
        "name": "Free (Sinov)",
        "price_usd": 0,
        "max_records": 10,
        "badge": "Boshlang'ich",
        "features": ["10 tagacha operatsiya tahlili", "Asosiy O'sish Dashboardi", "1 ta CSV eksport"]
    },
    "ultra": {
        "code": "ultra",
        "name": "Ultra",
        "price_usd": 299,
        "max_records": 10000,
        "badge": "Pro Growth",
        "features": ["10,000 tagacha Excel/CSV qatorlar", "To'liq AI Xatolar va Kamchiliklar Auditi", "Cheksiz P&L va Soliq fayllari"]
    },
    "max": {
        "code": "max",
        "name": "Max",
        "price_usd": 999,
        "max_records": 100000,
        "badge": "Scale-Up",
        "features": ["100,000 tagacha operatsiya", "What-If 360° Foyda Simulyatori", "Xodimlar maosh va soliq nazorati"]
    },
    "business": {
        "code": "business",
        "name": "Business",
        "price_usd": 2999,
        "max_records": 500000,
        "badge": "Corporate",
        "features": ["500,000 tagacha operatsiya", "To'liq REST API integratsiya", "Ko'p bo'limli moliyaviy konsolidatsiya"]
    },
    "business_ultra": {
        "code": "business_ultra",
        "name": "Business Ultra",
        "price_usd": 4999,
        "max_records": 2000000,
        "badge": "Enterprise",
        "features": ["2,000,000 tagacha operatsiya", "1C / ERP to'g'ridan-to'g'ri eksport", "Shaxsiy AI audit qoidalari va 99.9% SLA"]
    },
    "business_max": {
        "code": "business_max",
        "name": "Business Max",
        "price_usd": 9999,
        "max_records": 999999999,
        "badge": "VIP Institutional",
        "features": ["Cheksiz operatsiyalar (Unlimited)", "White-Label brending huquqi", "Alohida izolyatsiyalangan server va 24/7 muhandis"]
    }
}


# --- SQLITE MA'LUMOTLAR BAZASI ---
def get_db():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                api_key TEXT UNIQUE NOT NULL,
                organization_name TEXT NOT NULL,
                email TEXT NOT NULL,
                industry TEXT NOT NULL,
                plan_code TEXT NOT NULL DEFAULT 'free',
                created_at TEXT NOT NULL
            )
        """)
        # Eski bazada plan_code ustuni bo'lmasa qo'shish
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(tenants)").fetchall()]
        if "plan_code" not in cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN plan_code TEXT NOT NULL DEFAULT 'free'")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS records (
                id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                record_type TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                gross_amount REAL NOT NULL,
                cost_amount REAL NOT NULL,
                tax_rate REAL NOT NULL,
                tax_amount REAL NOT NULL,
                net_impact REAL NOT NULL,
                audit_hash TEXT NOT NULL,
                PRIMARY KEY (tenant_id, id)
            )
        """)
        conn.commit()
    finally:
        conn.close()


init_db()


# --- PYDANTIC MODELLAR ---
class RegisterRequest(BaseModel):
    organization_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=120)
    industry: str = "E-Commerce / B2B"
    plan_code: str = "free"

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        v = v.strip()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
            raise ValueError("Email manzil noto'g'ri formatda kiritilgan.")
        return v


class UpgradePlanRequest(BaseModel):
    plan_code: str
    payment_reference: Optional[str] = "INV-AUTO"


class FinancialRecordRequest(BaseModel):
    record_type: str = Field(..., description="revenue | expense | payroll | tax")
    title: str = Field(..., min_length=1, max_length=200)
    gross_amount: float = Field(..., gt=0)
    tax_rate: float = Field(0.12, ge=0, le=1)
    cost_amount: float = Field(0.0, ge=0)
    category: str = "Asosiy Faoliyat"


class PayrollEmployee(BaseModel):
    name: str
    gross_salary: float = Field(..., ge=0)


class PayrollCalcRequest(BaseModel):
    employees: List[PayrollEmployee]
    income_tax_rate: float = Field(0.12, ge=0, le=1)


# --- AUTH & TENANT YUKLASH ---
def get_current_tenant(x_api_key: Optional[str] = Header(None)) -> Dict[str, Any]:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="API kalit kiritilmagan. Avval ro'yxatdan o'ting.")

    conn = get_db()
    try:
        tenant_row = conn.execute(
            "SELECT * FROM tenants WHERE api_key = ?", (x_api_key,)
        ).fetchone()
        if not tenant_row:
            raise HTTPException(status_code=401, detail="Yaroqsiz API kalit. Qaytadan ro'yxatdan o'ting.")

        records_rows = conn.execute(
            "SELECT * FROM records WHERE tenant_id = ? ORDER BY rowid ASC",
            (tenant_row["tenant_id"],)
        ).fetchall()

        plan_code = tenant_row["plan_code"] if tenant_row["plan_code"] in SUBSCRIPTION_PLANS else "free"
        plan_info = SUBSCRIPTION_PLANS[plan_code]

        return {
            "tenant_id": tenant_row["tenant_id"],
            "api_key": tenant_row["api_key"],
            "organization_name": tenant_row["organization_name"],
            "email": tenant_row["email"],
            "industry": tenant_row["industry"],
            "plan": plan_info,
            "created_at": tenant_row["created_at"],
            "records": [dict(r) for r in records_rows]
        }
    finally:
        conn.close()


def check_plan_quota(tenant: Dict[str, Any], incoming_count: int = 1):
    current_count = len(tenant["records"])
    limit = tenant["plan"]["max_records"]
    if current_count + incoming_count > limit:
        raise HTTPException(
            status_code=402,
            detail=f"Joriy '{tenant['plan']['name']}' tarifi limiti ({limit} ta yozuv) to'ldi. Davom etish uchun Ultra ($299) yoki yuqoriroq tarifga o'ting."
        )


# --- AI MOLIYAVIY TAHLIL VA XATOLARNI ANIQLASH DVIGATELI ---
def analyze_company_health(tenant: Dict[str, Any]) -> Dict[str, Any]:
    records = tenant["records"]
    total_revenue = sum(r["gross_amount"] for r in records if r["record_type"] == "revenue")
    total_expense = sum(r["gross_amount"] for r in records if r["record_type"] in ["expense", "payroll", "tax"])
    total_cogs = sum(r["cost_amount"] for r in records if r["record_type"] == "revenue")
    total_tax = sum(r["tax_amount"] for r in records)
    net_profit = total_revenue - total_expense - total_cogs - total_tax

    profit_margin = round((net_profit / total_revenue) * 100, 2) if total_revenue > 0 else 0.0
    expense_ratio = round(((total_expense + total_cogs) / total_revenue) * 100, 2) if total_revenue > 0 else 0.0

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

    errors_detected = []
    weaknesses = []
    recommendations = []

    if total_revenue > 0 and net_profit < 0:
        errors_detected.append({
            "severity": "KRITIK XATO",
            "location": "Umumiy Balans (P&L)",
            "issue": f"Xarajatlar va soliqlar daromaddan ${abs(net_profit):,.2f} ga oshib ketgan. Kompaniya zarar bilan ishlamoqda.",
            "fix": "Zararli xarajatlarni kamaytiring yoki mahsulot narxini kamida 15% ga qayta ko'rib chiqing."
        })

    for r in records:
        if r["record_type"] == "revenue" and r["cost_amount"] >= r["gross_amount"] * 0.75:
            errors_detected.append({
                "severity": "XATO / MARJA PAST",
                "location": f"Operatsiya #{r['id']} ({r['title']})",
                "issue": f"Tannarx (${r['cost_amount']:,.2f}) tushumning 75% idan oshib ketgan. Sof marja deyarli yo'q.",
                "fix": "Yetkazib beruvchi xarajatlarini pasaytiring yoki sotuv narxini oshiring."
            })
        if r["record_type"] == "revenue" and r["tax_rate"] == 0:
            weaknesses.append({
                "area": f"Soliq Zaxirasi (#{r['id']})",
                "detail": f"'{r['title']}' operatsiyasida soliq 0% belgilangan. Agar eksport bo'lmasa, soliq jarimasi xavfi bor."
            })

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


def _parse_float(val: Any, default: float = 0.0) -> float:
    if val is None:
        return default
    if isinstance(val, (int, float)):
        return float(val)
    cleaned = re.sub(r"[^\d.\-]", "", str(val).replace(",", "."))
    try:
        return float(cleaned) if cleaned else default
    except ValueError:
        return default


def _normalize_record_type(raw_type: str, amount: float) -> str:
    t = str(raw_type or "").strip().lower()
    if any(k in t for k in ["rev", "income", "sale", "tushum", "daromad", "savdo", "kirim"]):
        return "revenue"
    if any(k in t for k in ["pay", "salary", "maosh", "ish haqi", "oylik"]):
        return "payroll"
    if any(k in t for k in ["tax", "soliq", "qqs"]):
        return "tax"
    if any(k in t for k in ["exp", "cost", "xarajat", "chiqim", "rasxod"]):
        return "expense"
    return "revenue" if amount >= 0 else "expense"


def _find_col(headers: List[str], candidates: List[str]) -> Optional[int]:
    for idx, h in enumerate(headers):
        h_clean = h.strip().lower()
        for c in candidates:
            if c in h_clean:
                return idx
    return None


# --- ENDPOINTLAR ---
@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def serve_frontend():
    if INDEX_HTML_PATH.exists():
        return HTMLResponse(content=INDEX_HTML_PATH.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>Foxpay Enterprise OS API Ishlamoqda</h1>", status_code=200)


@app.api_route("/api/v1/health", methods=["GET", "HEAD"])
async def health_check():
    return {"status": "ONLINE", "engine": "Foxpay Enterprise Analytics OS v4.0"}


@app.get("/api/v1/plans")
async def list_subscription_plans():
    return {"plans": list(SUBSCRIPTION_PLANS.values())}


@app.post("/api/v1/register")
async def register_company(req: RegisterRequest):
    tenant_id = f"CMP-{uuid.uuid4().hex[:8].upper()}"
    api_key = f"fp_live_{secrets.token_hex(16)}"
    created_at = datetime.now(timezone.utc).isoformat()
    plan_code = req.plan_code if req.plan_code in SUBSCRIPTION_PLANS else "free"

    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO tenants (tenant_id, api_key, organization_name, email, industry, plan_code, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (tenant_id, api_key, req.organization_name.strip(), req.email, req.industry, plan_code, created_at)
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "REGISTERED",
        "tenant_id": tenant_id,
        "organization_name": req.organization_name.strip(),
        "api_key": api_key,
        "plan": SUBSCRIPTION_PLANS[plan_code],
        "message": "Kompaniya avtonom tahlil tizimiga ulandi."
    }


@app.post("/api/v1/plans/upgrade")
async def upgrade_company_plan(req: UpgradePlanRequest, tenant=Depends(get_current_tenant)):
    if req.plan_code not in SUBSCRIPTION_PLANS:
        raise HTTPException(status_code=400, detail="Noto'g'ri tarif kodi tanlandi.")

    new_plan = SUBSCRIPTION_PLANS[req.plan_code]
    conn = get_db()
    try:
        conn.execute(
            "UPDATE tenants SET plan_code = ? WHERE tenant_id = ?",
            (req.plan_code, tenant["tenant_id"])
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "PLAN_ACTIVATED",
        "organization": tenant["organization_name"],
        "plan": new_plan,
        "invoice_id": f"INV-{uuid.uuid4().hex[:8].upper()}",
        "message": f"{new_plan['name']} (${new_plan['price_usd']:,}/oy) tarifi muvaffaqiyatli faollashtirildi!"
    }


@app.post("/api/v1/records/add")
async def add_financial_record(req: FinancialRecordRequest, tenant=Depends(get_current_tenant)):
    check_plan_quota(tenant, 1)

    rec_id = f"REC-{len(tenant['records']) + 1:04d}"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    tax_amount = round(req.gross_amount * req.tax_rate, 2)
    net_impact = (
        round(req.gross_amount - req.cost_amount - tax_amount, 2)
        if req.record_type == "revenue"
        else round(-req.gross_amount, 2)
    )

    raw_str = f"{rec_id}:{req.title}:{req.gross_amount}:{datetime.now(timezone.utc).isoformat()}"
    audit_hash = hashlib.sha256(raw_str.encode()).hexdigest()

    record = {
        "id": rec_id,
        "tenant_id": tenant["tenant_id"],
        "timestamp": timestamp,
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

    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO records (id, tenant_id, timestamp, record_type, category, title, gross_amount, cost_amount, tax_rate, tax_amount, net_impact, audit_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"], record["tenant_id"], record["timestamp"], record["record_type"],
                record["category"], record["title"], record["gross_amount"], record["cost_amount"],
                record["tax_rate"], record["tax_amount"], record["net_impact"], record["audit_hash"]
            )
        )
        conn.commit()
    finally:
        conn.close()

    tenant["records"].append(record)
    return {
        "status": "RECORDED",
        "record": record,
        "dashboard": analyze_company_health(tenant)
    }


@app.post("/api/v1/files/upload-analyze")
async def upload_and_analyze_file(file: UploadFile = File(...), tenant=Depends(get_current_tenant)):
    filename = (file.filename or "").lower()
    raw_bytes = await file.read()

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Yuklangan fayl bo'sh.")

    rows: List[List[Any]] = []
    if filename.endswith(".csv"):
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw_bytes.decode("latin-1")
        sample = text[:2048]
        delimiter = ";" if sample.count(";") > sample.count(",") else ","
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        rows = [r for r in reader if any(cell.strip() for cell in r)]
    elif filename.endswith(".xlsx") or filename.endswith(".xlsm"):
        if not HAS_OPENPYXL:
            raise HTTPException(status_code=500, detail="Serverda openpyxl o'rnatilmagan.")
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=True)
        ws = wb.active
        for r in ws.iter_rows(values_only=True):
            if any(cell is not None and str(cell).strip() != "" for cell in r):
                rows.append(list(r))
    else:
        raise HTTPException(status_code=400, detail="Faqat .CSV yoki .XLSX fayllarni yuklash mumkin.")

    if len(rows) < 2:
        raise HTTPException(status_code=400, detail="Jadvalda kamida 1 ta sarlavha va 1 ta ma'lumot qatori bo'lishi kerak.")

    check_plan_quota(tenant, len(rows) - 1)

    headers = [str(h or "") for h in rows[0]]
    idx_type = _find_col(headers, ["turi", "type", "operatsiya", "yo'nalish", "yonalish"])
    idx_title = _find_col(headers, ["tavsif", "nomi", "title", "description", "mahsulot", "item", "izoh"])
    idx_cat = _find_col(headers, ["kategoriya", "category", "bo'lim", "bolim", "dept"])
    idx_amount = _find_col(headers, ["summa", "amount", "tushum", "gross", "total", "miqdor", "narx"])
    idx_cost = _find_col(headers, ["tannarx", "cost", "cogs", "xarajat"])
    idx_tax = _find_col(headers, ["soliq", "tax", "qqs", "vat"])

    if idx_amount is None:
        idx_amount = 2 if len(headers) > 2 else len(headers) - 1
    if idx_title is None:
        idx_title = 1 if len(headers) > 1 else 0

    conn = get_db()
    imported_count = 0
    base_num = len(tenant["records"])

    try:
        for i, row in enumerate(rows[1:], start=1):
            raw_amt = _parse_float(row[idx_amount] if idx_amount < len(row) else 0)
            if raw_amt == 0:
                continue

            raw_type_val = str(row[idx_type]) if (idx_type is not None and idx_type < len(row)) else ""
            rec_type = _normalize_record_type(raw_type_val, raw_amt)
            gross_amount = abs(raw_amt)

            title = str(row[idx_title]).strip() if (idx_title is not None and idx_title < len(row) and row[idx_title]) else f"Jadval qatori #{i}"
            category = str(row[idx_cat]).strip() if (idx_cat is not None and idx_cat < len(row) and row[idx_cat]) else "Excel/CSV Import"
            cost_amount = abs(_parse_float(row[idx_cost])) if (idx_cost is not None and idx_cost < len(row) and rec_type == "revenue") else 0.0

            tax_rate = 0.12 if rec_type == "revenue" else 0.0
            if idx_tax is not None and idx_tax < len(row) and row[idx_tax] is not None:
                tax_val = abs(_parse_float(row[idx_tax]))
                if 0 < tax_val <= 1:
                    tax_rate = tax_val
                elif 1 < tax_val <= 100 and tax_val < gross_amount * 0.5:
                    tax_rate = round(tax_val / 100.0, 4)
                elif tax_val == 0:
                    tax_rate = 0.0

            tax_amount = round(gross_amount * tax_rate, 2)
            net_impact = (
                round(gross_amount - cost_amount - tax_amount, 2)
                if rec_type == "revenue"
                else round(-gross_amount, 2)
            )

            rec_id = f"IMP-{base_num + imported_count + 1:04d}"
            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            audit_hash = hashlib.sha256(f"{rec_id}:{title}:{gross_amount}:{timestamp}".encode()).hexdigest()

            record = {
                "id": rec_id,
                "tenant_id": tenant["tenant_id"],
                "timestamp": timestamp,
                "record_type": rec_type,
                "category": category,
                "title": title,
                "gross_amount": round(gross_amount, 2),
                "cost_amount": round(cost_amount, 2),
                "tax_rate": tax_rate,
                "tax_amount": tax_amount,
                "net_impact": net_impact,
                "audit_hash": audit_hash
            }

            conn.execute(
                """
                INSERT INTO records (id, tenant_id, timestamp, record_type, category, title, gross_amount, cost_amount, tax_rate, tax_amount, net_impact, audit_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"], record["tenant_id"], record["timestamp"], record["record_type"],
                    record["category"], record["title"], record["gross_amount"], record["cost_amount"],
                    record["tax_rate"], record["tax_amount"], record["net_impact"], record["audit_hash"]
                )
            )
            tenant["records"].append(record)
            imported_count += 1

        conn.commit()
    finally:
        conn.close()

    return {
        "status": "IMPORTED_AND_ANALYZED",
        "imported_rows": imported_count,
        "filename": file.filename,
        "dashboard": analyze_company_health(tenant)
    }


@app.get("/api/v1/files/sample-template")
async def download_sample_csv_template():
    sample_csv = (
        "Turi,Kategoriya,Tavsif,Summa,Tannarx,Soliq_Foiz\n"
        "revenue,Asosiy Savdo,Korporativ mijoz shartnomasi #01,25000,8000,12\n"
        "revenue,E-Commerce,Onlayn do'kon haftalik savdosi,14000,11500,12\n"
        "revenue,Eksport,Xalqaro dasturiy xizmat eksporti,18000,2000,0\n"
        "expense,Marketing,Reklama va mijoz jalb qilish xarajati,4200,0,0\n"
        "expense,Ofis va Server,Bulutli serverlar va ofis ijarasi,2800,0,0\n"
    )
    return Response(
        content=sample_csv,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=Foxpay_Namuna_Jadval.csv"}
    )


@app.post("/api/v1/payroll/calculate")
async def calculate_payroll(req: PayrollCalcRequest, tenant=Depends(get_current_tenant)):
    check_plan_quota(tenant, 1)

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

    rec_id = f"PAY-{len(tenant['records']) + 1:04d}"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    audit_hash = hashlib.sha256(f"{rec_id}:{timestamp}".encode()).hexdigest()

    record = {
        "id": rec_id,
        "tenant_id": tenant["tenant_id"],
        "timestamp": timestamp,
        "record_type": "payroll",
        "category": "Ish Haqi Fondi",
        "title": f"Oylik maosh hisob-kitobi ({len(req.employees)} xodim)",
        "gross_amount": round(total_gross, 2),
        "cost_amount": 0.0,
        "tax_rate": req.income_tax_rate,
        "tax_amount": round(total_tax, 2),
        "net_impact": round(-total_gross, 2),
        "audit_hash": audit_hash
    }

    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO records (id, tenant_id, timestamp, record_type, category, title, gross_amount, cost_amount, tax_rate, tax_amount, net_impact, audit_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"], record["tenant_id"], record["timestamp"], record["record_type"],
                record["category"], record["title"], record["gross_amount"], record["cost_amount"],
                record["tax_rate"], record["tax_amount"], record["net_impact"], record["audit_hash"]
            )
        )
        conn.commit()
    finally:
        conn.close()

    tenant["records"].append(record)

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
        "plan": tenant["plan"],
        "analytics": analyze_company_health(tenant),
        "records": list(reversed(tenant["records"]))
    }


@app.get("/api/v1/files/generate/{file_type}")
async def generate_report_file(file_type: str, tenant=Depends(get_current_tenant)):
    analytics = analyze_company_health(tenant)
    org = tenant["organization_name"]
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if file_type == "pnl_csv":
        lines = ["ID,Sana,Turi,Kategoriya,Tavsif,Umumiy_Summa_USD,Tannarx_USD,Soliq_USD,Sof_Tasir_USD,Audit_SHA256"]
        for r in tenant["records"]:
            safe_title = str(r["title"]).replace('"', '""')
            lines.append(
                f"{r['id']},{r['timestamp']},{r['record_type']},{r['category']},\"{safe_title}\",{r['gross_amount']},{r['cost_amount']},{r['tax_amount']},{r['net_impact']},{r['audit_hash']}"
            )
        return Response(
            content="\n".join(lines),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=Foxpay_PnL_Hisobot_{tenant['tenant_id']}.csv"}
        )

    elif file_type == "audit_txt":
        k = analytics["kpis"]
        report_lines = [
            "====================================================================",
            "FOXPAY ENTERPRISE AI AUDIT & KOMPANIYA O'SISH HISOBOTI",
            f"Tashkilot: {org} ({tenant['tenant_id']}) | Tarif: {tenant['plan']['name']}",
            f"Sana: {now_str}",
            "====================================================================",
            "",
            "1. ASOSIY MOLIYAVIY KO'RSATKICHLAR (KPI):",
            f"   - Umumiy Tushum (Revenue):      ${k['total_revenue']:,.2f}",
            f"   - Umumiy Xarajat va Tannarx:    ${k['total_expense']:,.2f}",
            f"   - Soliq Zaxirasi:               ${k['total_tax_reserved']:,.2f}",
            f"   - Sof Foyda (Net Profit):       ${k['net_profit']:,.2f}",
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
            "plan": tenant["plan"]["name"],
            "generated_at": now_str,
            "summary": analytics["kpis"],
            "records_count": len(tenant["records"])
        }
        return Response(
            content=json.dumps(payload, indent=2, ensure_ascii=False),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=Foxpay_Soliq_Deklaratsiya_{tenant['tenant_id']}.json"}
        )

    raise HTTPException(status_code=400, detail="Noto'g'ri fayl turi tanlandi.")


@app.delete("/api/v1/privacy/purge")
async def purge_data(tenant=Depends(get_current_tenant)):
    conn = get_db()
    try:
        conn.execute("DELETE FROM records WHERE tenant_id = ?", (tenant["tenant_id"],))
        conn.commit()
    finally:
        conn.close()
    return {"status": "PURGED", "message": "Barcha moliyaviy yozuvlar tozalandi."}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
