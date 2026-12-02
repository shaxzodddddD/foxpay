import os
import uuid
from typing import Dict, Any, Optional
from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
import uvicorn

from database import init_db, get_db, TenantModel, LedgerModel
from security import generate_api_credentials, verify_tenant_api_key, hash_payload
from accounting import process_double_entry_transaction
from bank_gateway import TEN_BANK_MODULES, execute_isolated_bank_module
from ai_copilot import analyze_company_health

app = FastAPI(title="Foxpay Autonomous OS & Open Banking API", version="2.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def on_startup():
    init_db()

class RegisterSchema(BaseModel):
    organization_name: str = Field(..., min_length=2)
    email: str
    entity_type: str = Field(default="company", pattern="^(company|bank)$")
    privacy_consent: bool = True

class CalcSchema(BaseModel):
    amount: float = Field(..., gt=0)
    currency: str = "USD"
    mode: str = Field(default="ecommerce", pattern="^(ecommerce|bankless_internal|bank_clearing)$")
    tax_rate: float = Field(default=0.12, ge=0, le=0.5)
    description: Optional[str] = "Avtomatik operatsiya"

class BankExecSchema(BaseModel):
    module_id: str = Field(..., pattern="^(0[1-9]|10)$")
    user_consent_token: str
    payload: Dict[str, Any]

@app.get("/", response_class=HTMLResponse)
async def home():
    if os.path.exists("index.html"):
        with open("index.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>Foxpay Backend Active</h1>")

@app.post("/api/v1/register")
def register(req: RegisterSchema, db: Session = Depends(get_db)):
    if not req.privacy_consent:
        raise HTTPException(status_code=400, detail="Maxfiylik roziligi majburiy")
    raw_key, key_hash, secret = generate_api_credentials()
    tid = f"{req.entity_type.upper()}_{uuid.uuid4().hex[:8].upper()}"

    tenant = TenantModel(
        tenant_id=tid,
        organization_name=req.organization_name,
        email=req.email,
        entity_type=req.entity_type,
        api_key_hash=key_hash,
        enclave_secret=secret
    )
    db.add(tenant)
    db.commit()
    return {
        "status": "registered",
        "tenant_id": tid,
        "entity_type": req.entity_type,
        "api_key": raw_key,
        "privacy": "Zero-Knowledge izolyatsiya faollashtirildi"
    }

@app.post("/api/v1/accounting/calculate")
def calculate(
    req: CalcSchema,
    tenant: TenantModel = Depends(verify_tenant_api_key),
    db: Session = Depends(get_db)
):
    return process_double_entry_transaction(
        db, tenant, req.amount, req.currency, req.mode, req.tax_rate, req.description
    )

@app.get("/api/v1/copilot/report")
def copilot_report(
    tenant: TenantModel = Depends(verify_tenant_api_key),
    db: Session = Depends(get_db)
):
    return analyze_company_health(db, tenant)

@app.get("/api/v1/bank/modules")
def bank_modules():
    return {"modules": TEN_BANK_MODULES}

@app.post("/api/v1/bank/execute")
def bank_execute(
    req: BankExecSchema,
    tenant: TenantModel = Depends(verify_tenant_api_key),
    db: Session = Depends(get_db)
):
    return execute_isolated_bank_module(db, tenant, req.module_id, req.user_consent_token, req.payload)

@app.delete("/api/v1/privacy/purge")
def purge_data(
    tenant: TenantModel = Depends(verify_tenant_api_key),
    db: Session = Depends(get_db)
):
    db.query(LedgerModel).filter(LedgerModel.tenant_id == tenant.tenant_id).delete()
    db.delete(tenant)
    db.commit()
    return {"status": "purged", "message": "Barcha ma'lumotlar egasining talabi bilan butunlay o'chirildi."}

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
    import os
import uuid
from typing import Dict, Any, Optional, List
from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
import uvicorn

from database import init_db, get_db, TenantModel, LedgerModel
from security import generate_api_credentials, verify_tenant_api_key
from accounting import process_double_entry_transaction
from bank_gateway import TEN_BANK_MODULES, execute_isolated_bank_module
from ai_copilot import analyze_company_health

from invoicing import create_smart_invoice, mark_invoice_paid
from payroll import calculate_batch_payroll
from webhooks import register_webhook_url, build_signed_webhook_payload
from fx_engine import convert_currency
from escrow import create_escrow_contract, release_escrow_funds
from fraud_shield import evaluate_transaction_risk
from sub_accounts import create_sub_account, list_tenant_sub_accounts
from tax_reporter import generate_tax_declaration
from support_desk import submit_support_ticket
from rate_limiter import enforce_rate_limit

app = FastAPI(title="Foxpay Enterprise Autonomous OS", version="3.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def on_startup():
    init_db()

# --- SCHEMAS ---
class RegisterSchema(BaseModel):
    organization_name: str = Field(..., min_length=2)
    email: str
    entity_type: str = Field(default="company", pattern="^(company|bank)$")
    privacy_consent: bool = True

class CalcSchema(BaseModel):
    amount: float = Field(..., gt=0)
    currency: str = "USD"
    mode: str = Field(default="ecommerce", pattern="^(ecommerce|bankless_internal|bank_clearing)$")
    tax_rate: float = Field(default=0.12, ge=0, le=0.5)
    description: Optional[str] = "Avtomatik operatsiya"

class BankExecSchema(BaseModel):
    module_id: str = Field(..., pattern="^(0[1-9]|10)$")
    user_consent_token: str
    payload: Dict[str, Any]

class InvoiceSchema(BaseModel):
    client_name: str
    client_email: str
    amount: float = Field(..., gt=0)
    currency: str = "USD"
    due_days: int = 7

class PayrollSchema(BaseModel):
    employees: List[Dict[str, Any]]
    income_tax_rate: float = 0.12

class EscrowSchema(BaseModel):
    buyer_id: str
    seller_id: str
    amount: float = Field(..., gt=0)
    currency: str = "USD"
    milestone_desc: str

class SupportSchema(BaseModel):
    subject: str
    message: str

# --- ENDPOINTS ---
@app.get("/", response_class=HTMLResponse)
async def home():
    if os.path.exists("index.html"):
        with open("index.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>Foxpay Enterprise Backend v3.0 Active</h1>")

@app.post("/api/v1/register")
def register(req: RegisterSchema, db: Session = Depends(get_db)):
    if not req.privacy_consent:
        raise HTTPException(status_code=400, detail="Maxfiylik roziligi majburiy")
    raw_key, key_hash, secret = generate_api_credentials()
    tid = f"{req.entity_type.upper()}_{uuid.uuid4().hex[:8].upper()}"

    tenant = TenantModel(
        tenant_id=tid,
        organization_name=req.organization_name,
        email=req.email,
        entity_type=req.entity_type,
        api_key_hash=key_hash,
        enclave_secret=secret
    )
    db.add(tenant)
    db.commit()
    return {"status": "registered", "tenant_id": tid, "entity_type": req.entity_type, "api_key": raw_key}

@app.post("/api/v1/accounting/calculate")
def calculate(req: CalcSchema, tenant: TenantModel = Depends(verify_tenant_api_key), db: Session = Depends(get_db)):
    enforce_rate_limit(tenant.tenant_id)
    risk = evaluate_transaction_risk(req.amount, req.currency, req.mode)
    if risk["decision"] == "BLOCKED":
        raise HTTPException(status_code=403, detail={"reason": "AML_BLOCKED", "risk": risk})

    tx_result = process_double_entry_transaction(
        db, tenant, req.amount, req.currency, req.mode, req.tax_rate, req.description
    )
    webhook_preview = build_signed_webhook_payload(tenant.tenant_id, tenant.enclave_secret, "ledger.settled", tx_result)
    return {"transaction": tx_result, "aml_check": risk, "webhook_dispatch": webhook_preview}

@app.post("/api/v1/invoices/create")
def create_inv(req: InvoiceSchema, tenant: TenantModel = Depends(verify_tenant_api_key)):
    enforce_rate_limit(tenant.tenant_id)
    return create_smart_invoice(tenant.tenant_id, req.client_name, req.client_email, req.amount, req.currency, req.due_days)

@app.post("/api/v1/payroll/run")
def run_payroll(req: PayrollSchema, tenant: TenantModel = Depends(verify_tenant_api_key)):
    enforce_rate_limit(tenant.tenant_id)
    return calculate_batch_payroll(tenant.tenant_id, req.employees, req.income_tax_rate)

@app.get("/api/v1/fx/convert")
def fx_convert(amount: float, from_curr: str, to_curr: str):
    return convert_currency(amount, from_curr, to_curr)

@app.post("/api/v1/escrow/create")
def escrow_create(req: EscrowSchema, tenant: TenantModel = Depends(verify_tenant_api_key)):
    return create_escrow_contract(tenant.tenant_id, req.buyer_id, req.seller_id, req.amount, req.currency, req.milestone_desc)

@app.post("/api/v1/escrow/{escrow_id}/release")
def escrow_release(escrow_id: str, tenant: TenantModel = Depends(verify_tenant_api_key)):
    return release_escrow_funds(escrow_id, tenant.tenant_id)

@app.post("/api/v1/sub-accounts/create")
def sub_acc_create(branch_name: str, monthly_limit: float, tenant: TenantModel = Depends(verify_tenant_api_key)):
    return create_sub_account(tenant.tenant_id, branch_name, monthly_limit)

@app.get("/api/v1/sub-accounts")
def sub_acc_list(tenant: TenantModel = Depends(verify_tenant_api_key)):
    return {"sub_accounts": list_tenant_sub_accounts(tenant.tenant_id)}

@app.get("/api/v1/tax/declaration")
def tax_decl(tenant: TenantModel = Depends(verify_tenant_api_key), db: Session = Depends(get_db)):
    return generate_tax_declaration(db, tenant.tenant_id, tenant.organization_name)

@app.get("/api/v1/copilot/report")
def copilot_report(tenant: TenantModel = Depends(verify_tenant_api_key), db: Session = Depends(get_db)):
    return analyze_company_health(db, tenant)

@app.post("/api/v1/support/ticket")
def support_ticket(req: SupportSchema, tenant: TenantModel = Depends(verify_tenant_api_key)):
    return submit_support_ticket(tenant.tenant_id, req.subject, req.message)

@app.get("/api/v1/bank/modules")
def bank_modules():
    return {"modules": TEN_BANK_MODULES}

@app.post("/api/v1/bank/execute")
def bank_execute(req: BankExecSchema, tenant: TenantModel = Depends(verify_tenant_api_key), db: Session = Depends(get_db)):
    enforce_rate_limit(tenant.tenant_id)
    return execute_isolated_bank_module(db, tenant, req.module_id, req.user_consent_token, req.payload)

@app.delete("/api/v1/privacy/purge")
def purge_data(tenant: TenantModel = Depends(verify_tenant_api_key), db: Session = Depends(get_db)):
    db.query(LedgerModel).filter(LedgerModel.tenant_id == tenant.tenant_id).delete()
    db.delete(tenant)
    db.commit()
    return {"status": "purged", "message": "Barcha ma'lumotlar egasining talabi bilan butunlay o'chirildi."}

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
