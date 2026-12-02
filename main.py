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
