import hashlib
import hmac
import secrets
import base64
from fastapi import Header, HTTPException, Depends
from sqlalchemy.orm import Session
from database import get_db, TenantModel

def generate_api_credentials():
    raw_api_key = f"fxp_live_{secrets.token_urlsafe(32)}"
    api_key_hash = hashlib.sha256(raw_api_key.encode()).hexdigest()
    enclave_secret = secrets.token_hex(32)
    return raw_api_key, api_key_hash, enclave_secret

def hash_payload(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

def encrypt_enclave_note(plain_text: str, enclave_secret: str) -> str:
    if not plain_text:
        return ""
    key_bytes = bytes.fromhex(enclave_secret)
    text_bytes = plain_text.encode("utf-8")
    encrypted = bytes([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(text_bytes)])
    return base64.urlsafe_b64encode(encrypted).decode("utf-8")

def verify_tenant_api_key(
    x_api_key: str = Header(..., description="Shaxsiy maxfiy API kalit"),
    db: Session = Depends(get_db)
) -> TenantModel:
    incoming_hash = hashlib.sha256(x_api_key.encode()).hexdigest()
    tenant = db.query(TenantModel).filter(
        TenantModel.api_key_hash == incoming_hash,
        TenantModel.is_active == True
    ).first()
    if not tenant:
        raise HTTPException(status_code=403, detail="API kalit yaroqsiz yoki egasi tomonidan bekor qilingan")
    return tenant
