import os
from datetime import datetime, timezone
from sqlalchemy import create_engine, Column, String, Float, Boolean, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./foxpay.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class TenantModel(Base):
    __tablename__ = "tenants"
    tenant_id = Column(String, primary_key=True, index=True)
    organization_name = Column(String, nullable=False)
    email = Column(String, nullable=False)
    entity_type = Column(String, default="company")  # company | bank
    api_key_hash = Column(String, unique=True, index=True, nullable=False)
    enclave_secret = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class LedgerModel(Base):
    __tablename__ = "ledger_entries"
    tx_id = Column(String, primary_key=True, index=True)
    tenant_id = Column(String, index=True, nullable=False)
    mode = Column(String, nullable=False)
    currency = Column(String, default="USD")
    gross_amount = Column(Float, nullable=False)
    platform_fee = Column(Float, nullable=False)
    tax_reserve = Column(Float, nullable=False)
    net_credit = Column(Float, nullable=False)
    encrypted_note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class AuditLogModel(Base):
    __tablename__ = "audit_logs"
    log_id = Column(String, primary_key=True, index=True)
    tenant_id = Column(String, index=True, nullable=False)
    action = Column(String, nullable=False)
    payload_sha256 = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

def init_db():
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
