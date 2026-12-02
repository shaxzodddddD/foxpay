import uuid
from typing import Dict, Any

SUB_ACCOUNTS: Dict[str, Dict[str, Any]] = {}

def create_sub_account(tenant_id: str, branch_name: str, monthly_limit: float) -> dict:
    sub_id = f"SUB_{uuid.uuid4().hex[:8].upper()}"
    account = {
        "sub_account_id": sub_id,
        "parent_tenant_id": tenant_id,
        "branch_name": branch_name,
        "balance": 0.0,
        "monthly_spend_limit": round(monthly_limit, 2),
        "status": "ACTIVE"
    }
    SUB_ACCOUNTS[sub_id] = account
    return account

def list_tenant_sub_accounts(tenant_id: str) -> list:
    return [acc for acc in SUB_ACCOUNTS.values() if acc["parent_tenant_id"] == tenant_id]
