import time
from collections import defaultdict
from fastapi import HTTPException

REQUEST_TIMESTAMPS = defaultdict(list)

def enforce_rate_limit(tenant_id: str, max_requests: int = 120, window_seconds: int = 60):
    now = time.time()
    window_start = now - window_seconds
    recent = [ts for ts in REQUEST_TIMESTAMPS[tenant_id] if ts > window_start]
    
    if len(recent) >= max_requests:
        raise HTTPException(
            status_code=429,
            detail="So'rovlar limiti oshib ketdi. Birozdan so'ng qayta urinib ko'ring."
        )
    recent.append(now)
    REQUEST_TIMESTAMPS[tenant_id] = recent
