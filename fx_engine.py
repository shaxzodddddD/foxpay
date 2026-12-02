from datetime import datetime, timezone

BASE_RATES_USD = {
    "USD": 1.0,
    "USDT": 1.0,
    "USDC": 1.0,
    "EUR": 0.92,
    "GBP": 0.78,
    "UZS": 12850.0,
    "AED": 3.67
}

def convert_currency(amount: float, from_curr: str, to_curr: str, spread: float = 0.001) -> dict:
    f_curr = from_curr.upper()
    t_curr = to_curr.upper()

    if f_curr not in BASE_RATES_USD or t_curr not in BASE_RATES_USD:
        return {"error": "Qo'llab-quvvatlanmaydigan valyuta kodi"}

    usd_value = amount / BASE_RATES_USD[f_curr]
    raw_converted = usd_value * BASE_RATES_USD[t_curr]
    fx_fee = round(raw_converted * spread, 4)
    final_amount = round(raw_converted - fx_fee, 4)

    return {
        "from_currency": f_curr,
        "to_currency": t_curr,
        "input_amount": amount,
        "effective_rate": round(BASE_RATES_USD[t_curr] / BASE_RATES_USD[f_curr], 6),
        "fx_spread_fee": fx_fee,
        "converted_amount": final_amount,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
