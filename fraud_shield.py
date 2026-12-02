def evaluate_transaction_risk(amount: float, currency: str, mode: str, country_code: str = "UZ") -> dict:
    risk_score = 5
    flags = []

    if amount > 100000:
        risk_score += 35
        flags.append("HIGH_VALUE_THRESHOLD")
    if country_code.upper() in {"KP", "IR", "SY"}:
        risk_score += 80
        flags.append("SANCTIONED_JURISDICTION")
    if mode == "bank_clearing" and amount > 500000:
        risk_score += 20
        flags.append("ENHANCED_DUE_DILIGENCE_REQUIRED")

    decision = "APPROVED" if risk_score < 50 else ("REVIEW" if risk_score < 80 else "BLOCKED")
    return {
        "risk_score": min(risk_score, 100),
        "decision": decision,
        "flags": flags,
        "aml_engine": "Foxpay Neural Shield v2"
    }
