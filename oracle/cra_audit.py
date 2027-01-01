# oracle/cra_audit.py – Containment Reflexion Audit (CRA) checks
# Read-only: auditing a payload never signs, sends, or seizes. External
# risk forwarding goes through the CRA-Lang privacy gate (allowlist,
# bound metadata only, never-raw, hash-only provenance) and fails closed
# when unconfigured. No import-time network or chain access.

import os
import time

try:
    from .ghost_core import GhostError, privacy_gate, validate_intent_payload
except ImportError:  # direct script / test path
    from ghost_core import GhostError, privacy_gate, validate_intent_payload

CRA_CONFIG = {
    "allowed_countries": {"US", "CA", "GB", "DE"},
    "max_amount_wei": 10**18,  # 1 ETH demo limit
    "time_window_seconds": 300,
    "risk_api": os.getenv("RISK_API_URL", ""),
}


def _check_timestamp(payload, now=None):
    ts = payload.get("timestamp", 0)
    if isinstance(ts, str):
        from datetime import datetime, timezone
        ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(
            tzinfo=timezone.utc).timestamp()
    age = (time.time() if now is None else now) - int(ts)
    return 0 <= age <= CRA_CONFIG["time_window_seconds"]


def _check_amount(payload):
    amount = int(payload.get("amountWei", 0))
    return 0 < amount <= CRA_CONFIG["max_amount_wei"]


def _check_geography(payload):
    return str(payload.get("originCountry", "")).upper() in CRA_CONFIG["allowed_countries"]


def _check_external_risk(payload, *, poster=None):
    """Forward only the privacy-gated allowlist. Unbound/unchecked metadata
    is rejected by the gate before anything leaves the process. No risk
    service configured means fail closed, not skip."""
    api_key = os.getenv("RISK_API_KEY", "")
    if not api_key or not CRA_CONFIG["risk_api"]:
        return False
    try:
        gated = privacy_gate(payload, purpose="risk-check", actor="oracle")
    except GhostError:
        return False
    try:
        if poster is None:
            import requests
            poster = requests.post
        resp = poster(
            CRA_CONFIG["risk_api"],
            json=gated["forward"],
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=5,
        )
        resp.raise_for_status()
        return resp.json().get("riskScore", 100) < 70
    except Exception:
        return False


def audit_payload(payload, *, now=None, poster=None):
    """Run all CRA checks on an already-fetched payload. Pure/read-only
    apart from the optional gated risk call. Returns (ok, checks)."""
    try:
        validate_intent_payload(payload)
    except (GhostError, TypeError, ValueError):
        return False, {"bound_metadata": False}
    checks = {
        "bound_metadata": True,
        "timestamp": _check_timestamp(payload, now=now),
        "amount": _check_amount(payload),
        "geography": _check_geography(payload),
        "externalRisk": _check_external_risk(payload, poster=poster),
    }
    return all(checks.values()), checks


def perform_cra_audit(payload, *, now=None, poster=None):
    ok, _checks = audit_payload(payload, now=now, poster=poster)
    return ok
