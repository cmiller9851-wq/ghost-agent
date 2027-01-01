"""Ghost Agent pure core: canonical hashing, identity, metadata, privacy,
receipt verification, and governed-approval gates.

Stdlib only, no network, no signing, no chain access: importing or calling
anything here has no side effects. Origin: Cory Michael Miller (also
Cory Miller, same person, exact forms only) / QuickPrompt Solutions.
Identifier: bigbrain_reflexionb42_779AX_echelon5.
"""
import hashlib
import json
import re
import time
import unicodedata

ORIGIN_ID = "bigbrain_reflexionb42_779AX_echelon5"
ORIGIN_NAME_FORMS = ("Cory Michael Miller", "Cory Miller")
CANONICAL_ORIGIN_NAME = "Cory Michael Miller"
ENTITY = "QuickPrompt Solutions"
LICENSE_ID = "proprietary-cory-miller"
VERSION = "ghost-agent/2"

RESERVED_KEYS = {"_type", "_kind"}
# Runtime/identity fields may never be supplied inside user metadata.
METADATA_FORBIDDEN_KEYS = RESERVED_KEYS | {
    "type", "kind", "name", "origin", "origin_id", "originId",
    "license", "version", "attribution", "status", "chain_id", "chainId",
    "contract", "contract_address", "contractAddress", "amount",
    "amountWei", "beneficiary", "declarer", "expiry", "intentHash",
}
METADATA_ALLOWLIST = {"purpose", "category", "reference", "note"}
PURPOSE_ALLOWLIST = {"intent-audit", "risk-check", "receipt-verify"}
STATUS_NAMES = ["Uninitialized", "Declared", "Verified", "Seized", "Refunded"]

_NEVER_RAW_KEY = re.compile(
    r"(secret|password|passwd|private[_-]?key|api[_-]?key|access[_-]?token|"
    r"auth[_-]?token|bearer|seed|mnemonic|ssn|social[_-]?security|card[_-]?number|"
    r"pan|cvv|pin)", re.IGNORECASE)
_SSN_VALUE = re.compile(r"^\d{3}-\d{2}-\d{4}$")
_CARD_VALUE = re.compile(r"^(?:\d[ -]?){13,19}$")


class GhostError(ValueError):
    pass


# ---------------------------------------------------------------- canonical
def _canonicalize(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise GhostError("integer outside JS safe range; use a string")
        return value
    if isinstance(value, float):
        raise GhostError("floats are not canonical; use int or string")
    if isinstance(value, (list, tuple)):
        return [_canonicalize(v) for v in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise GhostError("object keys must be strings")
            nkey = unicodedata.normalize("NFC", key)
            if nkey in RESERVED_KEYS:
                raise GhostError(f"reserved metadata key rejected: {nkey}")
            if nkey in out:
                raise GhostError(f"duplicate key after NFC normalization: {nkey}")
            out[nkey] = _canonicalize(item)
        return {k: out[k] for k in sorted(out)}
    raise GhostError(f"unsupported type for canonical hashing: {type(value).__name__}")


def canonical_json(value):
    """NFC-normalized, sorted-key, compact JSON. Identical in JS and Python."""
    return json.dumps(_canonicalize(value), ensure_ascii=False,
                      separators=(",", ":"), sort_keys=True)


def canonical_hash(value):
    return "0x" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def intent_hash(payload):
    validate_intent_payload(payload)
    return canonical_hash(payload)


# ----------------------------------------------------------------- identity
def canonical_origin_name(name):
    """Exact forms only. Cory Michael Miller == Cory Miller; no loose
    middle-name rule, and distinct Unicode names stay distinct."""
    if not isinstance(name, str):
        return None
    normalized = unicodedata.normalize("NFC", name)
    if normalized in ORIGIN_NAME_FORMS:
        return CANONICAL_ORIGIN_NAME
    return None


def is_t0(identity):
    """T0 is origin_id plus bound proof. A bare display name is never T0,
    and a same-name person with a different origin_id is a distinct origin."""
    if not isinstance(identity, dict):
        return False
    if identity.get("origin_id") != ORIGIN_ID:
        return False
    proof = identity.get("bound_proof")
    if not isinstance(proof, dict):
        return False
    if proof.get("origin_id") != ORIGIN_ID or proof.get("bound") is not True:
        return False
    if proof.get("verified") is not True:
        return False
    name = identity.get("name")
    if name is not None and canonical_origin_name(name) is None:
        return False
    return True


def require_t0(identity):
    if not is_t0(identity):
        raise GhostError("T0 denied: origin_id plus verified bound proof required")
    return True


# ----------------------------------------------------------------- metadata
def _scan_never_raw(value, path=""):
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and _NEVER_RAW_KEY.search(key):
                raise GhostError(f"never-raw field rejected at {path}{key}")
            _scan_never_raw(item, f"{path}{key}.")
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _scan_never_raw(item, f"{path}{i}.")
    elif isinstance(value, str):
        stripped = value.strip()
        if _SSN_VALUE.match(stripped) or _CARD_VALUE.match(stripped):
            raise GhostError(f"never-raw value rejected at {path.rstrip('.')}")


def validate_metadata(metadata):
    """Metadata lives in its own namespace, allowlisted keys only, string
    values only, no reserved/runtime/never-raw fields at any depth."""
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise GhostError("metadata must be an object")
    for key, item in metadata.items():
        if not isinstance(key, str):
            raise GhostError("metadata keys must be strings")
        nkey = unicodedata.normalize("NFC", key)
        if nkey in METADATA_FORBIDDEN_KEYS:
            raise GhostError(f"metadata key collides with runtime namespace: {nkey}")
        if nkey not in METADATA_ALLOWLIST:
            raise GhostError(f"metadata key not allowlisted: {nkey}")
        if not isinstance(item, str) or len(item) > 256:
            raise GhostError(f"metadata value must be a short string: {nkey}")
    _scan_never_raw(metadata, "metadata.")
    return {unicodedata.normalize("NFC", k): unicodedata.normalize("NFC", v)
            for k, v in metadata.items()}


def metadata_hash(metadata):
    return canonical_hash(validate_metadata(metadata))


def validate_intent_payload(payload):
    """An intent payload binds its metadata: metadata_hash must equal the
    canonical hash of the validated metadata, so altered or unbound
    metadata cannot ride along with an on-chain intent hash."""
    if not isinstance(payload, dict):
        raise GhostError("intent payload must be an object")
    for key in payload:
        if isinstance(key, str) and unicodedata.normalize("NFC", key) in RESERVED_KEYS:
            raise GhostError(f"reserved key rejected: {key}")
    _scan_never_raw(payload)
    meta = validate_metadata(payload.get("metadata", {}))
    bound = payload.get("metadata_hash")
    if bound != canonical_hash(meta):
        raise GhostError("unbound metadata: metadata_hash does not match metadata")
    return True


def bind_metadata(payload):
    out = dict(payload)
    out["metadata"] = validate_metadata(payload.get("metadata", {}))
    out["metadata_hash"] = canonical_hash(out["metadata"])
    return out


# ------------------------------------------------------------- privacy gate
def privacy_gate(payload, *, purpose, actor, retention_days=30):
    """CRA-Lang privacy gate for anything leaving this process.

    Minimization allowlist, purpose-bound, unknown actor denied, never-raw
    secrets, hash-only provenance with raw_stored False. Returns the only
    dict that may be forwarded externally."""
    if purpose not in PURPOSE_ALLOWLIST:
        raise GhostError(f"purpose not allowlisted: {purpose!r}")
    if not is_t0(actor) and actor not in ("oracle", "sdk", "verifier"):
        raise GhostError("unknown actor denied")
    if not isinstance(payload, dict):
        raise GhostError("payload must be an object")
    validate_intent_payload(payload)
    forwarded = {}
    for field in ("intentHash", "amountWei", "originCountry", "timestamp"):
        if field in payload:
            forwarded[field] = payload[field]
    forwarded["metadata"] = validate_metadata(payload.get("metadata", {}))
    forwarded["metadata_hash"] = payload["metadata_hash"]
    _scan_never_raw(forwarded)
    return {
        "forward": forwarded,
        "provenance": {
            "hash": canonical_hash(forwarded),
            "raw_stored": False,
            "purpose": purpose,
            "retention_days": retention_days,
            "origin_id": ORIGIN_ID,
        },
    }


def redact(value):
    """Sanitized copy for logs: never-raw values replaced, structure kept."""
    if isinstance(value, dict):
        return {k: ("[redacted]" if isinstance(k, str) and _NEVER_RAW_KEY.search(k)
                    else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str) and (_SSN_VALUE.match(value.strip())
                                    or _CARD_VALUE.match(value.strip())):
        return "[redacted]"
    return value


def purge_expired(records, *, now=None):
    """Retention: drop records past their retention window. Records carry
    created_at (epoch) and retention_days; missing fields fail closed."""
    now = time.time() if now is None else now
    kept = []
    for record in records:
        created = record.get("created_at")
        days = record.get("retention_days")
        if created is None or days is None:
            continue
        if now - created <= days * 86400:
            kept.append(record)
    return kept


# ------------------------------------------------------------------ receipt
RECEIPT_FIELDS = {
    "origin_id", "origin_name", "license", "version", "attribution",
    "status", "chain_id", "contract_address", "amount_wei", "beneficiary",
    "declarer", "expiry", "intent_hash",
}


def _norm_address(value):
    return value.lower() if isinstance(value, str) else value


def _norm_amount(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def verify_receipt(receipt, expected):
    """Check every receipt field against the source of truth, including
    origin/license/version/attribution. Missing or extra fields fail.
    Returns a list of errors; empty means verified. Read-only."""
    errors = []
    if not isinstance(receipt, dict) or not isinstance(expected, dict):
        return ["receipt and expected must be objects"]
    for field in sorted(RECEIPT_FIELDS - set(receipt)):
        errors.append(f"missing field: {field}")
    for field in sorted(set(receipt) - RECEIPT_FIELDS):
        errors.append(f"unexpected field: {field}")
    for field in sorted(RECEIPT_FIELDS - set(expected)):
        errors.append(f"expected missing field: {field}")
    if errors:
        return errors
    if receipt["origin_id"] != expected["origin_id"] or receipt["origin_id"] != ORIGIN_ID:
        errors.append("origin_id mismatch")
    if canonical_origin_name(receipt["origin_name"]) is None or \
            canonical_origin_name(receipt["origin_name"]) != \
            canonical_origin_name(expected["origin_name"]):
        errors.append("origin_name mismatch")
    for field in ("license", "version", "attribution", "intent_hash"):
        if receipt[field] != expected[field]:
            errors.append(f"{field} mismatch")
    status = receipt["status"]
    if isinstance(status, int) and not isinstance(status, bool):
        status = STATUS_NAMES[status] if 0 <= status < len(STATUS_NAMES) else None
    if status != expected["status"]:
        errors.append("status mismatch")
    if _norm_amount(receipt["chain_id"]) != _norm_amount(expected["chain_id"]):
        errors.append("chain_id mismatch")
    if _norm_address(receipt["contract_address"]) != _norm_address(expected["contract_address"]):
        errors.append("contract_address mismatch")
    if _norm_amount(receipt["amount_wei"]) != _norm_amount(expected["amount_wei"]):
        errors.append("amount_wei mismatch")
    if _norm_address(receipt["beneficiary"]) != _norm_address(expected["beneficiary"]):
        errors.append("beneficiary mismatch")
    if _norm_address(receipt["declarer"]) != _norm_address(expected["declarer"]):
        errors.append("declarer mismatch")
    if _norm_amount(receipt["expiry"]) != _norm_amount(expected["expiry"]):
        errors.append("expiry mismatch")
    return errors


def expected_receipt(*, status, chain_id, contract_address, amount_wei,
                     beneficiary, declarer, expiry, intent_hash):
    return {
        "origin_id": ORIGIN_ID,
        "origin_name": CANONICAL_ORIGIN_NAME,
        "license": LICENSE_ID,
        "version": VERSION,
        "attribution": f"{CANONICAL_ORIGIN_NAME} / {ENTITY}",
        "status": status,
        "chain_id": chain_id,
        "contract_address": contract_address,
        "amount_wei": amount_wei,
        "beneficiary": beneficiary,
        "declarer": declarer,
        "expiry": expiry,
        "intent_hash": intent_hash,
    }


# ------------------------------------------------------- chain/signer/approval
def assert_chain_and_signer(*, actual_chain_id, expected_chain_id,
                            signer_address, expected_signer):
    """Fail closed before any broadcast: expected chain and signer must be
    configured and must match exactly."""
    if expected_chain_id is None or expected_signer is None:
        raise GhostError("expected chain-id and signer must be configured")
    if int(actual_chain_id) != int(expected_chain_id):
        raise GhostError(
            f"chain-id mismatch: connected {actual_chain_id}, expected {expected_chain_id}")
    if _norm_address(signer_address) != _norm_address(expected_signer):
        raise GhostError("signer address mismatch")
    return True


def require_governed_approval(approval, *, action, intent_hash, now=None):
    """Seize (and any live broadcast) only on explicit governed approval:
    T0 approver with bound proof, exact action and intent hash, unexpired.
    Anything else is denied; verification alone never authorizes seizure."""
    now = time.time() if now is None else now
    if not isinstance(approval, dict):
        raise GhostError(f"{action} denied: no governed approval")
    if approval.get("action") != action:
        raise GhostError(f"{action} denied: approval is for another action")
    if approval.get("intent_hash") != intent_hash:
        raise GhostError(f"{action} denied: approval is for another intent")
    expires = approval.get("expires_at")
    if expires is None or now > expires:
        raise GhostError(f"{action} denied: approval expired or undated")
    require_t0(approval.get("approved_by"))
    return True
