# --------------------------------------------------------------
# ghost_oracle.py – Python Oracle for the GhostAgent contract
# Origin: Cory Michael Miller (also Cory Miller, same person) /
# QuickPrompt Solutions. Identifier: bigbrain_reflexionb42_779AX_echelon5.
#
# Default mode is verify-only/sandbox: events are audited read-only and
# nothing is signed or broadcast. Live verify/seize additionally require
# GHOST_MODE=live, expected chain-id + signer assertions, and explicit
# governed approval per action and intent (seize approval is separate).
# Importing this module has no network/chain side effects.
# --------------------------------------------------------------

import os
import sys
import time

try:
    from .cra_audit import audit_payload
    from .ghost_core import GhostError, redact, require_governed_approval
    from . import utils
except ImportError:  # direct script execution from oracle/
    from cra_audit import audit_payload
    from ghost_core import GhostError, redact, require_governed_approval
    import utils

# ABI must match contracts/GhostAgent.sol exactly.
GHOST_AGENT_ABI = [
    "function declareIntent(bytes32 h, address beneficiary, uint256 amount, uint256 expiry) payable",
    "function intentDigest(bytes32 h) view returns (bytes32)",
    "function verifyIntent(bytes32 h, bytes sig)",
    "function seizeAssets(bytes32 h)",
    "function refundExpired(bytes32 h)",
    "function oracle() view returns (address)",
    "function intents(bytes32) view returns (address declarer, address beneficiary, uint256 amount, uint256 expiry, uint8 status)",
    {"anonymous": False, "name": "IntentDeclared", "type": "event", "inputs": [
        {"indexed": True, "name": "intentHash", "type": "bytes32"},
        {"indexed": True, "name": "declarer", "type": "address"},
        {"indexed": True, "name": "beneficiary", "type": "address"},
        {"indexed": False, "name": "amount", "type": "uint256"},
        {"indexed": False, "name": "expiry", "type": "uint256"}]},
    {"anonymous": False, "name": "IntentVerified", "type": "event", "inputs": [
        {"indexed": True, "name": "intentHash", "type": "bytes32"}]},
    {"anonymous": False, "name": "AssetsSeized", "type": "event", "inputs": [
        {"indexed": True, "name": "intentHash", "type": "bytes32"},
        {"indexed": True, "name": "beneficiary", "type": "address"},
        {"indexed": False, "name": "amount", "type": "uint256"}]},
    {"anonymous": False, "name": "IntentRefunded", "type": "event", "inputs": [
        {"indexed": True, "name": "intentHash", "type": "bytes32"},
        {"indexed": True, "name": "declarer", "type": "address"},
        {"indexed": False, "name": "amount", "type": "uint256"}]},
]

STATUS_NAMES = ["Uninitialized", "Declared", "Verified", "Seized", "Refunded"]


def mode():
    """verify-only (default/sandbox) or live. Unknown values fail closed."""
    value = os.getenv("GHOST_MODE", "verify-only").strip().lower()
    if value not in ("verify-only", "sandbox", "live"):
        raise GhostError(f"unknown GHOST_MODE: {value!r}")
    return "verify-only" if value == "sandbox" else value


def fetch_intent_payload(intent_hash_hex):
    """Fetch the off-chain payload. The backend URL must be configured;
    the payload is validated (bound metadata, privacy) before any use."""
    base = os.getenv("INTENT_STORE_URL", "")
    if not base:
        raise GhostError("INTENT_STORE_URL not configured")
    import requests
    resp = requests.get(f"{base.rstrip('/')}/intents/{intent_hash_hex}", timeout=5)
    resp.raise_for_status()
    return resp.json()


def handle_intent(event, *, payload=None, verify_approval=None,
                  seize_approval=None, poster=None):
    """Audit one IntentDeclared event.

    Read-only by default: returns the audit result and broadcasts nothing.
    In live mode, verifyIntent requires governed verify approval and
    seizeAssets requires separate governed seize approval; an audit pass
    alone authorizes neither."""
    intent_hash = event["args"]["intentHash"]
    hex_hash = intent_hash if isinstance(intent_hash, str) \
        else "0x" + bytes(intent_hash).hex()
    if payload is None:
        payload = fetch_intent_payload(hex_hash)
    ok, checks = audit_payload(payload, poster=poster)
    result = {"intent_hash": hex_hash, "audit_ok": ok, "checks": checks,
              "mode": mode(), "broadcast": []}
    print(f"intent {hex_hash} audit_ok={ok} mode={result['mode']} "
          f"checks={redact(checks)}")
    if not ok or result["mode"] != "live":
        return result
    # Live path: each broadcast needs its own explicit governed approval.
    require_governed_approval(verify_approval, action="verify",
                              intent_hash=hex_hash)
    sig = utils.sign_intent_digest(intent_hash)
    utils.execute_tx("verifyIntent", intent_hash, sig,
                     approval=verify_approval, intent_hash_hex=hex_hash)
    result["broadcast"].append("verifyIntent")
    if seize_approval is not None:
        require_governed_approval(seize_approval, action="seize",
                                  intent_hash=hex_hash)
        utils.execute_tx("seizeAssets", intent_hash,
                         approval=seize_approval, intent_hash_hex=hex_hash)
        result["broadcast"].append("seizeAssets")
    return result


def init_chain():
    """Connect and bind chain/signer/oracle assertions. Live mode only
    needs a key; verify-only still asserts the expected chain if set."""
    from web3 import Web3
    rpc_url = os.getenv("RPC_URL", "http://127.0.0.1:8545")
    contract_address = os.getenv("CONTRACT_ADDRESS")
    if not contract_address:
        raise GhostError("CONTRACT_ADDRESS not configured")
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    if not w3.is_connected():
        raise GhostError("cannot connect to RPC")
    expected_chain = os.getenv("EXPECTED_CHAIN_ID")
    if not expected_chain:
        raise GhostError("EXPECTED_CHAIN_ID must be configured (fail closed)")
    if w3.eth.chain_id != int(expected_chain):
        raise GhostError(
            f"chain-id mismatch: connected {w3.eth.chain_id}, expected {expected_chain}")
    contract = w3.eth.contract(address=contract_address, abi=GHOST_AGENT_ABI)
    utils.set_contract(w3, contract)
    if mode() == "live":
        utils.assert_oracle_binding()
    return w3, contract


def start_scheduler():
    _w3, contract = init_chain()
    from apscheduler.schedulers.background import BackgroundScheduler
    processed = set()

    def monitor_job():
        flt = contract.events.IntentDeclared.create_filter(from_block="latest")
        for event in flt.get_new_entries():
            key = event["args"]["intentHash"]
            if key in processed:
                continue
            processed.add(key)
            try:
                handle_intent(event)
            except Exception as exc:  # never broadcast on error
                print(f"handle_intent error: {exc}", file=sys.stderr)

    scheduler = BackgroundScheduler()
    scheduler.add_job(monitor_job, "interval", seconds=5, max_instances=1)
    scheduler.start()
    print(f"oracle started mode={mode()} (verify-only broadcasts nothing)")
    try:
        while True:
            time.sleep(60)
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()


if __name__ == "__main__":
    start_scheduler()
