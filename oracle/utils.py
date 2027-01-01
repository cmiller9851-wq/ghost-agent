# oracle/utils.py – digest signing and gated transaction execution
# The contract verifies an oracle signature over intentDigest(h) with the
# Ethereum signed-message prefix; signing the bare intent hash fails.
# There is no CONTRACT_SALT in the current contract. Broadcasts fail
# closed on chain-id/signer mismatch and require governed approval.

import os

try:
    from .ghost_core import GhostError, assert_chain_and_signer, require_governed_approval
except ImportError:
    from ghost_core import GhostError, assert_chain_and_signer, require_governed_approval

w3 = None
ghost_contract = None


def set_contract(web3_instance, contract_instance):
    global w3, ghost_contract
    w3 = web3_instance
    ghost_contract = contract_instance


def _signer_address(private_key):
    from eth_account import Account
    return Account.from_key(private_key).address


def assert_oracle_binding(*, expected_chain_id=None, expected_signer=None):
    """Connected chain, key-derived signer, configured signer, and the
    contract's immutable oracle() must all agree before any broadcast."""
    if w3 is None or ghost_contract is None:
        raise GhostError("oracle not initialized")
    private_key = os.getenv("ORACLE_PRIVATE_KEY")
    if not private_key:
        raise GhostError("ORACLE_PRIVATE_KEY not configured")
    signer = _signer_address(private_key)
    assert_chain_and_signer(
        actual_chain_id=w3.eth.chain_id,
        expected_chain_id=expected_chain_id
        if expected_chain_id is not None
        else _env_int("EXPECTED_CHAIN_ID"),
        signer_address=signer,
        expected_signer=expected_signer or os.getenv("ORACLE_ADDRESS"),
    )
    on_chain_oracle = ghost_contract.functions.oracle().call()
    if on_chain_oracle.lower() != signer.lower():
        raise GhostError("contract oracle() does not match signer")
    return signer


def _env_int(name):
    value = os.getenv(name)
    return int(value) if value else None


def sign_intent_digest(intent_hash, *, contract=None, private_key=None):
    """Sign intentDigest(intent_hash) exactly as verifyIntent recovers it:
    EIP-191 prefix over the 32-byte digest."""
    contract = contract or ghost_contract
    if contract is None:
        raise GhostError("contract not initialized")
    private_key = private_key or os.getenv("ORACLE_PRIVATE_KEY")
    if not private_key:
        raise GhostError("ORACLE_PRIVATE_KEY not configured")
    digest = contract.functions.intentDigest(intent_hash).call()
    if isinstance(digest, str):
        digest = bytes.fromhex(digest.removeprefix("0x"))
    from eth_account import Account
    from eth_account.messages import encode_defunct
    signed = Account.sign_message(encode_defunct(primitive=bytes(digest)),
                                  private_key=private_key)
    return signed.signature


# Backwards-compatible name; now signs the digest, not the bare hash.
sign_intent = sign_intent_digest


def execute_tx(function_name, intent_hash, signature=None, *, approval=None,
               intent_hash_hex=None):
    """Broadcast only with explicit governed approval for this action and
    intent, after chain/signer/oracle binding assertions. Verification
    alone never reaches this function."""
    action = {"verifyIntent": "verify", "seizeAssets": "seize"}.get(function_name)
    if action is None:
        raise GhostError(f"broadcast not governed for {function_name}")
    hex_hash = intent_hash_hex or (
        intent_hash if isinstance(intent_hash, str)
        else "0x" + bytes(intent_hash).hex())
    require_governed_approval(approval, action=action, intent_hash=hex_hash)
    signer = assert_oracle_binding()
    func = getattr(ghost_contract.functions, function_name)
    args = [intent_hash] + ([signature] if signature is not None else [])
    tx = func(*args).build_transaction({
        "from": signer,
        "nonce": w3.eth.get_transaction_count(signer),
        "gasPrice": w3.eth.gas_price,
        "chainId": w3.eth.chain_id,
    })
    tx["gas"] = int(w3.eth.estimate_gas(tx) * 1.2)
    signed = w3.eth.account.sign_transaction(
        tx, private_key=os.getenv("ORACLE_PRIVATE_KEY"))
    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    tx_hash = w3.eth.send_raw_transaction(raw)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    if receipt.status != 1:
        raise RuntimeError(f"{function_name} failed (status {receipt.status})")
    return receipt
