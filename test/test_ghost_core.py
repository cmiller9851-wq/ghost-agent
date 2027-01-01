"""Stdlib-only tests: python3 -m unittest discover -s test -p 'test_*.py'"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "oracle"))

import ghost_core as g
import cra_audit
import ghost_oracle
import utils

T0 = {"name": "Cory Miller", "origin_id": g.ORIGIN_ID,
      "bound_proof": {"origin_id": g.ORIGIN_ID, "bound": True, "verified": True}}
VECTOR_HASH = "0xfe6307d370e767e2b43b81fd825d616345fd4d6204e474e8accb7ee2bb6d86a0"


def payload(**over):
    base = {"intentHash": "0x" + "ab" * 32, "amountWei": "1000",
            "originCountry": "US", "timestamp": int(time.time()),
            "metadata": {"purpose": "intent-audit"}}
    base.update(over)
    return g.bind_metadata(base)


class Canonical(unittest.TestCase):
    def test_sorted_keys_and_nfc(self):
        self.assertEqual(g.canonical_json({"b": 1, "a": "e\u0301"}),
                         '{"a":"\u00e9","b":1}')
        self.assertEqual(g.canonical_hash({"x": "Caf\u00e9"}),
                         g.canonical_hash({"x": "Cafe\u0301"}))

    def test_cross_language_vector(self):
        p = g.bind_metadata({"name": "Cafe\u0301", "origin": "Cory Miller",
                             "metadata": {"purpose": "intent-audit",
                                          "note": "Cafe\u0301"},
                             "amountWei": "1000"})
        self.assertEqual(g.intent_hash(p), VECTOR_HASH)

    def test_key_order_irrelevant_distinct_unicode_distinct(self):
        self.assertEqual(g.canonical_hash({"a": 1, "b": 2}),
                         g.canonical_hash({"b": 2, "a": 1}))
        self.assertNotEqual(g.canonical_hash({"n": "Cory Miller"}),
                            g.canonical_hash({"n": "Cory M\u00efller"}))
        self.assertNotEqual(g.canonical_hash({"n": "\u674e\u96f7"}),
                            g.canonical_hash({"n": "\u674e\u96f7\u513f"}))

    def test_float_and_reserved_rejected(self):
        with self.assertRaises(g.GhostError):
            g.canonical_json({"a": 1.5})
        for key in ("_type", "_kind"):
            with self.assertRaises(g.GhostError):
                g.canonical_json({key: "x"})


class Identity(unittest.TestCase):
    def test_exact_forms(self):
        self.assertEqual(g.canonical_origin_name("Cory Michael Miller"),
                         "Cory Michael Miller")
        self.assertEqual(g.canonical_origin_name("Cory Miller"),
                         "Cory Michael Miller")
        for other in ("Cory M Miller", "cory miller", "Cory M\u00efller",
                      "Cory Michael Miller Jr"):
            self.assertIsNone(g.canonical_origin_name(other))

    def test_bare_name_and_same_name_denied(self):
        self.assertFalse(g.is_t0({"name": "Cory Michael Miller"}))
        self.assertFalse(g.is_t0({**T0, "origin_id": "someone-else"}))
        self.assertFalse(g.is_t0({**T0, "bound_proof": None}))
        self.assertTrue(g.is_t0(T0))
        self.assertTrue(g.is_t0({**T0, "name": "Cory Michael Miller"}))


class MetadataPrivacy(unittest.TestCase):
    def test_reserved_and_runtime_keys_rejected(self):
        for meta in ({"_type": "x"}, {"_kind": "x"}, {"type": "x"},
                     {"origin_id": "x"}, {"unknown": "x"}):
            with self.assertRaises(g.GhostError):
                g.validate_metadata(meta)

    def test_unbound_metadata_rejected_and_not_forwarded(self):
        p = payload()
        p["metadata"] = {"purpose": "risk-check"}  # altered after binding
        with self.assertRaises(g.GhostError):
            g.validate_intent_payload(p)
        with self.assertRaises(g.GhostError):
            g.privacy_gate(p, purpose="risk-check", actor="oracle")
        bare = payload()
        del bare["metadata_hash"]
        with self.assertRaises(g.GhostError):
            g.validate_intent_payload(bare)

    def test_never_raw_and_redaction(self):
        with self.assertRaises(g.GhostError):
            g.bind_metadata({"metadata": {"note": "123-45-6789"}})
        with self.assertRaises(g.GhostError):
            g.validate_intent_payload({**payload(), "api_key": "x"})
        self.assertEqual(g.redact({"api_key": "x", "ok": 1}),
                         {"api_key": "[redacted]", "ok": 1})

    def test_privacy_gate_allowlist_provenance_unknown_denied(self):
        p = {**payload(), "internal_note": "drop me", "extra": "drop"}
        out = g.privacy_gate(p, purpose="risk-check", actor="oracle")
        self.assertNotIn("extra", out["forward"])
        self.assertFalse(out["provenance"]["raw_stored"])
        with self.assertRaises(g.GhostError):
            g.privacy_gate(p, purpose="risk-check", actor="stranger")
        with self.assertRaises(g.GhostError):
            g.privacy_gate(p, purpose="marketing", actor="oracle")

    def test_retention_purge(self):
        now = 1_000_000
        records = [{"created_at": now - 10, "retention_days": 30},
                   {"created_at": now - 40 * 86400, "retention_days": 30},
                   {"created_at": now}]
        self.assertEqual(len(g.purge_expired(records, now=now)), 1)


class Receipt(unittest.TestCase):
    def setUp(self):
        self.expected = g.expected_receipt(
            status="Declared", chain_id=31337,
            contract_address="0x" + "11" * 20, amount_wei="1000",
            beneficiary="0x" + "22" * 20, declarer="0x" + "33" * 20,
            expiry=9999999999, intent_hash="0x" + "ab" * 32)

    def test_exact_and_name_form_and_refunded(self):
        self.assertEqual(g.verify_receipt(dict(self.expected), self.expected), [])
        r = {**self.expected, "origin_name": "Cory Miller", "status": 1}
        self.assertEqual(g.verify_receipt(r, self.expected), [])
        exp = {**self.expected, "status": "Refunded"}
        self.assertEqual(g.verify_receipt({**exp, "status": 4}, exp), [])

    def test_every_field_checked(self):
        mutations = {
            "origin_id": "other", "origin_name": "Cory M\u00efller",
            "license": "mit", "version": "ghost-agent/1",
            "attribution": "Someone Else", "status": "Seized",
            "chain_id": 1, "contract_address": "0x" + "44" * 20,
            "amount_wei": "999", "beneficiary": "0x" + "44" * 20,
            "declarer": "0x" + "44" * 20, "expiry": 1,
            "intent_hash": "0x" + "cd" * 32,
        }
        for field, value in mutations.items():
            errors = g.verify_receipt({**self.expected, field: value},
                                      self.expected)
            self.assertTrue(errors, field)
        missing = dict(self.expected); del missing["license"]
        self.assertTrue(g.verify_receipt(missing, self.expected))
        self.assertTrue(g.verify_receipt({**self.expected, "extra": 1},
                                         self.expected))


class Gates(unittest.TestCase):
    def test_chain_signer_fail_closed(self):
        ok = dict(actual_chain_id=31337, expected_chain_id=31337,
                  signer_address="0xAbC", expected_signer="0xabc")
        self.assertTrue(g.assert_chain_and_signer(**ok))
        for bad in ({**ok, "actual_chain_id": 1},
                    {**ok, "signer_address": "0xdef"},
                    {**ok, "expected_chain_id": None},
                    {**ok, "expected_signer": None}):
            with self.assertRaises(g.GhostError):
                g.assert_chain_and_signer(**bad)

    def test_seize_only_governed_approval(self):
        h = "0x" + "ab" * 32
        approval = {"action": "seize", "intent_hash": h,
                    "expires_at": time.time() + 60, "approved_by": T0}
        self.assertTrue(g.require_governed_approval(
            approval, action="seize", intent_hash=h))
        for bad in (None, {**approval, "action": "verify"},
                    {**approval, "intent_hash": "0x" + "cd" * 32},
                    {**approval, "expires_at": time.time() - 1},
                    {**approval, "approved_by": {"name": "Cory Miller"}}):
            with self.assertRaises(g.GhostError):
                g.require_governed_approval(bad, action="seize", intent_hash=h)

    def test_abi_matches_contract(self):
        abi = "\n".join(str(x) for x in ghost_oracle.GHOST_AGENT_ABI)
        self.assertIn("declareIntent(bytes32 h, address beneficiary, "
                      "uint256 amount, uint256 expiry) payable", abi)
        self.assertIn("intents(bytes32) view returns (address declarer, "
                      "address beneficiary, uint256 amount, uint256 expiry, "
                      "uint8 status)", abi)
        self.assertIn("intentDigest", abi)
        self.assertEqual(ghost_oracle.STATUS_NAMES[-1], "Refunded")

    def test_sign_uses_intent_digest_not_hash(self):
        seen = {}

        class FakeCall:
            def call(self):
                return bytes.fromhex("11" * 32)

        class FakeFunctions:
            def intentDigest(self, h):
                seen["digest_for"] = h
                return FakeCall()

        class FakeContract:
            functions = FakeFunctions()

        # eth_account may be absent; stub the modules utils imports lazily.
        import types
        acct = types.ModuleType("eth_account")
        msgs = types.ModuleType("eth_account.messages")

        class FakeAccount:
            @staticmethod
            def sign_message(message, private_key=None):
                seen["signed"] = message
                return types.SimpleNamespace(signature=b"\x01" * 65)

        acct.Account = FakeAccount
        msgs.encode_defunct = lambda primitive=None: ("defunct", primitive)
        saved = {k: sys.modules.get(k) for k in
                 ("eth_account", "eth_account.messages")}
        sys.modules["eth_account"] = acct
        sys.modules["eth_account.messages"] = msgs
        try:
            sig = utils.sign_intent_digest(b"\xab" * 32, contract=FakeContract(),
                                           private_key="test-only")
        finally:
            for k, v in saved.items():
                if v is None:
                    del sys.modules[k]
                else:
                    sys.modules[k] = v
        self.assertEqual(sig, b"\x01" * 65)
        self.assertEqual(seen["digest_for"], b"\xab" * 32)
        self.assertEqual(seen["signed"], ("defunct", bytes.fromhex("11" * 32)))

    def test_execute_tx_denied_without_approval(self):
        with self.assertRaises(g.GhostError):
            utils.execute_tx("seizeAssets", b"\xab" * 32, approval=None)

    def test_verification_read_only_by_default(self):
        os.environ.pop("GHOST_MODE", None)
        event = {"args": {"intentHash": b"\xab" * 32}}
        result = ghost_oracle.handle_intent(event, payload=payload())
        self.assertEqual(result["mode"], "verify-only")
        self.assertEqual(result["broadcast"], [])

    def test_audit_fails_closed_without_risk_service(self):
        os.environ.pop("RISK_API_KEY", None)
        ok, checks = cra_audit.audit_payload(payload())
        self.assertFalse(ok)
        self.assertFalse(checks["externalRisk"])

    def test_risk_forwarding_is_gated_allowlist_only(self):
        os.environ["RISK_API_KEY"] = "test-only"
        cra_audit.CRA_CONFIG["risk_api"] = "https://risk.example/check"
        sent = {}

        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"riskScore": 1}

        def poster(url, json=None, headers=None, timeout=None):
            sent.update(json)
            return Resp()

        try:
            ok, _ = cra_audit.audit_payload(
                {**payload(), "extra": "drop"}, poster=poster)
        finally:
            os.environ.pop("RISK_API_KEY", None)
            cra_audit.CRA_CONFIG["risk_api"] = ""
        self.assertTrue(ok)
        self.assertNotIn("extra", sent)
        self.assertIn("metadata_hash", sent)


if __name__ == "__main__":
    unittest.main()
