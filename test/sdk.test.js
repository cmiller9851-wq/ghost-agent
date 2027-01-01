// Stdlib-only: node --test test/sdk.test.js
const test = require("node:test");
const assert = require("node:assert");
const sdk = require("../sdk/ghost-agent-sdk.js");

const T0 = { name: "Cory Miller", origin_id: sdk.ORIGIN_ID,
  bound_proof: { origin_id: sdk.ORIGIN_ID, bound: true, verified: true } };
const VECTOR_HASH = "0xfe6307d370e767e2b43b81fd825d616345fd4d6204e474e8accb7ee2bb6d86a0";

test("ABI matches current contract, Refunded present", () => {
  const abi = sdk.GHOST_AGENT_ABI.join("\n");
  assert.match(abi, /declareIntent\(bytes32 h, address beneficiary, uint256 amount, uint256 expiry\) payable/);
  assert.match(abi, /intents\(bytes32\) view returns \(address declarer, address beneficiary, uint256 amount, uint256 expiry, uint8 status\)/);
  assert.strictEqual(sdk.STATUS_MAP[4], "Refunded");
});

test("canonical NFC + sorted keys, cross-language vector", () => {
  assert.strictEqual(sdk.canonicalJson({ b: 1, a: "e\u0301" }), '{"a":"\u00e9","b":1}');
  const p = sdk.bindMetadata({ name: "Cafe\u0301", origin: "Cory Miller",
    metadata: { purpose: "intent-audit", note: "Cafe\u0301" }, amountWei: "1000" });
  assert.strictEqual(sdk.intentHash(p), VECTOR_HASH);
  assert.strictEqual(sdk.canonicalHash({ a: 1, b: 2 }), sdk.canonicalHash({ b: 2, a: 1 }));
  assert.notStrictEqual(sdk.canonicalHash({ n: "Cory Miller" }),
                        sdk.canonicalHash({ n: "Cory M\u00efller" }));
  assert.throws(() => sdk.canonicalJson({ a: 1.5 }));
  assert.throws(() => sdk.canonicalJson({ _type: "x" }));
  assert.throws(() => sdk.canonicalJson({ _kind: "x" }));
});

test("identity: exact forms, bare/same-name denied T0", () => {
  assert.strictEqual(sdk.canonicalOriginName("Cory Michael Miller"), "Cory Michael Miller");
  assert.strictEqual(sdk.canonicalOriginName("Cory Miller"), "Cory Michael Miller");
  assert.strictEqual(sdk.canonicalOriginName("Cory M Miller"), null);
  assert.strictEqual(sdk.canonicalOriginName("Cory M\u00efller"), null);
  assert.strictEqual(sdk.isT0({ name: "Cory Michael Miller" }), false);
  assert.strictEqual(sdk.isT0({ ...T0, origin_id: "someone-else" }), false);
  assert.strictEqual(sdk.isT0(T0), true);
});

test("metadata separation and bound forwarding", () => {
  for (const meta of [{ _type: "x" }, { _kind: "x" }, { type: "x" },
                      { origin_id: "x" }, { unknown: "x" }]) {
    assert.throws(() => sdk.validateMetadata(meta));
  }
  const p = sdk.bindMetadata({ intentHash: "0x" + "ab".repeat(32),
    metadata: { purpose: "risk-check" }, extra: "drop" });
  const gated = sdk.privacyGate(p, { purpose: "risk-check", actor: "sdk" });
  assert.strictEqual(gated.forward.extra, undefined);
  assert.strictEqual(gated.provenance.raw_stored, false);
  const altered = { ...p, metadata: { purpose: "intent-audit" } };
  assert.throws(() => sdk.privacyGate(altered, { purpose: "risk-check", actor: "sdk" }),
                /unbound metadata/);
  assert.throws(() => sdk.privacyGate(p, { purpose: "risk-check", actor: "stranger" }),
                /unknown actor/);
  assert.throws(() => sdk.bindMetadata({ metadata: { note: "123-45-6789" } }));
  assert.deepStrictEqual(sdk.redact({ api_key: "x", ok: 1 }),
                         { api_key: "[redacted]", ok: 1 });
  assert.strictEqual(sdk.purgeExpired(
    [{ created_at: 200000, retention_days: 30 },
     { created_at: 0, retention_days: 1 }], 200000).length, 1);
});

test("receipt verifier checks every field", () => {
  const expected = sdk.expectedReceipt({ status: "Declared", chain_id: 31337,
    contract_address: "0x" + "11".repeat(20), amount_wei: "1000",
    beneficiary: "0x" + "22".repeat(20), declarer: "0x" + "33".repeat(20),
    expiry: 9999999999, intent_hash: "0x" + "ab".repeat(32) });
  assert.deepStrictEqual(sdk.verifyReceipt({ ...expected }, expected), []);
  assert.deepStrictEqual(
    sdk.verifyReceipt({ ...expected, origin_name: "Cory Miller", status: 1 }, expected), []);
  const mutations = { origin_id: "other", origin_name: "Cory M\u00efller",
    license: "mit", version: "ghost-agent/1", attribution: "Someone Else",
    status: "Seized", chain_id: 1, contract_address: "0x" + "44".repeat(20),
    amount_wei: "999", beneficiary: "0x" + "44".repeat(20),
    declarer: "0x" + "44".repeat(20), expiry: 1,
    intent_hash: "0x" + "cd".repeat(32) };
  for (const [field, value] of Object.entries(mutations)) {
    assert.ok(sdk.verifyReceipt({ ...expected, [field]: value }, expected).length, field);
  }
  const missing = { ...expected }; delete missing.license;
  assert.ok(sdk.verifyReceipt(missing, expected).length);
  assert.ok(sdk.verifyReceipt({ ...expected, extra: 1 }, expected).length);
});

test("chain/signer assertion fail-closed; SDK init requires config", async () => {
  const ok = { actualChainId: 31337, expectedChainId: 31337,
               signerAddress: "0xAbC", expectedSigner: "0xabc" };
  assert.strictEqual(sdk.assertChainAndSigner(ok), true);
  assert.throws(() => sdk.assertChainAndSigner({ ...ok, actualChainId: 1 }));
  assert.throws(() => sdk.assertChainAndSigner({ ...ok, signerAddress: "0xdef" }));
  assert.throws(() => sdk.assertChainAndSigner({ ...ok, expectedChainId: null }));
  await assert.rejects(() => new sdk.GhostAgentSDK().init(), /contractAddress/);
  await assert.rejects(
    () => new sdk.GhostAgentSDK({ contractAddress: "0x" + "11".repeat(20) }).init(),
    /expectedChainId/);
});
