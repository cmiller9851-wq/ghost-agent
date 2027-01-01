// ghost-agent-sdk.js – frontend SDK for GhostAgent
// Origin: Cory Michael Miller (also Cory Miller, same person, exact forms
// only) / QuickPrompt Solutions. Identifier: bigbrain_reflexionb42_779AX_echelon5.
// Pure helpers below run in Node (tests) and browser; chain access only via
// init()/declareIntent() with explicit expected chain-id and signer.

const ORIGIN_ID = "bigbrain_reflexionb42_779AX_echelon5";
const ORIGIN_NAME_FORMS = ["Cory Michael Miller", "Cory Miller"];
const CANONICAL_ORIGIN_NAME = "Cory Michael Miller";
const ENTITY = "QuickPrompt Solutions";
const LICENSE_ID = "proprietary-cory-miller";
const VERSION = "ghost-agent/2";
const STATUS_MAP = ["Uninitialized", "Declared", "Verified", "Seized", "Refunded"];
const RESERVED_KEYS = new Set(["_type", "_kind"]);
const METADATA_FORBIDDEN_KEYS = new Set([
  "_type", "_kind", "type", "kind", "name", "origin", "origin_id", "originId",
  "license", "version", "attribution", "status", "chain_id", "chainId",
  "contract", "contract_address", "contractAddress", "amount", "amountWei",
  "beneficiary", "declarer", "expiry", "intentHash",
]);
const METADATA_ALLOWLIST = new Set(["purpose", "category", "reference", "note"]);
const PURPOSE_ALLOWLIST = new Set(["intent-audit", "risk-check", "receipt-verify"]);
const NEVER_RAW_KEY = /(secret|password|passwd|private[_-]?key|api[_-]?key|access[_-]?token|auth[_-]?token|bearer|seed|mnemonic|ssn|social[_-]?security|card[_-]?number|pan|cvv|pin)/i;

// ABI must match contracts/GhostAgent.sol exactly.
const GHOST_AGENT_ABI = [
  "function declareIntent(bytes32 h, address beneficiary, uint256 amount, uint256 expiry) payable",
  "function intentDigest(bytes32 h) view returns (bytes32)",
  "function verifyIntent(bytes32 h, bytes sig)",
  "function seizeAssets(bytes32 h)",
  "function refundExpired(bytes32 h)",
  "function oracle() view returns (address)",
  "function intents(bytes32) view returns (address declarer, address beneficiary, uint256 amount, uint256 expiry, uint8 status)",
  "event IntentDeclared(bytes32 indexed intentHash, address indexed declarer, address indexed beneficiary, uint256 amount, uint256 expiry)",
  "event IntentVerified(bytes32 indexed intentHash)",
  "event AssetsSeized(bytes32 indexed intentHash, address indexed beneficiary, uint256 amount)",
  "event IntentRefunded(bytes32 indexed intentHash, address indexed declarer, uint256 amount)",
];

function canonicalize(value) {
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") return value.normalize("NFC");
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error("non-integer/unsafe numbers are not canonical; use int or string");
    }
    return value;
  }
  if (Array.isArray(value)) return value.map(canonicalize);
  if (typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value)) {
      const nkey = key.normalize("NFC");
      if (RESERVED_KEYS.has(nkey)) throw new Error(`reserved metadata key rejected: ${nkey}`);
      if (Object.prototype.hasOwnProperty.call(out, nkey)) {
        throw new Error(`duplicate key after NFC normalization: ${nkey}`);
      }
      out[nkey] = canonicalize(value[key]);
    }
    const sorted = {};
    for (const key of Object.keys(out).sort()) sorted[key] = out[key];
    return sorted;
  }
  throw new Error(`unsupported type for canonical hashing: ${typeof value}`);
}

// NFC-normalized, sorted-key, compact JSON. Identical in JS and Python.
function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}

function sha256Hex(text) {
  if (typeof require === "function") {
    try {
      return "0x" + require("crypto").createHash("sha256").update(text, "utf8").digest("hex");
    } catch (e) { /* fall through to ethers */ }
  }
  if (typeof ethers !== "undefined" && ethers.sha256 && ethers.toUtf8Bytes) {
    return ethers.sha256(ethers.toUtf8Bytes(text));
  }
  throw new Error("no SHA-256 implementation available (Node crypto or ethers)");
}

function canonicalHash(value) {
  return sha256Hex(canonicalJson(value));
}

// Exact forms only; distinct Unicode names stay distinct.
function canonicalOriginName(name) {
  if (typeof name !== "string") return null;
  return ORIGIN_NAME_FORMS.includes(name.normalize("NFC")) ? CANONICAL_ORIGIN_NAME : null;
}

// T0 is origin_id plus bound proof; a bare display name is never T0.
function isT0(identity) {
  if (!identity || typeof identity !== "object") return false;
  if (identity.origin_id !== ORIGIN_ID) return false;
  const proof = identity.bound_proof;
  if (!proof || proof.origin_id !== ORIGIN_ID || proof.bound !== true || proof.verified !== true) return false;
  if (identity.name != null && canonicalOriginName(identity.name) === null) return false;
  return true;
}

function scanNeverRaw(value, path = "") {
  if (Array.isArray(value)) {
    value.forEach((item, i) => scanNeverRaw(item, `${path}${i}.`));
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      if (NEVER_RAW_KEY.test(key)) throw new Error(`never-raw field rejected at ${path}${key}`);
      scanNeverRaw(item, `${path}${key}.`);
    }
  } else if (typeof value === "string") {
    const s = value.trim();
    if (/^\d{3}-\d{2}-\d{4}$/.test(s) || /^(?:\d[ -]?){13,19}$/.test(s)) {
      throw new Error(`never-raw value rejected at ${path.replace(/\.$/, "")}`);
    }
  }
}

function validateMetadata(metadata) {
  if (metadata == null) return {};
  if (typeof metadata !== "object" || Array.isArray(metadata)) {
    throw new Error("metadata must be an object");
  }
  const out = {};
  for (const [key, item] of Object.entries(metadata)) {
    const nkey = key.normalize("NFC");
    if (METADATA_FORBIDDEN_KEYS.has(nkey)) {
      throw new Error(`metadata key collides with runtime namespace: ${nkey}`);
    }
    if (!METADATA_ALLOWLIST.has(nkey)) throw new Error(`metadata key not allowlisted: ${nkey}`);
    if (typeof item !== "string" || item.length > 256) {
      throw new Error(`metadata value must be a short string: ${nkey}`);
    }
    out[nkey] = item.normalize("NFC");
  }
  scanNeverRaw(out, "metadata.");
  return out;
}

function validateIntentPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("intent payload must be an object");
  }
  for (const key of Object.keys(payload)) {
    if (RESERVED_KEYS.has(key.normalize("NFC"))) throw new Error(`reserved key rejected: ${key}`);
  }
  scanNeverRaw(payload);
  const meta = validateMetadata(payload.metadata || {});
  if (payload.metadata_hash !== canonicalHash(meta)) {
    throw new Error("unbound metadata: metadata_hash does not match metadata");
  }
  return true;
}

function bindMetadata(payload) {
  const metadata = validateMetadata(payload.metadata || {});
  return { ...payload, metadata, metadata_hash: canonicalHash(metadata) };
}

function intentHash(payload) {
  validateIntentPayload(payload);
  return canonicalHash(payload);
}

// CRA-Lang privacy gate: minimization allowlist, purpose-bound, unknown
// actor denied, never-raw, hash-only provenance (raw_stored: false).
function privacyGate(payload, { purpose, actor, retentionDays = 30 } = {}) {
  if (!PURPOSE_ALLOWLIST.has(purpose)) throw new Error(`purpose not allowlisted: ${purpose}`);
  if (!isT0(actor) && !["oracle", "sdk", "verifier"].includes(actor)) {
    throw new Error("unknown actor denied");
  }
  validateIntentPayload(payload);
  const forward = {};
  for (const field of ["intentHash", "amountWei", "originCountry", "timestamp"]) {
    if (field in payload) forward[field] = payload[field];
  }
  forward.metadata = validateMetadata(payload.metadata || {});
  forward.metadata_hash = payload.metadata_hash;
  scanNeverRaw(forward);
  return {
    forward,
    provenance: {
      hash: canonicalHash(forward),
      raw_stored: false,
      purpose,
      retention_days: retentionDays,
      origin_id: ORIGIN_ID,
    },
  };
}

function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = NEVER_RAW_KEY.test(key) ? "[redacted]" : redact(item);
    }
    return out;
  }
  if (typeof value === "string" &&
      (/^\d{3}-\d{2}-\d{4}$/.test(value.trim()) || /^(?:\d[ -]?){13,19}$/.test(value.trim()))) {
    return "[redacted]";
  }
  return value;
}

function purgeExpired(records, now = Date.now() / 1000) {
  return records.filter((r) =>
    r.created_at != null && r.retention_days != null &&
    now - r.created_at <= r.retention_days * 86400);
}

const RECEIPT_FIELDS = new Set([
  "origin_id", "origin_name", "license", "version", "attribution", "status",
  "chain_id", "contract_address", "amount_wei", "beneficiary", "declarer",
  "expiry", "intent_hash",
]);

// Check every receipt field against the source of truth; missing or extra
// fields fail. Returns error list; empty means verified. Read-only.
function verifyReceipt(receipt, expected) {
  const errors = [];
  if (!receipt || typeof receipt !== "object" || !expected || typeof expected !== "object") {
    return ["receipt and expected must be objects"];
  }
  for (const field of RECEIPT_FIELDS) {
    if (!(field in receipt)) errors.push(`missing field: ${field}`);
    if (!(field in expected)) errors.push(`expected missing field: ${field}`);
  }
  for (const field of Object.keys(receipt)) {
    if (!RECEIPT_FIELDS.has(field)) errors.push(`unexpected field: ${field}`);
  }
  if (errors.length) return errors;
  const addr = (v) => (typeof v === "string" ? v.toLowerCase() : v);
  const num = (v) => { try { return BigInt(v); } catch (e) { return null; } };
  if (receipt.origin_id !== expected.origin_id || receipt.origin_id !== ORIGIN_ID) {
    errors.push("origin_id mismatch");
  }
  if (canonicalOriginName(receipt.origin_name) === null ||
      canonicalOriginName(receipt.origin_name) !== canonicalOriginName(expected.origin_name)) {
    errors.push("origin_name mismatch");
  }
  for (const field of ["license", "version", "attribution", "intent_hash"]) {
    if (receipt[field] !== expected[field]) errors.push(`${field} mismatch`);
  }
  const status = typeof receipt.status === "number" ? STATUS_MAP[receipt.status] : receipt.status;
  if (status !== expected.status) errors.push("status mismatch");
  if (num(receipt.chain_id) !== num(expected.chain_id)) errors.push("chain_id mismatch");
  if (addr(receipt.contract_address) !== addr(expected.contract_address)) {
    errors.push("contract_address mismatch");
  }
  if (num(receipt.amount_wei) !== num(expected.amount_wei)) errors.push("amount_wei mismatch");
  if (addr(receipt.beneficiary) !== addr(expected.beneficiary)) errors.push("beneficiary mismatch");
  if (addr(receipt.declarer) !== addr(expected.declarer)) errors.push("declarer mismatch");
  if (num(receipt.expiry) !== num(expected.expiry)) errors.push("expiry mismatch");
  return errors;
}

function expectedReceipt({ status, chain_id, contract_address, amount_wei,
                           beneficiary, declarer, expiry, intent_hash }) {
  return {
    origin_id: ORIGIN_ID,
    origin_name: CANONICAL_ORIGIN_NAME,
    license: LICENSE_ID,
    version: VERSION,
    attribution: `${CANONICAL_ORIGIN_NAME} / ${ENTITY}`,
    status, chain_id, contract_address, amount_wei,
    beneficiary, declarer, expiry, intent_hash,
  };
}

// Fail closed before any broadcast.
function assertChainAndSigner({ actualChainId, expectedChainId, signerAddress, expectedSigner }) {
  if (expectedChainId == null || expectedSigner == null) {
    throw new Error("expected chain-id and signer must be configured");
  }
  if (BigInt(actualChainId) !== BigInt(expectedChainId)) {
    throw new Error(`chain-id mismatch: connected ${actualChainId}, expected ${expectedChainId}`);
  }
  if (String(signerAddress).toLowerCase() !== String(expectedSigner).toLowerCase()) {
    throw new Error("signer address mismatch");
  }
  return true;
}

class GhostAgentSDK {
  constructor({ contractAddress = null, expectedChainId = null, expectedSigner = null } = {}) {
    this.CONTRACT_ADDRESS = contractAddress;
    this.expectedChainId = expectedChainId;
    this.expectedSigner = expectedSigner;
    this.GHOST_AGENT_ABI = GHOST_AGENT_ABI;
    this.provider = null;
    this.signer = null;
    this.contract = null;
  }

  async init() {
    if (!this.CONTRACT_ADDRESS) throw new Error("contractAddress must be configured");
    if (this.expectedChainId == null || !this.expectedSigner) {
      throw new Error("expectedChainId and expectedSigner must be configured (fail closed)");
    }
    if (typeof window === "undefined" || typeof window.ethereum === "undefined") {
      throw new Error("Ethereum wallet (e.g., MetaMask) not detected.");
    }
    this.provider = new ethers.BrowserProvider(window.ethereum);
    await this.provider.send("eth_requestAccounts", []);
    this.signer = await this.provider.getSigner();
    const network = await this.provider.getNetwork();
    assertChainAndSigner({
      actualChainId: network.chainId,
      expectedChainId: this.expectedChainId,
      signerAddress: await this.signer.getAddress(),
      expectedSigner: this.expectedSigner,
    });
    this.contract = new ethers.Contract(this.CONTRACT_ADDRESS, GHOST_AGENT_ABI, this.signer);
    return await this.signer.getAddress();
  }

  // intentData is bound (metadata_hash) then canonically hashed; the exact
  // escrow amount is sent as msg.value, matching the current contract.
  async declareIntent(intentData, { beneficiary, amountWei, expiry } = {}) {
    if (!this.contract) throw new Error("SDK not initialized. Call init() first.");
    if (!beneficiary || amountWei == null || expiry == null) {
      throw new Error("beneficiary, amountWei and expiry are required");
    }
    const network = await this.provider.getNetwork();
    assertChainAndSigner({
      actualChainId: network.chainId,
      expectedChainId: this.expectedChainId,
      signerAddress: await this.signer.getAddress(),
      expectedSigner: this.expectedSigner,
    });
    const payload = bindMetadata(
      typeof intentData === "object" ? intentData : { note: String(intentData) });
    const hash = intentHash(payload);
    const amount = BigInt(amountWei);
    const tx = await this.contract.declareIntent(hash, beneficiary, amount, BigInt(expiry),
                                                 { value: amount });
    const receipt = await tx.wait();
    if (receipt.status !== 1) throw new Error(`Transaction failed with status: ${receipt.status}`);
    const onChain = await this.getIntentStatus(hash);
    const errors = verifyReceipt(
      expectedReceipt({
        status: onChain.statusName,
        chain_id: Number(network.chainId),
        contract_address: this.CONTRACT_ADDRESS,
        amount_wei: onChain.amount.toString(),
        beneficiary: onChain.beneficiary,
        declarer: onChain.declarer,
        expiry: onChain.expiry.toString(),
        intent_hash: hash,
      }),
      expectedReceipt({
        status: "Declared",
        chain_id: Number(this.expectedChainId),
        contract_address: this.CONTRACT_ADDRESS,
        amount_wei: amount.toString(),
        beneficiary,
        declarer: await this.signer.getAddress(),
        expiry: BigInt(expiry).toString(),
        intent_hash: hash,
      }));
    if (errors.length) throw new Error(`receipt verification failed: ${errors.join("; ")}`);
    return hash;
  }

  async getIntentStatus(hash) {
    if (!this.contract) throw new Error("SDK not initialized. Call init() first.");
    const result = await this.contract.intents(hash);
    const statusIndex = Number(result[4]);
    return {
      declarer: result[0],
      beneficiary: result[1],
      amount: result[2],
      expiry: result[3],
      status: statusIndex,
      statusName: STATUS_MAP[statusIndex] || "Unknown",
    };
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    GhostAgentSDK, GHOST_AGENT_ABI, STATUS_MAP, ORIGIN_ID,
    canonicalJson, canonicalHash, canonicalOriginName, isT0,
    validateMetadata, validateIntentPayload, bindMetadata, intentHash,
    privacyGate, redact, purgeExpired, verifyReceipt, expectedReceipt,
    assertChainAndSigner,
  };
}
