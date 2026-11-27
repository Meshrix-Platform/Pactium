// Reference implementation of the host gate-evidence payload contract in
// docs/protocols/GATE-EVIDENCE-MAPPING.md. The payload is host-owned gate
// material: it projects Pactium Proof Envelope and Checkpoint fields into a
// digest-only receipt plus proof locators so a gate framework (e.g.
// AgentOps-Runtime) can anchor its evidence to Pactium proofs instead of
// re-implementing proof machinery. The payload never carries operation input
// or result values — only the digests the facts already commit to.

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  canonicalDecode,
  canonicalEncode,
  createPactium,
  protocolHashHex
} from "../src/index.js";

export const GATE_EVIDENCE_TYPE = "aor.gate-evidence.v1";

const FACT_TYPES = Object.freeze([
  "operation.intent",
  "operation.outcome",
  "operation.receipt"
]);

const CHECKPOINT_KINDS = Object.freeze(["intent", "outcome"]);

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const CID_RE = /^cid:sha256:[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

// Normative field table mirrored by GATE-EVIDENCE-MAPPING.md. `type` selects a
// wire rule; `required` fields must be present and well-formed.
export const GATE_EVIDENCE_SCHEMA = Object.freeze({
  evidenceType: { type: "const", value: GATE_EVIDENCE_TYPE, required: true },
  gateId: { type: "string", required: true },
  gateInstanceId: { type: "string", required: true },
  operationId: { type: "string", required: true },
  workspaceId: { type: "string", required: true },
  status: { type: "string", required: true },
  issuedAt: { type: "rfc3339", required: true },
  recordedAt: { type: "rfc3339", required: true },
  "executionEpoch.ledgerIndex": { type: "uint", required: true },
  "executionEpoch.ledgerHeadSize": { type: "uint", required: true },
  "executionEpoch.workspaceOrdinal": { type: "uint|null" },
  "receipt.factType": { type: "enum", values: FACT_TYPES, required: true },
  "receipt.factId": { type: "string", required: true },
  "receipt.factCid": { type: "cid", required: true },
  "receipt.factHash": { type: "digest", required: true },
  "receipt.inputHash": { type: "digest|empty" },
  "receipt.resultHash": { type: "digest|empty" },
  "receipt.changeDigest": { type: "digest|empty" },
  "receipt.subjectHash": { type: "digest|empty" },
  "receipt.hostEvidenceRefs": { type: "string[]" },
  "proof.envelopeId": { type: "string", required: true },
  "proof.ledgerEventId": { type: "string", required: true },
  "proof.ledgerHeadRootHash": { type: "hex64", required: true },
  "proof.checkpoint.root": { type: "string" },
  "proof.checkpoint.nodeId": { type: "string" },
  "proof.checkpoint.kind": { type: "enum", values: CHECKPOINT_KINDS },
  "proof.bundleHash": { type: "digest" },
  evidenceDigest: { type: "digest", required: true }
});

function fieldAt(payload, path) {
  return path.split(".").reduce((value, key) => value?.[key], payload);
}

function checkType(value, type) {
  switch (type) {
    case "const":
      return true; // value compared separately
    case "string":
      return typeof value === "string" && value.length > 0;
    case "string[]":
      return Array.isArray(value) && value.every((item) => typeof item === "string");
    case "uint":
      return Number.isInteger(value) && value >= 0;
    case "uint|null":
      return value === null || (Number.isInteger(value) && value >= 0);
    case "digest":
      return DIGEST_RE.test(value);
    case "digest|empty":
      return value === "" || DIGEST_RE.test(value);
    case "cid":
      return CID_RE.test(value);
    case "hex64":
      return HEX64_RE.test(value);
    case "rfc3339":
      return typeof value === "string" && RFC3339_RE.test(value) && !Number.isNaN(Date.parse(value));
    default:
      return false;
  }
}

// Validates one evidence payload against GATE_EVIDENCE_SCHEMA. Returns
// { ok, failures } where each failure names the offending field path.
export function validateGateEvidence(payload) {
  const failures = [];
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, failures: [{ field: "", code: "not_an_object" }] };
  }
  for (const [path, rule] of Object.entries(GATE_EVIDENCE_SCHEMA)) {
    const value = fieldAt(payload, path);
    if (value === undefined) {
      if (rule.required) failures.push({ field: path, code: "missing" });
      continue;
    }
    if (rule.type === "const" && value !== rule.value) {
      failures.push({ field: path, code: "wrong_const" });
      continue;
    }
    if (rule.type === "enum") {
      if (!rule.values.includes(value)) failures.push({ field: path, code: "bad_enum" });
      continue;
    }
    if (!checkType(value, rule.type)) {
      failures.push({ field: path, code: "bad_type" });
    }
  }
  const checkpoint = payload.proof?.checkpoint;
  if (checkpoint !== undefined) {
    if (checkpoint === null || typeof checkpoint !== "object" || Array.isArray(checkpoint)) {
      failures.push({ field: "proof.checkpoint", code: "bad_type" });
    } else {
      const required = ["root", "nodeId", "kind"].filter((key) => checkpoint[key] !== undefined);
      if (required.length !== 3) {
        failures.push({ field: "proof.checkpoint", code: "incomplete" });
      }
    }
  }
  return { ok: failures.length === 0, failures };
}

// Deterministic checkpoint node id per the protocol derivation
// `checkpoint_node_<truncated protocol hash>` — recomputed with the public
// hashing API so the host never has to store the node id separately.
function checkpointNodeId(fact) {
  const kind = fact?.factType === "operation.intent" ? "intent"
    : fact?.factType === "operation.outcome" ? "outcome"
      : "";
  const seed = kind === "intent"
    ? { intentId: fact?.intentId ?? "", kind }
    : kind === "outcome"
      ? { outcomeId: fact?.outcomeId ?? "", kind }
      : null;
  if (!seed) return null;
  return {
    kind,
    nodeId: `checkpoint_node_${protocolHashHex("checkpoint_node", seed).slice(0, 32)}`
  };
}

// Digest covering the canonical payload without its `evidenceDigest` field.
// Plain SHA-256 over Pactium Canonical Value bytes — computable by any host
// with canonicalEncode, no Pactium-internal domain separation required.
export function gateEvidenceDigest(payload) {
  const { evidenceDigest: _ignored, ...body } = payload ?? {};
  return `sha256:${crypto.createHash("sha256").update(canonicalEncode(body)).digest("hex")}`;
}

// Pactium -> gate evidence. Projects one Proof Envelope plus its resolved
// fact block and optional proof-material block into the redacted payload.
// `gateId`, `gateInstanceId`, and `issuedAt` are host-supplied; `status` falls
// back to the fact's own status.
export function gateEvidenceFromEnvelope(envelope, options = {}) {
  const { fact = {}, material = null } = options;
  const checkpointProof = material?.proofs?.checkpoint;
  const node = checkpointProof ? checkpointNodeId(fact) : null;
  const payload = {
    evidenceType: GATE_EVIDENCE_TYPE,
    gateId: String(options.gateId ?? ""),
    gateInstanceId: String(options.gateInstanceId ?? ""),
    operationId: String(fact.operationId ?? envelope.operationId ?? ""),
    workspaceId: String(fact.workspaceId ?? envelope.workspaceId ?? ""),
    status: String(options.status ?? fact.status ?? ""),
    issuedAt: String(options.issuedAt ?? ""),
    recordedAt: String(fact.createdAt ?? envelope.createdAt ?? ""),
    executionEpoch: {
      ledgerIndex: Number(envelope.factRef?.ledgerIndex ?? 0),
      ledgerHeadSize: Number(envelope.ledgerHead?.size ?? 0),
      workspaceOrdinal: options.workspaceOrdinal ?? null
    },
    receipt: {
      factType: String(envelope.factType ?? ""),
      factId: String(envelope.factId ?? ""),
      factCid: String(envelope.factRef?.factCid ?? ""),
      factHash: String(envelope.factRef?.factHash ?? ""),
      inputHash: String(fact.inputHash ?? ""),
      resultHash: String(fact.resultHash ?? ""),
      changeDigest: String(fact.changeDigest ?? ""),
      subjectHash: String(fact.subjectHash ?? ""),
      hostEvidenceRefs: Array.isArray(fact.hostEvidenceRefs) ? fact.hostEvidenceRefs.map(String) : []
    },
    proof: {
      envelopeId: String(envelope.envelopeId ?? ""),
      ledgerEventId: String(envelope.factRef?.ledgerEventId ?? ""),
      ledgerHeadRootHash: String(envelope.ledgerHead?.rootHash ?? ""),
      ...(checkpointProof && node
        ? { checkpoint: { root: String(checkpointProof.root ?? ""), nodeId: node.nodeId, kind: node.kind } }
        : {}),
      ...(options.bundleHash ? { bundleHash: String(options.bundleHash) } : {})
    }
  };
  return { ...payload, evidenceDigest: gateEvidenceDigest(payload) };
}

// Gate evidence -> Pactium locator. Selects the references a host needs to
// resolve or verify the underlying material (lookupReceipt/lookupOutcome/
// lookupOpenIntent by factType, readLedgerLeaf by ledgerIndex, envelope by id).
export function pactiumLocatorFromGateEvidence(payload) {
  return {
    factType: String(payload?.receipt?.factType ?? ""),
    factId: String(payload?.receipt?.factId ?? ""),
    factCid: String(payload?.receipt?.factCid ?? ""),
    ledgerEventId: String(payload?.proof?.ledgerEventId ?? ""),
    ledgerIndex: Number(payload?.executionEpoch?.ledgerIndex ?? 0),
    envelopeId: String(payload?.proof?.envelopeId ?? "")
  };
}

// Gate evidence -> Pactium write input. The canonical way for a gate to record
// its decision as an Operation Receipt: gateInstanceId becomes the idempotency
// key, the gate id the change key, and the evidence digest the change digest,
// so identical gate decisions replay write-free and changed ones produce one
// new terminal fact. `result` commits only to digest-only decision material.
export function gateEvidenceToReceiptInput(payload) {
  return {
    profile: "on-change",
    operationId: String(payload?.operationId ?? ""),
    workspaceId: String(payload?.workspaceId ?? ""),
    idempotencyKey: String(payload?.gateInstanceId ?? ""),
    changeKey: `aor.gate:${String(payload?.gateId ?? "")}`,
    changeDigest: gateEvidenceDigest(payload),
    status: String(payload?.status ?? ""),
    result: {
      gateId: String(payload?.gateId ?? ""),
      status: String(payload?.status ?? ""),
      issuedAt: String(payload?.issuedAt ?? ""),
      receipt: payload?.receipt ?? {}
    },
    hostEvidenceRefs: Array.isArray(payload?.receipt?.hostEvidenceRefs)
      ? payload.receipt.hostEvidenceRefs.map(String)
      : []
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const pactium = createPactium({ dataDir: "./.pactium" });
  const envelope = await pactium.recordOperationReceipt({
    profile: "on-change",
    operationId: "gate.dispatch.decision",
    workspaceId: "agentops",
    idempotencyKey: "gate-run-001",
    changeKey: "aor.gate:dispatch",
    changeDigest: "example-revision-1",
    status: "succeeded"
  });
  const fact = (await pactium.readLedgerLeaf(envelope.factRef.ledgerIndex))?.fact;
  const materialBlock = await pactium.resolveBlock(envelope.proofRefs[0].cid);
  const material = materialBlock?.bytes ? canonicalDecode(materialBlock.bytes) : null;
  const evidence = gateEvidenceFromEnvelope(envelope, {
    fact,
    material,
    gateId: "dispatch",
    gateInstanceId: "gate-run-001",
    issuedAt: new Date().toISOString()
  });
  console.log(JSON.stringify({
    evidence,
    valid: validateGateEvidence(evidence).ok,
    locator: pactiumLocatorFromGateEvidence(evidence)
  }, null, 2));
  await pactium.close();
}
