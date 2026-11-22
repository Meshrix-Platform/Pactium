import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  GATE_EVIDENCE_SCHEMA,
  GATE_EVIDENCE_TYPE,
  gateEvidenceDigest,
  gateEvidenceFromEnvelope,
  gateEvidenceToReceiptInput,
  pactiumLocatorFromGateEvidence,
  validateGateEvidence
} from "../../examples/gate-evidence-mapping.mjs";
import {
  canonicalDecode,
  canonicalEncode,
  canonicalString,
  createPactium
} from "../../src/index.js";

async function decodeBlock(pactium, cid) {
  const block = await pactium.resolveBlock(cid);
  return block?.bytes ? canonicalDecode(block.bytes) : null;
}

async function recordGateReceipt(pactium, overrides = {}) {
  const envelope = await pactium.recordOperationReceipt({
    profile: "on-change",
    operationId: "gate.dispatch.decision",
    workspaceId: "agentops",
    idempotencyKey: "gate-run-001",
    changeKey: "aor.gate:dispatch",
    changeDigest: "gate-content-v1",
    status: "succeeded",
    hostEvidenceRefs: ["aor:gate-log:dispatch:7"],
    ...overrides
  });
  const fact = (await pactium.readLedgerLeaf(envelope.factRef.ledgerIndex))?.fact;
  const material = await decodeBlock(pactium, envelope.proofRefs[0].cid);
  return { envelope, fact, material };
}

describe("gate evidence mapping spec", () => {
  it("projects a receipt envelope into a schema-valid redacted payload", async () => {
    const pactium = createPactium({ inMemory: true });
    const { envelope, fact, material } = await recordGateReceipt(pactium);
    const evidence = gateEvidenceFromEnvelope(envelope, {
      fact,
      material,
      gateId: "dispatch",
      gateInstanceId: "gate-run-001",
      issuedAt: "2026-11-23T01:02:03.000Z"
    });

    assert.equal(validateGateEvidence(evidence).ok, true);
    assert.equal(evidence.evidenceType, GATE_EVIDENCE_TYPE);
    // Content digests and locators align with the Pactium sources.
    assert.equal(evidence.operationId, fact.operationId);
    assert.equal(evidence.workspaceId, fact.workspaceId);
    assert.equal(evidence.recordedAt, fact.createdAt);
    assert.equal(evidence.receipt.factType, "operation.receipt");
    assert.equal(evidence.receipt.factId, envelope.factId);
    assert.equal(evidence.receipt.factCid, envelope.factRef.factCid);
    assert.equal(evidence.receipt.factHash, envelope.factRef.factHash);
    assert.equal(evidence.receipt.resultHash, fact.resultHash);
    assert.equal(evidence.receipt.changeDigest, fact.changeDigest);
    assert.equal(evidence.receipt.subjectHash, fact.subjectHash);
    assert.deepEqual(evidence.receipt.hostEvidenceRefs, ["aor:gate-log:dispatch:7"]);
    assert.equal(evidence.executionEpoch.ledgerIndex, envelope.factRef.ledgerIndex);
    assert.equal(evidence.executionEpoch.ledgerHeadSize, envelope.ledgerHead.size);
    assert.equal(evidence.executionEpoch.workspaceOrdinal, null);
    assert.equal(evidence.proof.envelopeId, envelope.envelopeId);
    assert.equal(evidence.proof.ledgerEventId, envelope.factRef.ledgerEventId);
    assert.equal(evidence.proof.ledgerHeadRootHash, envelope.ledgerHead.rootHash);
    // Receipts carry no checkpoint material.
    assert.equal(evidence.proof.checkpoint, undefined);
    await pactium.close();
  });

  it("keeps the redacted receipt free of input and result values", async () => {
    const pactium = createPactium({ inMemory: true });
    const { envelope, fact, material } = await recordGateReceipt(pactium, {
      result: { verdict: "confidential-marker-9f3c2a" }
    });
    const evidence = gateEvidenceFromEnvelope(envelope, {
      fact,
      material,
      gateId: "dispatch",
      gateInstanceId: "gate-run-001",
      issuedAt: "2026-11-23T01:02:03.000Z"
    });
    const wire = canonicalString(evidence);
    assert.equal(wire.includes("confidential-marker-9f3c2a"), false);
    // The committed digest is still present.
    assert.equal(evidence.receipt.resultHash, fact.resultHash);
    await pactium.close();
  });

  it("survives canonical serialization round-trips with a stable digest", async () => {
    const pactium = createPactium({ inMemory: true });
    const { envelope, fact, material } = await recordGateReceipt(pactium);
    const evidence = gateEvidenceFromEnvelope(envelope, {
      fact,
      material,
      gateId: "dispatch",
      gateInstanceId: "gate-run-001",
      issuedAt: "2026-11-23T01:02:03.000Z"
    });

    const decoded = canonicalDecode(canonicalEncode(evidence));
    assert.deepEqual(decoded, evidence);
    assert.equal(validateGateEvidence(decoded).ok, true);
    assert.equal(gateEvidenceDigest(decoded), evidence.evidenceDigest);

    const jsonRoundTrip = JSON.parse(JSON.stringify(evidence));
    assert.deepEqual(jsonRoundTrip, evidence);
    assert.equal(gateEvidenceDigest(jsonRoundTrip), evidence.evidenceDigest);
    await pactium.close();
  });

  it("maps checkpoint material for intent and outcome envelopes", async () => {
    const pactium = createPactium({ inMemory: true });
    const outcomeEnvelope = await pactium.recordOperation({
      operationId: "gate.handoff.execute",
      workspaceId: "agentops",
      idempotencyKey: "gate-run-002",
      outcomeIdempotencyKey: "gate-run-002-outcome",
      input: { secret: "confidential-input-51d" },
      result: { done: true }
    });
    const outcomeFact = (await pactium.readLedgerLeaf(outcomeEnvelope.factRef.ledgerIndex))?.fact;
    const outcomeMaterial = await decodeBlock(pactium, outcomeEnvelope.proofRefs[0].cid);

    const evidence = gateEvidenceFromEnvelope(outcomeEnvelope, {
      fact: outcomeFact,
      material: outcomeMaterial,
      gateId: "handoff",
      gateInstanceId: "gate-run-002",
      issuedAt: "2026-11-23T01:05:00.000Z"
    });

    assert.equal(validateGateEvidence(evidence).ok, true);
    assert.equal(evidence.receipt.factType, "operation.outcome");
    assert.equal(evidence.proof.checkpoint.kind, "outcome");
    assert.equal(evidence.proof.checkpoint.root, outcomeMaterial.proofs.checkpoint.root);
    assert.match(evidence.proof.checkpoint.nodeId, /^checkpoint_node_[0-9a-f]{32}$/);
    // Checkpoint node id is the deterministic protocol derivation.
    const { protocolHashHex } = await import("../../src/index.js");
    const expectedNodeId = `checkpoint_node_${protocolHashHex("checkpoint_node", {
      outcomeId: outcomeFact.outcomeId,
      kind: "outcome"
    }).slice(0, 32)}`;
    assert.equal(evidence.proof.checkpoint.nodeId, expectedNodeId);
    assert.equal(canonicalString(evidence).includes("confidential-input-51d"), false);
    await pactium.close();
  });

  it("resolves the reverse locator back to stored Pactium material", async () => {
    const pactium = createPactium({ inMemory: true });
    const { envelope, fact, material } = await recordGateReceipt(pactium);
    const evidence = gateEvidenceFromEnvelope(envelope, {
      fact,
      material,
      gateId: "close",
      gateInstanceId: "gate-run-003",
      issuedAt: "2026-11-23T01:10:00.000Z"
    });

    const locator = pactiumLocatorFromGateEvidence(evidence);
    const lookup = await pactium.lookupReceipt(locator.factId);
    assert.equal(lookup.exists, true);
    assert.equal(lookup.ledgerEventId, locator.ledgerEventId);
    assert.equal(lookup.ledgerIndex, locator.ledgerIndex);
    assert.equal(lookup.envelopeId, locator.envelopeId);

    const leaf = await pactium.readLedgerLeaf(locator.ledgerIndex);
    assert.equal(leaf.factCid, locator.factCid);
    await pactium.close();
  });

  it("records gate decisions idempotently through the write-side mapping", async () => {
    const pactium = createPactium({ inMemory: true });
    const { envelope, fact, material } = await recordGateReceipt(pactium);
    const evidence = gateEvidenceFromEnvelope(envelope, {
      fact,
      material,
      gateId: "verify-budget",
      gateInstanceId: "gate-run-004",
      issuedAt: "2026-11-23T01:15:00.000Z"
    });

    const input = gateEvidenceToReceiptInput(evidence);
    assert.equal(input.profile, "on-change");
    assert.equal(input.operationId, evidence.operationId);
    assert.equal(input.workspaceId, evidence.workspaceId);
    assert.equal(input.idempotencyKey, evidence.gateInstanceId);
    assert.equal(input.changeKey, `aor.gate:${evidence.gateId}`);
    assert.equal(input.changeDigest, evidence.evidenceDigest);
    assert.equal(input.status, evidence.status);
    assert.equal(canonicalString(input).includes("confidential"), false);

    const recorded = await pactium.recordOperationReceipt(input);
    assert.equal(recorded.disposition, "recorded");
    const replayed = await pactium.recordOperationReceipt(input);
    assert.equal(replayed.disposition, "replayed");
    await pactium.close();
  });

  it("rejects malformed payloads field-by-field", () => {
    const missing = validateGateEvidence({ evidenceType: GATE_EVIDENCE_TYPE });
    assert.equal(missing.ok, false);
    assert.ok(missing.failures.some((failure) => failure.field === "gateId" && failure.code === "missing"));
    assert.ok(missing.failures.some((failure) => failure.field === "receipt.factCid" && failure.code === "missing"));

    const wrongType = validateGateEvidence({ evidenceType: "aor.other.v9" });
    assert.equal(wrongType.ok, false);
    assert.ok(wrongType.failures.some((failure) => failure.field === "evidenceType" && failure.code === "wrong_const"));

    assert.equal(validateGateEvidence(null).ok, false);
    assert.ok(Object.keys(GATE_EVIDENCE_SCHEMA).length > 0);
  });
});
