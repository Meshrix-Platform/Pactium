# Gate Evidence Mapping

This document defines the bidirectional field mapping between Pactium Checkpoint and Proof Envelope receipts and a host **gate evidence payload** (`aor.gate-evidence.v1`, the payload consumed by gate frameworks such as AgentOps-Runtime). The contract lets an orchestration layer anchor its gate evidence to Pactium proof material instead of re-implementing proof mechanics.

Boundary: gate semantics — which gate ran, what it decided, and why — are host-owned. Pactium owns the fact, digest, ordering, and proof side of every mapped field. The mapping introduces no Pactium policy namespace; it projects existing public outputs.

The executable schema and reference implementation live in [examples/gate-evidence-mapping.mjs](../../examples/gate-evidence-mapping.mjs) (`GATE_EVIDENCE_SCHEMA`, `gateEvidenceFromEnvelope`, `gateEvidenceToReceiptInput`, `pactiumLocatorFromGateEvidence`, `gateEvidenceDigest`, `validateGateEvidence`), covered by `tests/pactium/gate-evidence-mapping.test.mjs`.

## Payload schema `aor.gate-evidence.v1`

Digest formats: `digest` = `sha256:<64 lowercase hex>`, `cid` = `cid:sha256:<64 lowercase hex>`, `hex64` = a bare 64-hex SHA-256 as carried by `ledgerHead.rootHash`. `rfc3339` timestamps are metadata, never ordering authority.

| Path | Type | Required | Pactium source / meaning |
| --- | --- | --- | --- |
| `evidenceType` | const `aor.gate-evidence.v1` | yes | Payload version tag, host-owned |
| `gateId` | string | yes | Host gate identifier (e.g. `dispatch`, `payload`, `handoff`, `verify-budget`, `close`, `decision-memo`, `resource-registry`) |
| `gateInstanceId` | string | yes | Host-scoped gate execution instance; maps to `idempotencyKey` on the write side |
| `operationId` | string | yes | `fact.operationId` |
| `workspaceId` | string | yes | `fact.workspaceId` |
| `status` | string | yes | `fact.status` (caller may override) |
| `issuedAt` | rfc3339 | yes | Host clock at gate decision time; metadata only |
| `recordedAt` | rfc3339 | yes | `fact.createdAt` (falls back to `envelope.createdAt`) |
| `executionEpoch.ledgerIndex` | uint | yes | `envelope.factRef.ledgerIndex` — position in the global ordering authority |
| `executionEpoch.ledgerHeadSize` | uint | yes | `envelope.ledgerHead.size` — ledger generation at commit |
| `executionEpoch.workspaceOrdinal` | uint or null | no | Workspace Projection ordinal when the caller resolves it |
| `receipt.factType` | enum: `operation.intent`, `operation.outcome`, `operation.receipt` | yes | `envelope.factType` |
| `receipt.factId` | string | yes | `envelope.factId` (`intentId`/`outcomeId`/`receiptId`) |
| `receipt.factCid` | cid | yes | `envelope.factRef.factCid` — resolves the fact block |
| `receipt.factHash` | digest | yes | `envelope.factRef.factHash` |
| `receipt.inputHash` | digest or `""` | no | `fact.inputHash` (intents) |
| `receipt.resultHash` | digest or `""` | no | `fact.resultHash` (outcomes, receipts) |
| `receipt.changeDigest` | digest or `""` | no | `fact.changeDigest` (receipt profiles) |
| `receipt.subjectHash` | digest or `""` | no | `fact.subjectHash` |
| `receipt.hostEvidenceRefs` | string[] | no | `fact.hostEvidenceRefs` — opaque caller-authorized references only |
| `proof.envelopeId` | string | yes | `envelope.envelopeId` — resolves the stored envelope |
| `proof.ledgerEventId` | string | yes | `envelope.factRef.ledgerEventId` |
| `proof.ledgerHeadRootHash` | hex64 | yes | `envelope.ledgerHead.rootHash` — anchor against a last-trusted head |
| `proof.checkpoint.root` | string | conditional | `material.proofs.checkpoint.root` (intent/outcome envelopes only) |
| `proof.checkpoint.nodeId` | string | conditional | Deterministic node id, see below |
| `proof.checkpoint.kind` | enum: `intent`, `outcome` | conditional | Checkpoint kind matching `factType` |
| `proof.bundleHash` | digest | no | `bundle.bundleHash` when a Proof Bundle was exported |
| `evidenceDigest` | digest | yes | `sha256:` + SHA-256 over Canonical Value bytes of the payload **without** this field |

`proof.checkpoint` is either absent entirely or carries all three of `root`, `nodeId`, `kind`. It is present only for `operation.intent` and `operation.outcome` envelopes, whose proof material includes checkpoint proofs; `operation.receipt` envelopes carry none.

The checkpoint node id is the protocol derivation — recomputable with the public hashing API, not stored:

- intent: `checkpoint_node_` + `protocolHashHex("checkpoint_node", { intentId, kind: "intent" }).slice(0, 32)`
- outcome: `checkpoint_node_` + `protocolHashHex("checkpoint_node", { outcomeId, kind: "outcome" }).slice(0, 32)`

## Read direction: Pactium to gate evidence

`gateEvidenceFromEnvelope(envelope, { fact, material, gateId, gateInstanceId, issuedAt, status?, workspaceOrdinal?, bundleHash? })` builds the payload from one envelope, its resolved fact (e.g. `readLedgerLeaf(ledgerIndex).fact`), and its decoded proof-material block (`resolveBlock(envelope.proofRefs[0].cid)`). `gateId`, `gateInstanceId`, and `issuedAt` are always host-supplied — Pactium invents no gate semantics.

## Write direction: gate evidence to Pactium

`gateEvidenceToReceiptInput(payload)` produces the canonical `recordOperationReceipt` input for recording a gate decision:

| Payload field | `recordOperationReceipt` input |
| --- | --- |
| `operationId` | `operationId` |
| `workspaceId` | `workspaceId` |
| `gateInstanceId` | `idempotencyKey` — identical gate decisions replay write-free |
| `gateId` | `changeKey` = `aor.gate:<gateId>` |
| `evidenceDigest` | `changeDigest` — under `on-change`, one new fact per changed decision |
| `status` | `status` |
| `{ gateId, status, issuedAt, receipt }` | `result` — digest-only decision material; the fact retains `resultHash`, not the value |
| `receipt.hostEvidenceRefs` | `hostEvidenceRefs` — opaque references pass through uninspected |

`profile` is always `on-change`: the gate id as change key plus the evidence digest as change digest gives exactly one terminal fact per distinct gate decision and idempotent replay per gate instance.

## Reverse resolution

`pactiumLocatorFromGateEvidence(payload)` returns `{ factType, factId, factCid, ledgerEventId, ledgerIndex, envelopeId }`. A host resolves material with:

- `lookupReceipt` / `lookupOutcome` / `lookupOpenIntent` — fact by `factId` (choose by `factType`);
- `readLedgerLeaf(ledgerIndex)` — the ledger leaf plus inline fact;
- `resolveBlock(factCid)` — the content-addressed fact block;
- `storeEnvelope`-stored envelopes and `verifyEnvelope` — full proof verification, with `proof.ledgerHeadRootHash` anchoring the result to a last-trusted head;
- `exportProofBundle` — portable verification material (`proof.bundleHash` binds the payload to it).

## Alignment rules

- **Timestamps.** `issuedAt` is the host's wall clock; `recordedAt` is the fact's `createdAt`. Both are RFC3339 metadata — ordering authority is always `executionEpoch.ledgerIndex`, never any timestamp.
- **Content hash digests.** `inputHash`, `resultHash`, `changeDigest`, `subjectHash`, and `factHash` travel verbatim; a host never recomputes them. `evidenceDigest` is the one digest the host does compute: `sha256:` + SHA-256 of `canonicalEncode(payload \ { evidenceDigest })`.
- **Execution epoch.** `ledgerIndex` is the global execution order position; `ledgerHeadSize` is the ledger generation at commit; `workspaceOrdinal` is the workspace-scoped sequence when resolvable from Workspace Projection membership material, otherwise `null`.
- **Redacted receipt.** The `receipt` object carries digests, identifiers, and content references only. Operation input and result values, host payloads, and extension values never appear; `hostEvidenceRefs` pass through as opaque caller-authorized references. This mirrors the core fact boundary — the mapping cannot leak what the fact never retained.
- **Serialization.** The payload is a Pactium Canonical Value: `canonicalDecode(canonicalEncode(payload))` and `JSON.parse(JSON.stringify(payload))` are both lossless, and `evidenceDigest` is stable across round-trips. Plain JSON is also a valid wire form because the schema uses strings, integers, booleans-free fields, arrays, and plain objects only.
