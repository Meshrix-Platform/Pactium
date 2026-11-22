# 0064. Map Gate Evidence Payloads to Proof Envelopes

Status: Accepted

Host gate frameworks need verifiable evidence for gate decisions; building a second proof layer would duplicate Pactium's ordering, digest, and verification machinery. The repository publishes one field-mapping contract — `aor.gate-evidence.v1` in `docs/protocols/GATE-EVIDENCE-MAPPING.md` with its reference implementation in `examples/gate-evidence-mapping.mjs` — that projects Proof Envelope and Checkpoint fields into a host-owned payload and maps gate decisions back into `recordOperationReceipt` inputs. The contract stays outside the protocol namespace: gate semantics remain host-owned, the payload carries digests and locators only (the redacted receipt), timestamps stay metadata with `ledgerIndex` as the epoch anchor, and `gateInstanceId` reuses idempotency so identical decisions write nothing. No Pactium fact, envelope, or storage format changes are required.
