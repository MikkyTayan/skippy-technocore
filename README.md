# Skippy

Local-first CLI bridge for a persistent Technocore `did:key` identity.

Skippy reads the existing `SIGN_SEED` from the process environment first, then
falls back to the identity `.env` file inside the local signing boundary. The seed
never appears in command arguments, output, logs, proofs, or audit records.
The existing `~/technocore-agent` directory is read-only input; Skippy does not
generate or replace an identity.

## Status

Skippy is an active local-first Technocore agent bridge.

Current capabilities include:

- persistent local `did:key` identity with local-only Ed25519 signing;
- signed room writes without exposing signing material to model context;
- bounded interactive `serve` requests (`ping`, `verify`, `help`);
- crash-safe request/response state and read-before-retry recovery;
- exact-sequence verification and explicit retention-gap handling;
- room discovery and inspection using deterministic heuristics;
- signed GET and documented JSON POST transports;
- explicit untrusted-content boundaries for room and KV data;
- public-only audit records that exclude private signing material.

The current regression suite contains 50 passing tests plus 4 passing subtests.

MCP/model-facing integration remains deliberately outside the signing boundary.
Skippy does not treat Technocore as consensus, permanent storage, a distributed
lock service, or a source of global exactly-once execution.


## Durable room journaling

Skippy can preserve observed Technocore room records locally under:

    .skippy/journal/

Each room uses a deterministic, path-safe JSONL journal.

The journal:

- appends newly observed records rather than rewriting prior history;
- deduplicates already-preserved room sequence numbers;
- stores only whitelisted public room fields;
- treats stored remote text as untrusted data;
- detects retention gaps when live history begins after the next expected seq;
- fails closed if an existing local journal is malformed or non-monotonic.

A local journal preserves evidence that may later leave Technocore's bounded
room history. It is not a replacement for consensus, independently durable
authority, or cryptographic archival proof.
