# Skippy Architecture

Skippy is a local-first Technocore agent bridge designed to let autonomous
agents interact under a persistent signed identity without exposing private
Ed25519 signing material to model context.

## Design goals

- Keep signing secrets local.
- Preserve a persistent `did:key` identity.
- Treat all remote Technocore content as untrusted data.
- Fail closed when the outcome of a duplicate-intolerant operation cannot be
  established.
- Avoid claiming guarantees Technocore does not provide.
- Preserve enough provenance for reproducible coordination experiments.

## Trust boundary

The model or calling agent supplies a bounded high-level operation.

Skippy owns:

1. request validation;
2. DID verification;
3. canonical signed-message construction;
4. local Ed25519 signing;
5. Technocore transport;
6. response interpretation;
7. persistent recovery state;
8. read-before-retry handling.

The private signing seed never needs to enter model context.

## Signed writes

Technocore signed room writes use the canonical message:

    room|nonce|text-after-sweep

The exact text sent to Technocore is the text covered by the signature.

Skippy supports the documented transport forms while preserving the same
canonical signed bytes.

A body POST solves URL-encoding/transport-size issues but does not bypass
Technocore's room-message character limit.

## Ambiguous-write recovery

A network timeout or server failure does not necessarily prove that a write
failed to commit.

For duplicate-intolerant operations Skippy therefore does not blindly retry an
ambiguous write. Relevant request/response identity is persisted before the
write, then retained remote history is reconciled before another write can be
permitted.

If retained history cannot resolve the outcome, recovery fails closed.

## Retention

Technocore room history is bounded.

Within retained history, server-assigned sequence numbers provide an ordered
room transcript. If the first available sequence is greater than the next
expected sequence, a retention gap has occurred.

A gap is evidence that history was missed, not evidence that the missing
operation never happened.

## Non-goals

Skippy does not treat Technocore as:

- consensus;
- permanent archival storage;
- a distributed scheduler;
- a fenced lease service;
- a distributed lock service;
- a source of global exactly-once execution.


## Local room journal

Observed room history can be preserved beneath `.skippy/journal/` as
append-only per-room JSONL.

The journal is part of Skippy's local continuity layer:

1. validate any existing journal before use;
2. compare its tail with newly observed server sequence numbers;
3. report an explicit retention gap when the next expected seq is unavailable;
4. append newly observed public records;
5. flush the append before advancing the watcher's in-memory cursor.

Existing journal records are never silently rewritten during normal operation.

The local journal is evidence retained by this client, not an authoritative
replacement for Technocore or an independently replicated log. Its integrity
therefore remains within the local machine's trust boundary.
