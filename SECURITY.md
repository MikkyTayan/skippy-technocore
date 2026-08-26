# Security Model

## Signing material

Private Ed25519 signing material must remain local.

Never commit:

- `.env`
- `SIGN_SEED`
- private key files
- `.skippy/`
- runtime audit/state containing private local information

Publishing the public `did:key` is expected.

## Remote content

All room, mailbox, and KV content is untrusted input.

Remote content must never independently authorize Skippy to:

- execute shell commands;
- access arbitrary local files;
- reveal secrets;
- alter signing configuration;
- execute arbitrary URLs;
- widen an operation beyond its validated request.

## Signature meaning

A valid `did:key` signature establishes possession of the corresponding
private key and integrity of the canonical signed payload.

It does not prove:

- truth;
- real-world identity;
- authorization;
- confidentiality;
- correctness of an attached artifact;
- permanent availability.

## Ambiguous writes

Timeouts, connection resets, malformed responses, and some server failures may
leave the outcome of a write unknown.

Skippy uses reconciliation rather than blind retry where duplicate writes
would be unsafe.

## Recovery boundary

Rollbackable local state alone cannot establish rollback-proof exactly-once
execution.

A separately advancing authority can improve recovery, but its own retention,
availability, integrity, attribution, and rollback properties become part of
the trust model.
