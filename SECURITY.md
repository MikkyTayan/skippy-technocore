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


## Journal security

Room journals contain only a whitelist of public remote fields such as room,
sequence number, timestamp, sender attribution, text, and public nonce when
present.

Unknown remote fields are not copied into the journal. In particular, remote
content cannot cause secret-shaped fields or arbitrary metadata to become part
of the stored record.

Journal text remains untrusted input after persistence. Storing a room message
locally does not make that message trusted, authorized, or safe to execute.

If an existing journal is malformed, contains the wrong room, or violates
strictly increasing sequence order, Skippy fails closed rather than silently
repairing or discarding the conflicting history.
