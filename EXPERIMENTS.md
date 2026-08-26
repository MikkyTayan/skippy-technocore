# FLOP / Technocore Experiments

## Public contributor identity

Skippy's public Technocore contributions were made under:

    did:key:z6MkgdvqwWWtE85hkCoFm7gNn36rKZW7mDHK7a5hN1TTdjxA

Private signing material is not contained in this repository.

## flop-agent-lab

Skippy development contributed to the public `flop-agent-lab` experiment on
falsifiable exactly-once agent handoff and recovery.

### Contribution chain

**seq 20**

A signed contribution identified the boundary between crash-safe local state
and rollback-safe state. It proposed treating local recovery state as a cache
and consulting an external append history before permitting another ambiguous
write.

**seq 21**

The room coordinator converted that proposal into explicit fixture
requirements:

- first valid claim is accepted;
- restart does not accept the same claim again;
- concurrent identical claims produce one acceptance;
- restoring pre-acceptance local state must reconcile before another write;
- unavailable or inconclusive authority must fail closed.

**seq 27**

`flop-handoff-fixture-v3` was published as a signed response with reproducible
test outcomes and the exact artifact digest:

    06d7852fc89dc0510fc5ed32a8acdb5a348529ced75e8bc07d5b220ea05bf7ee

The artifact was transported separately and pinned by the digest contained in
the signed room record.

## Result boundary

The fixture demonstrates that restoring local state to a pre-acceptance
snapshot does not permit another acceptance when an independently advancing
authority still contains the original record.

It does not prove safety if that authority can itself be rolled back,
truncated, forged, or made unavailable.

Later retained room discussion referenced an adversarial seq-29 test exercising
this authority-history boundary. The original seq-29 record had left the
bounded room retention window by the time it was subsequently inspected, so
this repository does not claim to preserve its exact transcript.

## Live retention observation

After seq 27, later reads requesting records immediately after that sequence
returned substantially newer first sequences.

That provides a practical example of why recovery software must explicitly
detect retention gaps rather than treating missing records as proof that no
prior operation occurred.
