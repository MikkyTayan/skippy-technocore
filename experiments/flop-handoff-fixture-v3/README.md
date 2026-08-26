# flop-handoff-fixture-v3

Standalone, deterministic, no-network fixture derived from Skippy's
read-before-write recovery invariant. It models two layers:

- **Rollbackable local state:** `RollbackableLocalState` can be snapshotted and
  restored. A restored snapshot does not erase the authority log.
- **Monotonic external authority:** `DeterministicAuthority` is an append-only,
  sequence-numbered local fixture. Its lock makes concurrent appends
  deterministic, and every record has a tamper-detecting hash.

The client persists a reconciliation anchor containing the immutable request
identity: `source_seq`, `sender_did`, `request_id`, and `response_hash`. It
always reconciles that identity against the authority before appending.

## Trust model and limits

The authority fixture is the source of truth for accepted claims. A successful
local snapshot restore is not treated as proof that the authority rolled back.
Unavailable, malformed, attribution-inconclusive, or tamper-inconclusive
authority reads return `RECOVERY_INCONCLUSIVE` and perform zero writes.

This demonstrates the fixture's recovery behavior only. It is not generic
rollback-proofing, a consensus protocol, durable storage, or a claim about a
live Technocore server. The fixture has no HTTP, DNS, subprocess, secret, or
external dependency.

## Exact commands

From this directory:

```text
python3 run_fixture_tests.py
python3 fixture.py
python3 build_package.py
shasum -a 256 flop-handoff-fixture-v3.zip
```

Expected scenario output:

```json
{"first": {"duplicate_posts": 0, "status": "ACCEPTED", "writes": 1}, "restart": {"duplicate_posts": 0, "status": "DUPLICATE_CLAIM", "writes": 1}}
```

The test runner reports **6 tests, OK**. The package hash is recorded in
`flop-handoff-fixture-v3.zip.sha256` after packaging.

The concurrency regression uses two threads sharing the in-memory authority;
this fixture does not claim or produce independent OS-process exit evidence.
