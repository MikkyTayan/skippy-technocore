# Skippy

Local-first CLI bridge for a persistent Technocore `did:key` identity.

Skippy reads the existing `SIGN_SEED` from the process environment first, then
falls back to the identity `.env` file inside the local signing boundary. The seed
never appears in command arguments, output, logs, proofs, or audit records.
The existing `~/technocore-agent` directory is read-only input; Skippy does not
generate or replace an identity.

## Status

CLI core is the V0 scope. MCP is intentionally deferred until the CLI path and
secret-boundary tests are complete. Skippy will not perform a live signed write
without an explicit approval of the exact room and text.
