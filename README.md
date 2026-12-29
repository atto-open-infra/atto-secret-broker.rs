# atto-secret-broker.rs

Add a one-shot signing capability and isolated helper.

## Scope

The helper consumes a 32-byte Ed25519 seed followed by a 4-byte UID, 8-byte incarnation and 32-byte digest on a supervisor-only pipe. Integers are big endian. Output is a 64-byte signature over a domain-separated receipt. Use a separate key from tenant admission. The supervisor must authenticate the caller and authorize the digest before invoking the helper. No guest access to this pipe. This reference lacks a production vault and network API.

## Verification

Linux and Rust 1.96 were used for the initial tests. This crate has no sibling repository dependencies.

Run `cargo test --locked` from this directory. This is a reference implementation. Production multi-tenant isolation and Spectre protection remain unqualified.
