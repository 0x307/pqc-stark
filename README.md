# pqc-stark

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

Research candidate for **authorization of sealed record bytes against a public eligibility root** (`H4`), using Plonky3 BabyBear FRI STARK proofs. It builds on `pqc-kem`, `pqc-certs` and `pqc-sig`. See [`PARAMETER_SHEET.md`](PARAMETER_SHEET.md) for field, FRI, grinding, and wire-size budgets.

## What the crate provides

1. The holder generates a dedicated random secret (`CredentialSecret`). An issuer assigns it a slot in a 256-leaf `CredentialTree` (sharded forests up to `MAX_FOREST_SHARDS`).
2. Governance signs a `Checkpoint` containing `(scope, root, revision, valid_from_height, valid_until_height)` with `ML-DSA-65` and `SLH-DSA-SHAKE-192f`, ratified by an independent witness quorum (`WitnessQuorumAttestation`) that recomputes `root` and `revision` from the issuer's PII-free `AuditedRoster` (`H2`, `H3`).
3. Outside the ZK circuit, the holder seals payload bytes using `SealedRecord` (`ML-KEM-768` + `pqc-certs` `KMAC256` KEM combiner + `XChaCha20-Poly1305` with `Scope` AAD). Inside the circuit, the proof shows knowledge of `secret` such that its `LEAF` commitment opens to `statement.root` and produces `statement.nullifier` (per `(secret, scope)`) and `statement.authorization` (per `(secret, scope, statement.ciphertext_digest)`).
4. A verifier checks `statement.ciphertext_digest == record.digest()` and runs `pqc_stark::verify` with a deterministic `verifier_config()` that needs no OS entropy (`H1`). Enforcing single use of nullifiers and storing records is the application's job.

Compile without the `prover` feature (`default-features = false`) for the deterministic verifier-only API.

## Build and test

~~~powershell
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo check --no-default-features
~~~

`AuditedRoster::verify_against_checkpoint` lets independent witnesses check the PII-free `(commitment, revoked)` slot list before signing (`H3`).

Wire and domain identifiers (`PROGRAM`, the `AETHEL_ZK_*` transcript labels and the `aethel-zk` signing context) are kept from earlier releases so existing proofs and signatures stay valid.

## Qualification boundary (`H4`, `M4`)

- **What is proved:** Knowledge of an unrevoked `CredentialSecret` in `statement.root`, plus deterministic derivation of `statement.nullifier` for `statement.scope` and `statement.authorization` for `(statement.scope, statement.ciphertext_digest)`, accompanied by an outer check that `statement.ciphertext_digest == record.digest()`.
- **What is NOT proved by the ZK statement:** Plaintext format or validity, whether any key can decrypt `SealedRecord`, or which `ML-KEM-768` recipient key was used to encapsulate (`SealedRecord::seal` encrypts to one caller-chosen recipient key, which is an outer helper property, not an in-circuit predicate).
- **Epoch nullifier correlation (`M4`):** `nullifier` depends on `(secret, chain, policy, epoch)` and intentionally omits `ciphertext_digest` to enforce one-shot eligibility per epoch. If a holder generates and submits two proofs for different ciphertexts in the same `(chain, policy, epoch)`, both carry the **same** `nullifier` and observers seeing the rejected duplicate learn those two attempts came from the same eligible credential.
- **Out-of-band metadata:** Network addresses, packet sizes, submission timing, and issuer knowledge of `(pairwise_subject, commitment)` at enrollment remain outside the ZK proof's guarantee.
- **Research candidate status:** Formal soundness derivation of the custom AIR linking constraints and Plonky3 `0.5.2` `HidingFriPcs` parameters remains an open audit requirement prior to production deployment.
