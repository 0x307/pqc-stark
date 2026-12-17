# `pqc-stark` Parameter & Security Budget Sheet (`aethel/private-record/babybear-fri/v1`)

> **Status:** Research candidate parameter sheet (`M1`, `M2`, `M6`). Independent formal cryptanalysis of the custom AIR linking constraints and Plonky3 `0.5.2` `HidingFriPcs` configuration remains required prior to production qualification.

---

## 1. Field, Hash & Transcript Parameters

| Parameter | Value | Rationale / Notes |
| :--- | :--- | :--- |
| **Program Identifier** | `"aethel/private-record/babybear-fri/v1"` | Exact string checked in `pqc_stark::verify` and committed into Fiat-Shamir challenger seed |
| **Base Field ($\mathbb{F}_p$)** | `BabyBear` ($p = 2^{31} - 2^{27} + 1 = 2\,013\,265\,921$) | 31-bit Monty prime; all public `Digest` limbs (`[u32; 8]`) checked `< p` (`canonical()`) |
| **Challenge Extension ($\mathbb{E}$)** | `BinomialExtensionField<BabyBear, 4>` ($p^4 \approx 2^{123.7}$) | ~123.7-bit extension field for DEEP/FRI folding challenges |
| **In-Circuit Permutation** | Width-24 `Poseidon2` (`S-box` degree 7, 4 initial + 4 final external full rounds, 21 internal partial rounds) | Uses `p3-baby-bear 0.5.2` `BABYBEAR_POSEIDON2_RC_24_*` constants identically in native `hash()` and circuit `Poseidon2Air` |
| **Merkle & Fiat-Shamir Hash** | `KeccakF` (`PaddingFreeSponge<KeccakF, 25, 17, 4>` / `Keccak256Hash`) | Pure symmetric hash-based; post-quantum collision/preimage assumptions |
| **Trace Geometry** | `ROWS = 16` ($2^4$), `degree_bits = 5` (with hiding PCS), active semantic rows `0..=10` (`LEAF`, `NULLIFIER`, `RECORD`, + `DEPTH = 8` Merkle path rows) | Padding rows `11..=15` (`M6`) constrain `input[0..24] == 0`, `direction == 0`, and `leaf[0..8] == 0` |
| **Empty-Slot Assumption** | Unallocated / revoked `CredentialTree` leaves are `[0u32; 8]` | Soundness against proving an empty slot assumes negligible probability of finding `s` such that `Poseidon2(s || 0^8 || LEAF)[0..8] == 0^8` |

---

## 2. Hiding FRI & Grinding Budget (`M1`)

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| **`log_blowup`** | `3` (blowup factor $\rho^{-1} = 8$, rate $\rho = 1/8$) | Classical Johnson/unique-decoding query decay $\approx 3$ bits per query ($44 \times 3 = 132$ bits before grinding; conjectured proximity-gap target ~128 bits, subject to independent formal derivation) |
| **`num_queries`** | `44` | Fixed in both `verifier_config()` and `prover_config()` |
| **`commit_proof_of_work_bits`** | `8` (`COMMIT_POW_BITS = 8`) | Adds $2^8$ Keccak grinding work during FRI commit phases (nonzero commit PoW) |
| **`query_proof_of_work_bits`** | `12` (`QUERY_POW_BITS = 12`) | Adds $2^{12}$ Keccak grinding work (~0.4 ms client cost) to raise adversarial transcript grinding cost by $4\,096\times$ |
| **Witness & PCS Blinding** | `MerkleTreeHidingMmcs` (`RANDOM_ELEMS = 4`) + `HidingFriPcs` (`added_bits = 4`) | Prover samples fresh `ChaCha20Rng` seeds from `SysRng` (feature-gated behind `prover`); verifier-only builds (`--no-default-features`) drop the direct `rand`/`SysRng`/`OsRng` prover dependency and use deterministic zero-seeded `verifier_config()` (`H1`), though transitive crypto/Plonky3 crates still pull `getrandom`/`rand` into the dependency graph |

---

## 3. Wire Size & Verifier Resource Caps (`M2`)

| Layer | Constant | Limit | Measured Typical (`--release`) |
| :--- | :--- | :--- | :--- |
| **`pqc-stark` Proof Envelope** | `pqc_stark::MAX_PROOF_BYTES` | **`320 KiB` (`327,680` B)** | `234.21 KiB` (`239,826` B) |
| **`pqc-stark` Sealed Payload** | `pqc_stark::record::MAX_PLAINTEXT` | **`64 KiB` (`65,536` B)** | `1,088` B `ML-KEM-768` + `24` B nonce + payload + `16` B tag |
| **Carrying command wire** | `pqc_stark::V3_MAX_COMMAND_WIRE_BYTES` | **`448 KiB` (`458,752` B)** | Proof plus sealed record must fit; relay cap `512 KiB` (`RELAY_MAX_PAYLOAD_BYTES`) |
| **Verifier CPU Cost** | Single `pqc_stark::verify` (`x86_64`, `--release`) | — | `2.87 ms` per proof (`6.32 ms` client prove + `ML-KEM-768` seal) |
