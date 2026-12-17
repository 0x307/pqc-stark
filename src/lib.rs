//! Candidate private-record authorization proofs. See README for the trust boundary.
mod backend;
pub mod record;

use p3_baby_bear::{BabyBear, default_babybear_poseidon2_24};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;
use serde::{Deserialize, Serialize};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PROGRAM: &str = "aethel/private-record/babybear-fri/v1";
pub const DEPTH: usize = 8;
pub const SHARD_CAPACITY: usize = 1 << DEPTH;
pub const MAX_FOREST_SHARDS: usize = 64;
pub const COMMIT_POW_BITS: usize = 8;
pub const QUERY_POW_BITS: usize = 12;
/// Hard STARK proof wire cap (320 KiB), strictly bounded below the command and relay caps.
pub const MAX_PROOF_BYTES: usize = 320 * 1024;
/// Command wire cap (448 KiB) a carrying protocol must allow for a STARK proof plus sealed record.
pub const V3_MAX_COMMAND_WIRE_BYTES: usize = 448 * 1024;
/// Cross-layer oblivious relay payload cap (512 KiB) for transport wrapping of V3/messaging envelopes.
pub const RELAY_MAX_PAYLOAD_BYTES: usize = 512 * 1024;

const _: () = assert!(
    MAX_PROOF_BYTES < V3_MAX_COMMAND_WIRE_BYTES
        && V3_MAX_COMMAND_WIRE_BYTES < RELAY_MAX_PAYLOAD_BYTES
);
pub type Digest = [u32; 8];
const MODULUS: u32 = 2_013_265_921;
const LEAF: u32 = 1;
const NULLIFIER: u32 = 2;
const RECORD: u32 = 3;
const NODE: u32 = 4;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid public statement, proof, or witness")]
    Invalid,
    #[error("credential tree capacity or slot exceeded")]
    Capacity,
    #[error("operating system entropy unavailable")]
    Entropy,
    #[error("internal STARK verifier fault")]
    VerifierInternal,
    #[error("record or nullifier already committed")]
    AlreadyUsed,
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
}

/// Local credential secret. Provision a separate secret for this application.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CredentialSecret(Digest);

impl CredentialSecret {
    /// Construct a `CredentialSecret` deterministically from 8 canonical BabyBear field limbs
    /// (does not link or touch OS entropy; useful for deterministic tests or caller-managed RNG).
    pub fn from_limbs(limbs: Digest) -> Result<Self, Error> {
        if !canonical(&limbs) || limbs == [0; 8] {
            return Err(Error::Invalid);
        }
        Ok(Self(limbs))
    }

    #[cfg(feature = "prover")]
    pub fn generate() -> Result<Self, Error> {
        use rand::TryRng;
        let mut rng = rand::rngs::SysRng;
        let mut limbs = zeroize::Zeroizing::new([0; 8]);
        for limb in limbs.iter_mut() {
            loop {
                let value = rng.try_next_u32().map_err(|_| Error::Entropy)? & 0x7fff_ffff;
                if value < MODULUS {
                    *limb = value;
                    break;
                }
            }
        }
        Ok(Self(*limbs))
    }

    pub fn commitment(&self) -> Digest {
        hash(LEAF, self.0, [0; 8])
    }
}

/// The relying application constructs this scope from an authenticated policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub chain: [u8; 32],
    pub policy: [u8; 32],
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub scope: Scope,
    pub root: Digest,
    pub ciphertext_digest: [u8; 32],
    pub nullifier: Digest,
    pub authorization: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u16,
    pub program: String,
    pub statement: Statement,
    pub proof: Vec<u8>,
}

pub struct Membership {
    #[cfg(feature = "prover")]
    slot: u8,
    #[cfg(feature = "prover")]
    siblings: [Digest; DEPTH],
}

pub struct CredentialTree {
    layers: Vec<Vec<Digest>>,
}

impl CredentialTree {
    /// Slots are allocated by the issuer. Clearing a slot revokes its credential.
    pub fn from_slots(slots: &[Option<Digest>]) -> Result<Self, Error> {
        if slots.len() > 1 << DEPTH {
            return Err(Error::Capacity);
        }
        let mut leaves = vec![[0; 8]; 1 << DEPTH];
        for (leaf, item) in leaves.iter_mut().zip(slots) {
            if let Some(commitment) = item {
                if *commitment == [0; 8] || !canonical(commitment) {
                    return Err(Error::Invalid);
                }
                *leaf = *commitment;
            }
        }
        let mut layers = vec![leaves];
        for _ in 0..DEPTH {
            let next = layers
                .last()
                .unwrap()
                .chunks_exact(2)
                .map(|pair| hash(NODE, pair[0], pair[1]))
                .collect();
            layers.push(next);
        }
        Ok(Self { layers })
    }

    pub fn root(&self) -> Digest {
        self.layers[DEPTH][0]
    }

    pub fn membership(&self, slot: u8, commitment: Digest) -> Result<Membership, Error> {
        if commitment == [0; 8] || self.layers[0][slot as usize] != commitment {
            return Err(Error::Invalid);
        }
        Ok(Membership {
            #[cfg(feature = "prover")]
            slot,
            #[cfg(feature = "prover")]
            siblings: std::array::from_fn(|i| self.layers[i][((slot as usize) >> i) ^ 1]),
        })
    }
}

/// Multi-shard Merkle forest of up to [`MAX_FOREST_SHARDS`] (`64`) independent 256-slot
/// [`CredentialTree`]s (16,384 total credentials), breaking the single-tree 256-slot ceiling
/// without modifying the `DEPTH = 8` Plonky3 AIR geometry.
pub struct ShardedCredentialForest {
    shards: Vec<CredentialTree>,
}

impl ShardedCredentialForest {
    /// Build a sharded forest from an arbitrarily sized slice up to `MAX_FOREST_SHARDS * 256` slots.
    pub fn from_slots(slots: &[Option<Digest>]) -> Result<Self, Error> {
        if slots.is_empty() || slots.len() > MAX_FOREST_SHARDS * SHARD_CAPACITY {
            return Err(Error::Capacity);
        }
        let mut shards = Vec::with_capacity(slots.len().div_ceil(SHARD_CAPACITY));
        for chunk in slots.chunks(SHARD_CAPACITY) {
            shards.push(CredentialTree::from_slots(chunk)?);
        }
        Ok(Self { shards })
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn shard_roots(&self) -> Vec<Digest> {
        self.shards.iter().map(CredentialTree::root).collect()
    }

    /// Canonical SHA3-256 commitment over all ordered shard roots for witness/checkpoint binding.
    pub fn forest_root(&self) -> [u8; 32] {
        use sha3::{Digest as Sha3Digest, Sha3_256};
        let mut h = Sha3_256::new();
        Sha3Digest::update(&mut h, b"AETHEL_ZK_SHARDED_FOREST_V1");
        Sha3Digest::update(&mut h, (self.shards.len() as u32).to_be_bytes());
        for (idx, shard) in self.shards.iter().enumerate() {
            Sha3Digest::update(&mut h, (idx as u32).to_be_bytes());
            for limb in shard.root() {
                Sha3Digest::update(&mut h, limb.to_be_bytes());
            }
        }
        h.finalize().into()
    }

    /// Resolve a global slot index `global_slot` (`0..16384`) into `(shard_index, shard_root, Membership)`.
    pub fn membership_global(
        &self,
        global_slot: usize,
        commitment: Digest,
    ) -> Result<(usize, Digest, Membership), Error> {
        let shard_idx = global_slot / SHARD_CAPACITY;
        let local_slot = (global_slot % SHARD_CAPACITY) as u8;
        let shard = self.shards.get(shard_idx).ok_or(Error::Capacity)?;
        let membership = shard.membership(local_slot, commitment)?;
        Ok((shard_idx, shard.root(), membership))
    }
}

fn canonical(value: &Digest) -> bool {
    value.iter().all(|limb| *limb < MODULUS)
}

fn hash_input(tag: u32, left: Digest, right: Digest) -> [BabyBear; 24] {
    let mut row = [BabyBear::ZERO; 24];
    row[..8].copy_from_slice(&left.map(BabyBear::from_u32));
    row[8..16].copy_from_slice(&right.map(BabyBear::from_u32));
    row[16] = BabyBear::from_u32(tag);
    row
}

fn hash(tag: u32, left: Digest, right: Digest) -> Digest {
    let output = default_babybear_poseidon2_24().permute(hash_input(tag, left, right));
    std::array::from_fn(|i| output[i].as_canonical_u32())
}

fn context(scope: &Scope, record: Option<&[u8; 32]>) -> Digest {
    let mut input = Shake256::default();
    input.update(b"AETHEL_ZK_PRIVATE_RECORD_V1");
    input.update(&scope.chain);
    input.update(&scope.policy);
    input.update(&scope.epoch.to_be_bytes());
    if let Some(record) = record {
        input.update(record);
    }
    let mut reader = input.finalize_xof();
    std::array::from_fn(|_| {
        loop {
            let mut bytes = [0; 4];
            reader.read(&mut bytes);
            let limb = u32::from_le_bytes(bytes) & 0x7fff_ffff;
            if limb < MODULUS {
                break limb;
            }
        }
    })
}

pub fn verify(envelope: &Envelope) -> Result<(), Error> {
    if envelope.version != 1
        || envelope.program != PROGRAM
        || envelope.proof.len() > MAX_PROOF_BYTES
        || !canonical(&envelope.statement.root)
        || !canonical(&envelope.statement.nullifier)
        || !canonical(&envelope.statement.authorization)
    {
        return Err(Error::Invalid);
    }
    backend::verify(envelope)
}

#[cfg(feature = "prover")]
pub fn prove(
    secret: &CredentialSecret,
    path: &Membership,
    scope: Scope,
    ciphertext_digest: [u8; 32],
) -> Result<Envelope, Error> {
    let mut node = secret.commitment();
    for (level, sibling) in path.siblings.iter().enumerate() {
        node = if path.slot & (1 << level) == 0 {
            hash(NODE, node, *sibling)
        } else {
            hash(NODE, *sibling, node)
        };
    }
    let statement = Statement {
        nullifier: hash(NULLIFIER, secret.0, context(&scope, None)),
        authorization: hash(RECORD, secret.0, context(&scope, Some(&ciphertext_digest))),
        scope,
        root: node,
        ciphertext_digest,
    };
    let proof = backend::prove(secret, path, &statement)?;
    Ok(Envelope {
        version: 1,
        program: PROGRAM.to_owned(),
        statement,
        proof,
    })
}
