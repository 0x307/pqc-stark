//! Sealed payloads, signed eligibility checkpoints, audited rosters and witness quorums.
use crate::{CredentialTree, Digest, Error, Scope};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use pqc_certs::profile::{KemKdfRole, Transcript, kmac256_kem_kdf};
use pqc_kem::{
    fips203::MlKem768Keypair,
    types::{KemAlgorithm, KemCiphertext, KemPublicKey},
};
use pqc_sig::{
    dual::{DualPolicy, DualPublicKey, DualSignature},
    role::{SignerRole, SigningContext},
};
#[cfg(feature = "prover")]
use rand08::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroizing;

pub const MAX_PLAINTEXT: usize = 64 * 1024;
const POLICY: DualPolicy = DualPolicy::PureShakeLevel3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRecord {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

fn scope_transcript(domain: &[u8], scope: &Scope) -> Transcript {
    let mut t = Transcript::new(domain);
    t.append_bytes(b"chain", &scope.chain);
    t.append_bytes(b"policy", &scope.policy);
    t.append_u64(b"epoch", scope.epoch);
    t
}

impl SealedRecord {
    fn validate(&self) -> Result<(), Error> {
        if self.kem_ciphertext.len() != 1088
            || !(16..=MAX_PLAINTEXT + 16).contains(&self.ciphertext.len())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<[u8; 32], Error> {
        self.validate()?;
        let mut t = Transcript::new(b"AETHEL_ZK_SEALED_RECORD_V1");
        t.append_bytes(b"kem", &self.kem_ciphertext);
        t.append_bytes(b"nonce", &self.nonce);
        t.append_bytes(b"ciphertext", &self.ciphertext);
        Ok(Sha3_256::digest(t.as_bytes()).into())
    }

    #[cfg(feature = "prover")]
    pub fn seal(recipient: &KemPublicKey, scope: &Scope, plaintext: &[u8]) -> Result<Self, Error> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::Invalid);
        }
        let (ct, secret) =
            MlKem768Keypair::encapsulate(&mut OsRng, recipient).map_err(|_| Error::Invalid)?;
        let aad = scope_transcript(b"AETHEL_ZK_RECORD_AAD_V1", scope);
        let key = derive_key(secret.as_bytes(), recipient, &ct.bytes, aad.as_bytes());
        let mut nonce = [0; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Entropy)?;
        let ciphertext = XChaCha20Poly1305::new((&*key).into())
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::Invalid)?;
        Ok(Self {
            kem_ciphertext: ct.bytes,
            nonce,
            ciphertext,
        })
    }

    pub fn open(
        &self,
        recipient: &MlKem768Keypair,
        scope: &Scope,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate()?;
        let ct = KemCiphertext::new(KemAlgorithm::MlKem768, self.kem_ciphertext.clone());
        let secret = recipient.decapsulate(&ct).map_err(|_| Error::Invalid)?;
        let aad = scope_transcript(b"AETHEL_ZK_RECORD_AAD_V1", scope);
        let key = derive_key(
            secret.as_bytes(),
            &recipient.public_key(),
            &ct.bytes,
            aad.as_bytes(),
        );
        Ok(Zeroizing::new(
            XChaCha20Poly1305::new((&*key).into())
                .decrypt(
                    (&self.nonce).into(),
                    Payload {
                        msg: &self.ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| Error::Invalid)?,
        ))
    }
}

fn derive_key(
    secret: &[u8],
    recipient: &KemPublicKey,
    ciphertext: &[u8],
    aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    kmac256_kem_kdf(
        secret,
        KemAlgorithm::MlKem768.as_str(),
        &recipient.bytes,
        ciphertext,
        KemKdfRole::Initiator,
        aad,
        b"AETHEL_ZK_RECORD_KEY_V1",
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub scope: Scope,
    pub revision: u64,
    pub root: Digest,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
}

impl Checkpoint {
    pub fn signing_context() -> SigningContext<'static> {
        SigningContext::new(
            "aethel-zk",
            1,
            "private-record",
            SignerRole::GovernanceIssuer,
            "eligibility-checkpoint",
        )
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut t = scope_transcript(b"AETHEL_ZK_ELIGIBILITY_V1", &self.scope);
        t.append_u64(b"revision", self.revision);
        t.append_u64(b"from-height", self.valid_from_height);
        t.append_u64(b"until-height", self.valid_until_height);
        t.append_bytes(b"root", &digest_bytes(&self.root));
        t.as_bytes().to_vec()
    }
}

/// Public, PII-free slot commitment entry exported by an issuer so independent eligibility
/// witnesses can recompute both the active Merkle `root` and tombstone-derived `revision` (`H3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RosterSlot {
    pub commitment: Digest,
    pub revoked: bool,
}

/// Public commitment roster verified by witnesses before ratifying an authority [`Checkpoint`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditedRoster {
    pub chain: [u8; 32],
    pub policy: [u8; 32],
    pub slots: Vec<RosterSlot>,
}

impl AuditedRoster {
    /// Independently recomputes the tombstone-derived `revision` and `CredentialTree` Merkle `root`
    /// from `self.slots` (verifying every active and tombstoned commitment is canonical and unique)
    /// and checks exact equality against `checkpoint` (`H3`).
    pub fn verify_against_checkpoint(&self, checkpoint: &Checkpoint) -> Result<(), Error> {
        if self.chain != checkpoint.scope.chain || self.policy != checkpoint.scope.policy {
            return Err(Error::Invalid);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut derived_revision = 0u64;
        let mut all_commitments = Vec::with_capacity(self.slots.len());
        let mut active_commitments = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            if !seen.insert(slot.commitment) {
                return Err(Error::Invalid);
            }
            derived_revision = derived_revision
                .checked_add(if slot.revoked { 2 } else { 1 })
                .ok_or(Error::Invalid)?;
            all_commitments.push(Some(slot.commitment));
            active_commitments.push((!slot.revoked).then_some(slot.commitment));
        }
        // Validate tombstoned commitments as well as active ones:
        CredentialTree::from_slots(&all_commitments)?;
        let active_tree = CredentialTree::from_slots(&active_commitments)?;
        if derived_revision == 0
            || derived_revision != checkpoint.revision
            || active_tree.root() != checkpoint.root
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Single witness attestation signing a `(Checkpoint, AuditedRoster)` digest pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessAttestation {
    pub witness_id: String,
    pub witness_pk: DualPublicKey,
    pub signature: DualSignature,
}

/// Threshold `M-of-N` witness quorum attestation binding an authority [`Checkpoint`] and
/// its verified [`AuditedRoster`] (plus optional sharded forest root) so no single issuer can
/// silently equivocate eligibility roots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessQuorumAttestation {
    pub checkpoint: Checkpoint,
    pub roster_digest: [u8; 32],
    pub forest_root: Option<[u8; 32]>,
    pub attestations: Vec<WitnessAttestation>,
}

impl WitnessQuorumAttestation {
    pub fn signing_context() -> SigningContext<'static> {
        SigningContext::new(
            "aethel-zk",
            1,
            "private-record",
            SignerRole::GovernanceIssuer,
            "witness-quorum-checkpoint",
        )
    }

    pub fn roster_digest(roster: &AuditedRoster) -> [u8; 32] {
        let mut t = Transcript::new(b"AETHEL_ZK_AUDITED_ROSTER_DIGEST_V1");
        t.append_bytes(b"chain", &roster.chain);
        t.append_bytes(b"policy", &roster.policy);
        t.append_u64(b"slot_count", roster.slots.len() as u64);
        for slot in &roster.slots {
            t.append_bytes(b"commitment", &digest_bytes(&slot.commitment));
            t.append_u64(b"revoked", u64::from(slot.revoked));
        }
        Sha3_256::digest(t.as_bytes()).into()
    }

    pub fn signing_bytes(
        checkpoint: &Checkpoint,
        roster_digest: &[u8; 32],
        forest_root: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let mut t = Transcript::new(b"AETHEL_ZK_WITNESS_QUORUM_V1");
        t.append_bytes(b"checkpoint", &checkpoint.signing_bytes());
        t.append_bytes(b"roster_digest", roster_digest);
        if let Some(fr) = forest_root {
            t.append_bytes(b"forest_root", fr);
        }
        t.as_bytes().to_vec()
    }

    /// Verify that:
    /// 1. `roster` matches `self.checkpoint` (`AuditedRoster::verify_against_checkpoint`),
    /// 2. `self.roster_digest` equals `Self::roster_digest(roster)`, and
    /// 3. At least `threshold` distinct authorized witnesses in `authorized_witnesses` produced
    ///    valid `DualPolicy::PureShakeLevel3` signatures over `Self::signing_bytes(...)`.
    pub fn verify_quorum(
        &self,
        roster: &AuditedRoster,
        authorized_witnesses: &[DualPublicKey],
        threshold: usize,
    ) -> Result<(), Error> {
        if threshold == 0 || threshold > authorized_witnesses.len() {
            return Err(Error::Invalid);
        }
        roster.verify_against_checkpoint(&self.checkpoint)?;
        let expected_roster_digest = Self::roster_digest(roster);
        if self.roster_digest != expected_roster_digest {
            return Err(Error::Invalid);
        }
        let msg = Self::signing_bytes(
            &self.checkpoint,
            &self.roster_digest,
            self.forest_root.as_ref(),
        );
        let ctx = Self::signing_context();
        let allowed_set: std::collections::BTreeSet<Vec<u8>> = authorized_witnesses
            .iter()
            .map(DualPublicKey::to_bytes)
            .collect();
        let mut seen_witnesses = std::collections::BTreeSet::new();
        let mut valid_count = 0usize;
        for att in &self.attestations {
            let pk_bytes = att.witness_pk.to_bytes();
            if !allowed_set.contains(&pk_bytes) || !seen_witnesses.insert(pk_bytes) {
                return Err(Error::Invalid);
            }
            att.witness_pk
                .verify_for_role(POLICY, &ctx, &msg, &att.signature)
                .map_err(|_| Error::Invalid)?;
            valid_count += 1;
        }
        if valid_count < threshold {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

fn digest_bytes(digest: &Digest) -> [u8; 32] {
    std::array::from_fn(|i| digest[i / 4].to_be_bytes()[i % 4])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CredentialSecret, Envelope, MAX_PROOF_BYTES, PROGRAM, Statement, verify};

    #[test]
    fn audited_roster_recomputes_tombstone_revision_and_merkle_root() {
        let scope = Scope {
            chain: [7; 32],
            policy: [8; 32],
            epoch: 3,
        };
        let c1 = CredentialSecret::from_limbs([1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap()
            .commitment();
        let c2 = CredentialSecret::from_limbs([9, 10, 11, 12, 13, 14, 15, 16])
            .unwrap()
            .commitment();
        let tree = CredentialTree::from_slots(&[None, Some(c2)]).unwrap();
        let checkpoint = Checkpoint {
            scope: scope.clone(),
            revision: 3, // c1 revoked (2) + c2 active (1)
            root: tree.root(),
            valid_from_height: 1,
            valid_until_height: 10,
        };
        let roster = AuditedRoster {
            chain: scope.chain,
            policy: scope.policy,
            slots: vec![
                RosterSlot {
                    commitment: c1,
                    revoked: true,
                },
                RosterSlot {
                    commitment: c2,
                    revoked: false,
                },
            ],
        };
        roster.verify_against_checkpoint(&checkpoint).unwrap();

        // Forged root fails closed (H3)
        let mut forged_root = checkpoint.clone();
        forged_root.root[0] ^= 1;
        assert!(roster.verify_against_checkpoint(&forged_root).is_err());

        // Mismatched revision fails closed
        let mut wrong_rev = checkpoint.clone();
        wrong_rev.revision = 2;
        assert!(roster.verify_against_checkpoint(&wrong_rev).is_err());

        // Duplicate commitment in roster fails closed
        let duplicate = AuditedRoster {
            chain: scope.chain,
            policy: scope.policy,
            slots: vec![
                RosterSlot {
                    commitment: c2,
                    revoked: true,
                },
                RosterSlot {
                    commitment: c2,
                    revoked: false,
                },
            ],
        };
        assert!(duplicate.verify_against_checkpoint(&checkpoint).is_err());
    }

    #[test]
    fn deterministic_verifier_rejects_oversized_and_malformed_envelopes_without_entropy() {
        let scope = Scope {
            chain: [1; 32],
            policy: [2; 32],
            epoch: 1,
        };
        let statement = Statement {
            scope,
            root: [1; 8],
            ciphertext_digest: [9; 32],
            nullifier: [2; 8],
            authorization: [3; 8],
        };
        let oversized = Envelope {
            version: 1,
            program: PROGRAM.into(),
            statement: statement.clone(),
            proof: vec![0u8; MAX_PROOF_BYTES + 1],
        };
        assert!(matches!(verify(&oversized), Err(Error::Invalid)));

        let malformed = Envelope {
            version: 1,
            program: PROGRAM.into(),
            statement,
            proof: vec![0xde, 0xad, 0xbe, 0xef],
        };
        assert!(matches!(verify(&malformed), Err(Error::Invalid)));
    }

    #[test]
    fn sharded_credential_forest_exceeds_256_slot_cap() {
        let mut slots = Vec::with_capacity(300);
        let mut creds = Vec::with_capacity(300);
        for i in 1u32..=300 {
            let secret = CredentialSecret::from_limbs([i, i + 1, i + 2, 4, 5, 6, 7, 8]).unwrap();
            slots.push(Some(secret.commitment()));
            creds.push(secret);
        }
        let forest = crate::ShardedCredentialForest::from_slots(&slots).unwrap();
        assert_eq!(forest.shard_count(), 2);
        let (shard_idx, shard_root, _membership) = forest
            .membership_global(280, creds[280].commitment())
            .unwrap();
        assert_eq!(shard_idx, 1);
        assert_eq!(shard_root, forest.shard_roots()[1]);
        assert_ne!(forest.forest_root(), [0u8; 32]);
    }

    #[cfg(feature = "prover")]
    #[test]
    fn witness_quorum_attestation_enforces_threshold_and_rejects_duplicates() {
        use pqc_sig::dual::DualSigner;
        let mut rng = rand08::rngs::OsRng;
        let w1 = DualSigner::generate_ml_dsa_65_shake_192f(&mut rng, "w1-lat", "w1-hash").unwrap();
        let w2 = DualSigner::generate_ml_dsa_65_shake_192f(&mut rng, "w2-lat", "w2-hash").unwrap();
        let w3 = DualSigner::generate_ml_dsa_65_shake_192f(&mut rng, "w3-lat", "w3-hash").unwrap();

        let scope = Scope {
            chain: [7; 32],
            policy: [8; 32],
            epoch: 1,
        };
        let c1 = CredentialSecret::from_limbs([1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap()
            .commitment();
        let tree = CredentialTree::from_slots(&[Some(c1)]).unwrap();
        let checkpoint = Checkpoint {
            scope: scope.clone(),
            revision: 1,
            root: tree.root(),
            valid_from_height: 1,
            valid_until_height: 100,
        };
        let roster = AuditedRoster {
            chain: scope.chain,
            policy: scope.policy,
            slots: vec![RosterSlot {
                commitment: c1,
                revoked: false,
            }],
        };
        let roster_digest = WitnessQuorumAttestation::roster_digest(&roster);
        let msg = WitnessQuorumAttestation::signing_bytes(&checkpoint, &roster_digest, None);
        let ctx = WitnessQuorumAttestation::signing_context();
        let auth = vec![w1.public_key(), w2.public_key(), w3.public_key()];

        let a1 = WitnessAttestation {
            witness_id: "w1".into(),
            witness_pk: w1.public_key(),
            signature: w1.sign_for_role(&mut rng, &ctx, &msg).unwrap(),
        };
        let a2 = WitnessAttestation {
            witness_id: "w2".into(),
            witness_pk: w2.public_key(),
            signature: w2.sign_for_role(&mut rng, &ctx, &msg).unwrap(),
        };

        // 2-of-3 passes
        let q_ok = WitnessQuorumAttestation {
            checkpoint: checkpoint.clone(),
            roster_digest,
            forest_root: None,
            attestations: vec![a1.clone(), a2],
        };
        q_ok.verify_quorum(&roster, &auth, 2).unwrap();

        // Duplicate witness (w1 twice) MUST fail closed!
        let q_dup = WitnessQuorumAttestation {
            checkpoint: checkpoint.clone(),
            roster_digest,
            forest_root: None,
            attestations: vec![a1.clone(), a1.clone()],
        };
        assert!(q_dup.verify_quorum(&roster, &auth, 2).is_err());

        // Sub-quorum (1-of-3 when threshold=2) MUST fail closed!
        let q_low = WitnessQuorumAttestation {
            checkpoint,
            roster_digest,
            forest_root: None,
            attestations: vec![a1],
        };
        assert!(q_low.verify_quorum(&roster, &auth, 2).is_err());
    }
}
