//! Creates a real proof, checks it, and checks that altered copies are refused.
#![cfg(feature = "prover")]

use pqc_stark::{CredentialSecret, CredentialTree, Error, Scope, prove, verify};

#[test]
fn proof_verifies_and_altered_copies_are_refused() -> Result<(), Error> {
    let secret = CredentialSecret::from_limbs([1, 2, 3, 4, 5, 6, 7, 8])?;
    let other = CredentialSecret::from_limbs([9, 10, 11, 12, 13, 14, 15, 16])?;
    let tree = CredentialTree::from_slots(&[Some(secret.commitment()), Some(other.commitment())])?;
    let path = tree.membership(0, secret.commitment())?;
    let scope = Scope {
        chain: [7; 32],
        policy: [8; 32],
        epoch: 3,
    };
    let envelope = prove(&secret, &path, scope, [5; 32])?;
    verify(&envelope)?;

    let mut statement = envelope.clone();
    statement.statement.nullifier[0] ^= 1;
    assert!(verify(&statement).is_err());

    let mut proof = envelope.clone();
    let middle = proof.proof.len() / 2;
    proof.proof[middle] ^= 1;
    assert!(verify(&proof).is_err());

    let mut trailing = envelope;
    trailing.proof.push(0);
    assert!(verify(&trailing).is_err());
    Ok(())
}
