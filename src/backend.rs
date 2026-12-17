use super::*;
use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BABYBEAR_POSEIDON2_RC_24_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_24_INTERNAL, GenericPoseidon2LinearLayersBabyBear,
};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{Poseidon2Air, Poseidon2Cols, RoundConstants, num_cols};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

type F = BabyBear;
type Challenge = BinomialExtensionField<F, 4>;
type Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type Mmcs = MerkleTreeHidingMmcs<
    [F; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    SerializingHasher<Hash>,
    CompressionFunctionFromHasher<Hash, 2, 4>,
    ChaCha20Rng,
    2,
    4,
    4,
>;
type Pcs = HidingFriPcs<
    F,
    p3_dft::Radix2DitParallel<F>,
    Mmcs,
    ExtensionMmcs<F, Challenge, Mmcs>,
    ChaCha20Rng,
>;
type Config =
    StarkConfig<Pcs, Challenge, SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>>;
type PermutationAir = Poseidon2Air<F, GenericPoseidon2LinearLayersBabyBear, 24, 7, 1, 4, 21>;
type Columns<T> = Poseidon2Cols<T, 24, 7, 1, 4, 21>;

const HASH_COLUMNS: usize = num_cols::<24, 7, 1, 4, 21>();
const ROWS: usize = 16;
const PATH_START: usize = 3;
const LAST: usize = PATH_START + DEPTH - 1;
const BLOWUP: usize = 3;

fn constants() -> RoundConstants<F, 24, 4, 21> {
    RoundConstants::new(
        BABYBEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        BABYBEAR_POSEIDON2_RC_24_INTERNAL,
        BABYBEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

fn build_config(mmcs_rng: ChaCha20Rng, pcs_rng: ChaCha20Rng) -> Config {
    let hash = Hash::new(KeccakF {});
    let mmcs = Mmcs::new(
        SerializingHasher::new(hash),
        CompressionFunctionFromHasher::new(hash),
        0,
        mmcs_rng,
    );
    let fri = FriParameters {
        log_blowup: BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 44,
        commit_proof_of_work_bits: COMMIT_POW_BITS,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    let pcs = Pcs::new(Default::default(), mmcs, fri, 4, pcs_rng);
    let challenger =
        SerializingChallenger32::from_hasher(PROGRAM.as_bytes().to_vec(), Keccak256Hash {});
    Config::new(pcs, challenger)
}

/// Pure, deterministic verifier configuration (H1): never touches `SysRng` and cannot fail with
/// `Error::Entropy`.
fn verifier_config() -> Config {
    build_config(
        ChaCha20Rng::from_seed([0u8; 32]),
        ChaCha20Rng::from_seed([0u8; 32]),
    )
}

#[cfg(feature = "prover")]
fn prover_config() -> Result<Config, Error> {
    let mut entropy = rand::rngs::SysRng;
    let mmcs_rng = ChaCha20Rng::try_from_rng(&mut entropy).map_err(|_| Error::Entropy)?;
    let pcs_rng = ChaCha20Rng::try_from_rng(&mut entropy).map_err(|_| Error::Entropy)?;
    Ok(build_config(mmcs_rng, pcs_rng))
}

struct HashColumns<'a, AB>(&'a mut AB);

impl<AB: AirBuilder> AirBuilder for HashColumns<'_, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = HashWindow<AB::MainWindow>;
    type PublicVar = AB::PublicVar;

    fn main(&self) -> Self::MainWindow {
        HashWindow(self.0.main())
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.0.preprocessed()
    }
    fn public_values(&self) -> &[Self::PublicVar] {
        self.0.public_values()
    }
    fn is_first_row(&self) -> Self::Expr {
        self.0.is_first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.0.is_last_row()
    }
    fn is_transition_window(&self, size: usize) -> Self::Expr {
        self.0.is_transition_window(size)
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, expr: I) {
        self.0.assert_zero(expr);
    }
}

#[derive(Clone)]
struct HashWindow<W>(W);

impl<T, W: WindowAccess<T>> WindowAccess<T> for HashWindow<W> {
    fn current_slice(&self) -> &[T] {
        &self.0.current_slice()[..HASH_COLUMNS]
    }
    fn next_slice(&self) -> &[T] {
        self.0.next_slice().get(..HASH_COLUMNS).unwrap_or_default()
    }
}

struct Relation(PermutationAir);

impl BaseAir<F> for Relation {
    fn width(&self) -> usize {
        HASH_COLUMNS + ROWS + 1 + 8
    }
    fn num_public_values(&self) -> usize {
        40
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Relation {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let current = main.current_slice();
        let next = main.next_slice();
        let cols: &Columns<AB::Var> = current[..HASH_COLUMNS].borrow();
        let next_cols: &Columns<AB::Var> = next[..HASH_COLUMNS].borrow();
        self.0.eval(&mut HashColumns(builder));
        let input = cols.inputs;
        let output = cols.ending_full_rounds[3].post;
        let next_input = next_cols.inputs;
        let flags = &current[HASH_COLUMNS..HASH_COLUMNS + ROWS];
        let direction = current[HASH_COLUMNS + ROWS];
        let next_direction = next[HASH_COLUMNS + ROWS];
        let public = builder.public_values().to_vec();
        for (row, active) in flags.iter().enumerate() {
            builder
                .when_first_row()
                .assert_eq(*active, if row == 0 { F::ONE } else { F::ZERO });
            let predecessor = if row == 0 {
                AB::Expr::ZERO
            } else {
                flags[row - 1].into()
            };
            builder
                .when_transition()
                .assert_eq(next[HASH_COLUMNS + row], predecessor);
        }
        for (flag, tag) in [(0, LEAF), (1, NULLIFIER), (2, RECORD)] {
            builder
                .when(flags[flag])
                .assert_eq(input[16], F::from_u32(tag));
        }
        for active in &flags[PATH_START..=LAST] {
            builder
                .when(*active)
                .assert_eq(input[16], F::from_u32(NODE));
        }
        builder.assert_bool(direction);
        for &limb in &input[17..] {
            builder.assert_zero(limb);
        }
        // M6: Constrain all padding AIR rows (rows 11..15) to zero witness inputs, direction, and leaf
        for &padding_active in &flags[(LAST + 1)..ROWS] {
            builder.when(padding_active).assert_zero(direction);
            for &limb in &input[..17] {
                builder.when(padding_active).assert_zero(limb);
            }
            for i in 0..8 {
                let leaf = current[HASH_COLUMNS + ROWS + 1 + i];
                builder.when(padding_active).assert_zero(leaf);
            }
        }
        for i in 0..8 {
            builder.when(flags[0]).assert_zero(input[8 + i]);
            builder.when(flags[1]).assert_eq(input[8 + i], public[i]);
            builder
                .when(flags[2])
                .assert_eq(input[8 + i], public[8 + i]);
            builder.when(flags[1]).assert_eq(output[i], public[16 + i]);
            builder.when(flags[2]).assert_eq(output[i], public[24 + i]);
            builder
                .when(flags[LAST])
                .assert_eq(output[i], public[32 + i]);
            for flag in [flags[0], flags[1]] {
                builder
                    .when_transition()
                    .when(flag)
                    .assert_eq(input[i], next_input[i]);
            }
            let leaf = current[HASH_COLUMNS + ROWS + 1 + i];
            let next_leaf = next[HASH_COLUMNS + ROWS + 1 + i];
            builder.when(flags[0]).assert_eq(output[i], leaf);
            for flag in [flags[0], flags[1]] {
                builder
                    .when_transition()
                    .when(flag)
                    .assert_eq(leaf, next_leaf);
            }
            let first_child = next_input[i] + next_direction * (next_input[8 + i] - next_input[i]);
            builder
                .when_transition()
                .when(flags[2])
                .assert_eq(leaf, first_child);
            for &flag in &flags[PATH_START..LAST] {
                let child = next_input[i] + next_direction * (next_input[8 + i] - next_input[i]);
                builder
                    .when_transition()
                    .when(flag)
                    .assert_eq(output[i], child);
            }
        }
    }
}

fn public(statement: &Statement) -> Vec<F> {
    [
        context(&statement.scope, None),
        context(&statement.scope, Some(&statement.ciphertext_digest)),
        statement.nullifier,
        statement.authorization,
        statement.root,
    ]
    .into_iter()
    .flatten()
    .map(F::from_u32)
    .collect()
}

pub(super) fn verify(envelope: &Envelope) -> Result<(), Error> {
    let (proof, tail): (Proof<Config>, _) =
        postcard::take_from_bytes(&envelope.proof).map_err(|_| Error::Invalid)?;
    if !tail.is_empty() || proof.degree_bits != 5 {
        return Err(Error::Invalid);
    }
    let config = verifier_config();
    let air = Relation(PermutationAir::new(constants()));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &public(&envelope.statement))
    }))
    .map_err(|_| Error::VerifierInternal)?
    .map_err(|_| Error::Invalid)
}

#[cfg(feature = "prover")]
pub(super) fn prove(
    secret: &CredentialSecret,
    path: &Membership,
    statement: &Statement,
) -> Result<Vec<u8>, Error> {
    use p3_matrix::dense::RowMajorMatrix;
    use p3_poseidon2_air::generate_trace_rows;
    let leaf = secret.commitment();
    let mut inputs = vec![
        hash_input(LEAF, secret.0, [0; 8]),
        hash_input(NULLIFIER, secret.0, context(&statement.scope, None)),
        hash_input(
            RECORD,
            secret.0,
            context(&statement.scope, Some(&statement.ciphertext_digest)),
        ),
    ];
    let mut node = leaf;
    for (level, sibling) in path.siblings.iter().enumerate() {
        let (left, right) = if path.slot & (1 << level) == 0 {
            (node, *sibling)
        } else {
            (*sibling, node)
        };
        inputs.push(hash_input(NODE, left, right));
        node = hash(NODE, left, right);
    }
    inputs.resize(ROWS, [F::ZERO; 24]);
    let trace = generate_trace_rows::<F, GenericPoseidon2LinearLayersBabyBear, 24, 7, 1, 4, 21>(
        inputs,
        &constants(),
        BLOWUP,
    );
    let mut values = Vec::with_capacity(ROWS * (HASH_COLUMNS + ROWS + 1 + 8));
    for (row, columns) in trace.values.chunks_exact(HASH_COLUMNS).enumerate() {
        values.extend(columns);
        values.extend((0..ROWS).map(|index| F::from_bool(index == row)));
        let direction =
            (PATH_START..=LAST).contains(&row) && path.slot & (1 << (row - PATH_START)) != 0;
        values.push(F::from_bool(direction));
        values.extend(if row < PATH_START {
            leaf.map(F::from_u32)
        } else {
            [F::ZERO; 8]
        });
    }
    let config = prover_config()?;
    let air = Relation(PermutationAir::new(constants()));
    let proof = p3_uni_stark::prove(
        &config,
        &air,
        RowMajorMatrix::new(values, <Relation as BaseAir<F>>::width(&air)),
        &public(statement),
    );
    let wire = postcard::to_allocvec(&proof).map_err(|_| Error::Invalid)?;
    if wire.len() > MAX_PROOF_BYTES {
        return Err(Error::Invalid);
    }
    Ok(wire)
}
