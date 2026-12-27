//! The commitment to all tables of a proof, and its opening.
//!
//! The tables lie in one array of rows with [`LANES`] numbers each. Every lane is encoded by itself, and a leaf of the hash tree holds one position of all lanes. Beside them is one more lane of
//! nothing but random numbers. Upstream's commitment hides an array under a mask as long as the array, with two numbers to a leaf; this one takes a quarter of the memory and a fifth of the hashing.
//!
//! It is opened at one point. The prover says, hidden, what each lane has at the point's part for the rows. Then random weights bring all lanes and the mask together into one polynomial, which is as
//! random as the mask, so all of what follows is in the open: upstream's BaseFold on that polynomial. Its codeword is never sent. Where a query reads it, the leaf is opened and its lanes are
//! brought together by the same weights.
//!
//! A query shows one number of each lane. The last rows of the array, as many as there are queries, are random (the pad of `binius_iop::basefold::layout`), so these numbers say nothing either.

use binius_alloc::{Allocator, VecLike};
use binius_core::Word;
use binius_field::{Field, PackedField, Random, WideMul};
use binius_hash::StdHashSuite;
use binius_hash_prover::BinaryMerkleTree;
use binius_iop::{
    basefold::{
        layout::{RoundLayout, layout_rounds},
        verify_sumcheck_basefold,
    },
    channel::{OracleSchedule, OracleSpec},
    fri::{FRIParams, calculate_n_test_queries},
    merkle_channel::{
        Error as MerkleError, MerkleIPVerifierChannel, VerifierMerkleTranscriptChannel,
    },
    merkle_tree::{BinaryMerkleTreeScheme, MerkleTreeScheme},
};
use binius_iop_prover::{
    basefold::{index_rounds::IndexNode, prove_sumcheck_basefold},
    fri::{FRIFoldProver, encode_interleaved},
    merkle_channel::{MerkleIPProverChannel, ProverMerkleTranscriptChannel},
    merkle_tree::{MerkleTreeProver, prover::BinaryMerkleTreeProver},
};
use binius_ip::channel::{Error as ChannelError, IPVerifierChannel, WordIPVerifierChannel};
use binius_ip_prover::channel::{IPProverChannel, WordIPProverChannel};
use binius_math::{
    FieldBuffer, FieldSlice, FieldVec, multilinear::eq::eq_ind_partial_eval, ntt::AdditiveNTT,
    reed_solomon::ReedSolomonCode,
};
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_utils::rand::par_rand;
use binius_verifier::{
    SECURITY_BITS,
    config::{B128, StdChallenger},
};
use digest::Output;
use rand::{CryptoRng, rngs::StdRng};
use rayon::prelude::*;

use crate::Error;

/// How many lanes there are, as a power of two. Beside them is the mask.
pub const LOG_LANES: usize = 4;
pub const LANES: usize = 1 << LOG_LANES;

type Digest = Output<<StdHashSuite as binius_hash::HashSuite>::LeafHash>;
type Tree<A> = BinaryMerkleTree<Digest, A>;
type Hasher<A> = BinaryMerkleTreeProver<B128, StdHashSuite, A>;

/// Where the tables lie, and how the polynomial is opened that they come down to.
pub struct Shape {
    lens: Vec<usize>,
    layout: RoundLayout,
    fri: FRIParams<B128>,
}

impl Shape {
    /// `lens`: how many elements each table has.
    pub fn new(lens: Vec<usize>, log_inverse_rate: usize) -> Self {
        let queries = calculate_n_test_queries(SECURITY_BITS, log_inverse_rate);
        let specs = lens.iter().map(|len| OracleSpec {
            len: *len,
            is_zk: true,
        });
        let schedule = OracleSchedule::from_rounds([specs.collect::<Vec<_>>()]);
        // A row of the pad for each query
        let layout = layout_rounds(&schedule, queries << LOG_LANES).remove(0);
        let log_rows = layout.log_len - LOG_LANES;
        let scheme = BinaryMerkleTreeScheme::<B128, StdHashSuite>::new();
        // The steps that upstream finds best for a mask beside its message are so for one codeword as well
        let like = OracleSpec {
            len: 1 << log_rows,
            is_zk: true,
        };
        let (like, _) = FRIParams::optimal_for_batch(&scheme, &[like], log_inverse_rate, queries);
        let code = ReedSolomonCode::new(log_rows, log_inverse_rate);
        let fri = FRIParams::new(code, 0, like.fold_arities().to_vec(), queries);
        Self { lens, layout, fri }
    }

    /// Elements, as a power of two, pad and all.
    pub fn log_len(&self) -> usize {
        self.layout.log_len
    }
    fn log_rows(&self) -> usize {
        self.log_len() - LOG_LANES
    }
    pub fn lens(&self) -> &[usize] {
        &self.lens
    }
    /// Elements of a table's place, as a power of two, and how many such places come before it.
    pub fn place(&self, table: usize) -> (usize, usize) {
        let log = self.lens[table].next_power_of_two().ilog2() as usize;
        (log, self.layout.block_offsets[table])
    }
    /// The domain that the codes need, as a power of two.
    pub fn log_domain(&self) -> usize {
        self.fri.rs_code().log_len()
    }

    /// Says the root of the hash tree, which is all that a proof begins with.
    pub fn commit<P, A, N>(
        &self,
        tables: &[FieldSlice<'_, P>],
        transcript: &mut ProverTranscript<StdChallenger>,
        ntt: &N,
        mut rng: impl CryptoRng,
        alloc: &A,
    ) -> Committed<P, A>
    where
        P: PackedField<Scalar = B128>,
        A: Allocator,
        N: AdditiveNTT<Field = B128> + Sync,
    {
        assert!(P::LOG_WIDTH <= LOG_LANES);
        let mut array = FieldBuffer::<P, _>::zeros_in(alloc, self.log_len());
        for (i, (table, len)) in tables.iter().zip(&self.lens).enumerate() {
            let (log, offset) = self.place(i);
            assert_eq!(table.log_len(), log);
            // Another table may lie in what this one leaves of its place
            let whole = len >> P::LOG_WIDTH;
            let from = offset << log;
            if from.is_multiple_of(P::WIDTH) {
                array.as_mut()[from >> P::LOG_WIDTH..][..whole]
                    .copy_from_slice(&table.as_ref()[..whole]);
            }
            let done = if from.is_multiple_of(P::WIDTH) {
                whole << P::LOG_WIDTH
            } else {
                0
            };
            (done..*len).for_each(|k| array.set(from + k, table.get(k)));
        }
        for i in self.layout.pad() {
            array.set(i, B128::random(&mut rng));
        }
        let log_rows = self.log_rows();
        let mask = par_rand::<StdRng, _, _>(
            1 << (log_rows - P::LOG_WIDTH),
            &mut rng,
            |mut rng: StdRng| P::random(&mut rng),
        );
        let mut masks = alloc.alloc::<P>(1 << (log_rows - P::LOG_WIDTH));
        masks.extend_from_slice(&mask.collect::<Vec<_>>());
        let mask = FieldBuffer::new(log_rows, masks);

        // Backwards, so that the pad is the lowest coefficients
        let row = LANES >> P::LOG_WIDTH;
        let code = self.fri.rs_code();
        let mut lanes = alloc.alloc::<P>(array.as_ref().len() << code.log_inv_rate());
        lanes.resize(array.as_ref().len(), P::zero());
        lanes
            .par_chunks_mut(row)
            .zip(array.as_ref().par_chunks(row).rev())
            .for_each(|(to, from)| to.copy_from_slice(from));
        let lanes = FieldBuffer::new(self.log_len(), lanes);
        let lanes = code.encode_batch_in_place(ntt, lanes, LOG_LANES);
        let mask_code = encode_interleaved(&self.fri, 0, ntt, mask.as_view(), alloc);

        let masks = mask_code.as_view();
        let leaves = lanes
            .as_ref()
            .par_chunks(row)
            .enumerate()
            .map(|(i, leaf)| P::iter_slice(leaf).chain([masks.get(i)]));
        let hasher = Hasher::with_allocator(*alloc);
        let (commitment, tree) = hasher.commit_iterated(leaves, LANES + 1);
        transcript.message().write(&commitment.root);
        Committed {
            array,
            mask,
            lanes,
            mask_code,
            tree,
        }
    }

    /// The root that a proof begins with.
    pub fn receive(
        &self,
        transcript: &mut VerifierTranscript<StdChallenger>,
    ) -> Result<Commitment, Error> {
        let depth = self.fri.rs_code().log_len();
        Ok(hashes(transcript).recv_merkle_commitment(LANES + 1, depth)?)
    }

    /// That what is committed comes down to `at`. In the open.
    pub fn verify(
        &self,
        commitment: Commitment,
        at: &At<B128>,
        transcript: &mut VerifierTranscript<StdChallenger>,
    ) -> Result<(), Error> {
        let mut channel = Folding {
            inner: hashes(transcript),
            weights: at.weights(),
        };
        verify_sumcheck_basefold(
            &self.fri,
            &[Of::Tables(commitment)],
            at.value,
            self.log_rows(),
            None,
            |rho, _| {
                let same = at.rows.iter().zip(rho).map(|(a, b)| B128::ONE + *a + *b);
                same.product()
            },
            &mut channel,
        )?;
        Ok(())
    }
}

fn hashes(
    transcript: &mut VerifierTranscript<StdChallenger>,
) -> VerifierMerkleTranscriptChannel<
    &mut VerifierTranscript<StdChallenger>,
    StdChallenger,
    B128,
    StdHashSuite,
> {
    VerifierMerkleTranscriptChannel::new(transcript)
}
pub type Commitment = <VerifierMerkleTranscriptChannel<
    VerifierTranscript<StdChallenger>,
    StdChallenger,
    B128,
    StdHashSuite,
> as MerkleIPVerifierChannel<B128>>::Commitment;

/// Where the lanes and the mask are opened together, and what they have there.
#[derive(Clone, Debug)]
pub struct At<E> {
    /// The point, for the rows.
    pub rows: Vec<E>,
    /// The random numbers that bring the lanes together, and the one that brings them to the mask.
    pub lanes: Vec<E>,
    pub mask: E,
    pub value: E,
}
impl At<B128> {
    fn weights(&self) -> Vec<B128> {
        let eq = eq_ind_partial_eval::<B128>(&self.lanes);
        eq.as_ref().iter().map(|w| *w * self.mask).collect()
    }
}

/// What the prover keeps of the tables.
pub struct Committed<P: PackedField<Scalar = B128>, A: Allocator> {
    array: FieldVec<P, A>,
    mask: FieldVec<P, A>,
    lanes: FieldVec<P, A>,
    mask_code: FieldVec<P, A>,
    tree: Tree<A>,
}

impl<P, A> Committed<P, A>
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
{
    pub fn array(&self) -> FieldSlice<'_, P> {
        self.array.as_view()
    }

    /// What each lane and the mask have at a point for the rows.
    pub fn at(&self, rows: &[B128]) -> (Vec<B128>, B128) {
        let eq = eq_ind_partial_eval::<B128>(rows);
        let words = LANES >> P::LOG_WIDTH;
        let none =
            || -> Vec<<P as WideMul>::Output> { (0..words).map(|_| Default::default()).collect() };
        let add = |mut a: Vec<<P as WideMul>::Output>, b: Vec<_>| {
            a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
            a
        };
        let sums = (self.array.as_ref().par_chunks(words << 8))
            .zip(eq.as_ref().par_chunks(1 << 8))
            .map(|(rows, eq)| {
                let mut sums = none();
                for (row, e) in rows.chunks(words).zip(eq) {
                    let e = P::broadcast(*e);
                    for (s, w) in sums.iter_mut().zip(row) {
                        *s += P::wide_mul(*w, e);
                    }
                }
                sums
            })
            .reduce(none, add);
        let sums: Vec<P> = sums.into_iter().map(P::reduce).collect();
        let mask = P::iter_slice(self.mask.as_ref())
            .zip(eq.as_ref())
            .map(|(m, e)| m * *e)
            .sum();
        (P::iter_slice(&sums).collect(), mask)
    }

    /// Shows that all of it comes down to `at`.
    pub fn open<N>(
        &self,
        shape: &Shape,
        at: &At<B128>,
        transcript: &mut ProverTranscript<StdChallenger>,
        ntt: &N,
        alloc: &A,
    ) where
        N: AdditiveNTT<Field = B128> + Sync,
    {
        let words = LANES >> P::LOG_WIDTH;
        let weights: Vec<P> = (at.weights().chunks(P::WIDTH))
            .map(|w| P::from_scalars(w.iter().copied()))
            .collect();
        let mut one = alloc.alloc::<P>(self.mask.as_ref().len());
        one.resize(self.mask.as_ref().len(), P::zero());
        one.par_iter_mut()
            .zip(self.mask.as_ref())
            .zip(self.array.as_ref().par_chunks(words << P::LOG_WIDTH))
            .for_each(|((to, mask), rows)| {
                *to = *mask
                    + P::from_scalars(rows.chunks(words).map(|row| {
                        let mut sum = <P as WideMul>::Output::default();
                        for (a, w) in row.iter().zip(&weights) {
                            sum += P::wide_mul(*a, *w);
                        }
                        P::reduce(sum).iter().sum::<B128>()
                    }));
            });
        let one = FieldBuffer::new(shape.log_rows(), one);
        let code = encode_interleaved(&shape.fri, 0, ntt, one.as_view(), alloc);
        let transparent = eq_ind_partial_eval::<P>(&at.rows);
        let node = IndexNode {
            log_w: shape.log_rows(),
            message: one,
            transparent: FieldBuffer::from_view_in(alloc, transparent.as_view()),
            claim: at.value,
        };
        let folder = FRIFoldProver::new(&shape.fri, ntt, code, Of::Tables(()));
        let mut channel = Opening {
            transcript,
            tables: self,
            alloc,
        };
        prove_sumcheck_basefold(vec![node], None, folder, &mut channel, alloc);
    }
}

/// A commitment to a codeword: to the one that the tables come down to, by way of theirs, or to one of BaseFold's own.
#[derive(Clone)]
pub enum Of<T, O> {
    Tables(T),
    Own(O),
}

/// Proves BaseFold's part, and opens the leaves of the tables where it reads the codeword that they come down to.
struct Opening<'a, P: PackedField<Scalar = B128>, A: Allocator> {
    transcript: &'a mut ProverTranscript<StdChallenger>,
    tables: &'a Committed<P, A>,
    alloc: &'a A,
}
type Hashes<'t, A> = ProverMerkleTranscriptChannel<
    &'t mut ProverTranscript<StdChallenger>,
    StdChallenger,
    B128,
    StdHashSuite,
    A,
>;
impl<P: PackedField<Scalar = B128>, A: Allocator> Opening<'_, P, A> {
    fn own(&mut self) -> Hashes<'_, A> {
        let hasher = Hasher::with_allocator(*self.alloc);
        ProverMerkleTranscriptChannel::with_merkle_prover(self.transcript, hasher)
    }
}
impl<P: PackedField<Scalar = B128>, A: Allocator> IPProverChannel<B128> for Opening<'_, P, A> {
    fn send_one(&mut self, elem: B128) {
        self.transcript.send_one(elem);
    }
    fn send_many(&mut self, elems: &[B128]) {
        self.transcript.send_many(elems);
    }
    fn observe_one(&mut self, val: B128) {
        self.transcript.observe_one(val);
    }
    fn observe_many(&mut self, vals: &[B128]) {
        self.transcript.observe_many(vals);
    }
    fn sample(&mut self) -> B128 {
        IPProverChannel::sample(self.transcript)
    }
}
impl<P: PackedField<Scalar = B128>, A: Allocator> WordIPProverChannel<B128> for Opening<'_, P, A> {
    type Word = Word;
    fn observe_words(&mut self, words: &[Word]) {
        WordIPProverChannel::<B128>::observe_words(self.transcript, words);
    }
    fn sample_bits(&mut self, bits: usize) -> Word {
        WordIPProverChannel::<B128>::sample_bits(self.transcript, bits)
    }
}
impl<P: PackedField<Scalar = B128>, A: Allocator> MerkleIPProverChannel<B128>
    for Opening<'_, P, A>
{
    type Commitment = Of<(), <Hashes<'static, A> as MerkleIPProverChannel<B128>>::Commitment>;

    fn send_merkle_commitment<Q: PackedField<Scalar = B128>>(
        &mut self,
        data: FieldSlice<'_, Q>,
        leaf_size: usize,
    ) -> Self::Commitment {
        Of::Own(self.own().send_merkle_commitment(data, leaf_size))
    }
    fn send_openings<Q: PackedField<Scalar = B128>>(
        &mut self,
        commitment: &Self::Commitment,
        data: FieldSlice<'_, Q>,
        indices: &[Word],
    ) {
        if let Of::Own(own) = commitment {
            return self.own().send_openings(own, data, indices);
        }
        // What `recv_openings` reads, for leaves that aren't a power of two
        let (tables, hasher) = (self.tables, Hasher::with_allocator(*self.alloc));
        let layer = (hasher.scheme()).optimal_verify_layer(indices.len(), tables.tree.log_len);
        let mut advice = self.transcript.decommitment();
        advice.write_slice(hasher.layer(&tables.tree, layer));
        for index in indices {
            let index = index.as_u64() as usize;
            let leaf = tables.lanes.chunk(LOG_LANES, index);
            advice.write_scalar_iter(leaf.iter_scalars().chain([tables.mask_code.get(index)]));
            hasher.prove_opening(&tables.tree, layer, index, &mut advice);
        }
    }
    fn send_committed_vector<Q: PackedField<Scalar = B128>>(
        &mut self,
        commitment: &Self::Commitment,
        data: FieldSlice<'_, Q>,
    ) {
        match commitment {
            Of::Own(own) => self.own().send_committed_vector(own, data),
            Of::Tables(()) => unreachable!("BaseFold commits to its last codeword itself"),
        }
    }
}

/// Checks BaseFold's part, and brings the lanes of a leaf together where it reads the codeword that they come down to.
struct Folding<C> {
    inner: C,
    weights: Vec<B128>,
}
impl<C: IPVerifierChannel<B128>> IPVerifierChannel<B128> for Folding<C> {
    type Elem = C::Elem;
    fn recv_one(&mut self) -> Result<C::Elem, ChannelError> {
        self.inner.recv_one()
    }
    fn recv_many(&mut self, n: usize) -> Result<Vec<C::Elem>, ChannelError> {
        self.inner.recv_many(n)
    }
    fn recv_array<const N: usize>(&mut self) -> Result<[C::Elem; N], ChannelError> {
        self.inner.recv_array()
    }
    fn sample(&mut self) -> C::Elem {
        self.inner.sample()
    }
    fn observe_one(&mut self, val: B128) -> C::Elem {
        self.inner.observe_one(val)
    }
    fn observe_many(&mut self, vals: &[B128]) -> Vec<C::Elem> {
        self.inner.observe_many(vals)
    }
    fn assert_zero(&mut self, val: C::Elem) -> Result<(), ChannelError> {
        self.inner.assert_zero(val)
    }
}
impl<C: WordIPVerifierChannel<B128>> WordIPVerifierChannel<B128> for Folding<C> {
    type Word = C::Word;
    fn observe_words(&mut self, words: &[Word]) -> Vec<C::Word> {
        self.inner.observe_words(words)
    }
    fn subset_sum(&mut self, elems: &[C::Elem], word: &C::Word) -> C::Elem {
        self.inner.subset_sum(elems, word)
    }
    fn select(&mut self, elems: &[C::Elem], word: &C::Word) -> C::Elem {
        self.inner.select(elems, word)
    }
    fn sample_bits(&mut self, bits: usize) -> C::Word {
        self.inner.sample_bits(bits)
    }
    fn pack_words(&mut self, words: &[C::Word]) -> Vec<C::Elem> {
        self.inner.pack_words(words)
    }
}
impl<C: MerkleIPVerifierChannel<B128, Elem = B128>> MerkleIPVerifierChannel<B128> for Folding<C> {
    type Commitment = Of<C::Commitment, C::Commitment>;
    fn recv_merkle_commitment(
        &mut self,
        leaf_size: usize,
        depth: usize,
    ) -> Result<Self::Commitment, MerkleError> {
        self.inner
            .recv_merkle_commitment(leaf_size, depth)
            .map(Of::Own)
    }
    fn recv_openings(
        &mut self,
        commitment: &Self::Commitment,
        indices: &[C::Word],
    ) -> Result<Vec<B128>, MerkleError> {
        match commitment {
            Of::Own(own) => self.inner.recv_openings(own, indices),
            Of::Tables(tables) => {
                let leaves = self.inner.recv_openings(tables, indices)?;
                let together = leaves.chunks(LANES + 1).map(|leaf| {
                    let lanes = leaf.iter().zip(&self.weights).map(|(a, w)| *a * *w);
                    leaf[LANES] + lanes.sum::<B128>()
                });
                Ok(together.collect())
            }
        }
    }
    fn recv_committed_vector(
        &mut self,
        commitment: &Self::Commitment,
    ) -> Result<Vec<B128>, MerkleError> {
        let (Of::Own(of) | Of::Tables(of)) = commitment;
        self.inner.recv_committed_vector(of)
    }
}

#[cfg(test)]
mod tests {
    use binius_alloc::BufferPool;
    use binius_math::{
        multilinear::evaluate::evaluate,
        ntt::{NeighborsLastMultiThread, domain_context::GaoMateerPreExpanded},
    };
    use rand::{SeedableRng, rng};

    use super::*;
    use crate::system::Packed;

    type Array<'a> = Committed<Packed, &'a BufferPool>;

    /// Whether an opening of tables of these sizes holds, with `change` between the commitment and the opening.
    fn opens(lens: &[usize], change: impl Fn(&mut Array, &mut At<B128>)) -> bool {
        let shape = Shape::new(lens.to_vec(), 1);
        let pool = BufferPool::new();
        let mut rng = StdRng::from_rng(&mut rng());
        let tables: Vec<_> = lens
            .iter()
            .map(|len| {
                let mut all: Vec<_> = (0..*len).map(|_| B128::random(&mut rng)).collect();
                all.resize(len.next_power_of_two(), B128::ZERO);
                FieldBuffer::<Packed>::from_values(&all)
            })
            .collect();
        let views: Vec<_> = tables.iter().map(|t| t.as_view()).collect();
        let ntt =
            NeighborsLastMultiThread::new(GaoMateerPreExpanded::generate(shape.log_domain()), 1);
        let mut transcript = ProverTranscript::new(StdChallenger::default());
        let mut committed = shape.commit(&views, &mut transcript, &ntt, &mut rng, &&pool);
        // Each table is where the shape says
        for (i, (table, len)) in tables.iter().zip(lens).enumerate() {
            let (log, offset) = shape.place(i);
            let from = offset << log;
            assert!((0..*len).all(|k| committed.array.get(from + k) == table.get(k)));
        }
        let mut point = |n| -> Vec<_> { (0..n).map(|_| B128::random(&mut rng)).collect() };
        let (rows, by_lane) = (point(shape.log_rows()), point(LOG_LANES));
        let (lanes, mask) = committed.at(&rows);
        let within = |low: &[B128]| evaluate(&committed.array, &[low, &rows].concat());
        assert_eq!(
            evaluate(&FieldBuffer::<B128>::from_values(&lanes), &by_lane),
            within(&by_lane)
        );
        let by_mask = point(1)[0];
        let mut at = At {
            value: mask + by_mask * within(&by_lane),
            rows,
            lanes: by_lane,
            mask: by_mask,
        };
        change(&mut committed, &mut at);
        committed.open(&shape, &at, &mut transcript, &ntt, &&pool);
        let mut transcript =
            VerifierTranscript::new(StdChallenger::default(), transcript.finalize());
        let commitment = shape.receive(&mut transcript).unwrap();
        shape.verify(commitment, &at, &mut transcript).is_ok() && transcript.finalize().is_ok()
    }

    #[test]
    fn what_was_committed_opens() {
        for lens in [&[128][..], &[5000, 300, 4096, 130], &[1 << 14; 3]] {
            assert!(opens(lens, |_, _| ()));
        }
    }

    #[test]
    fn nothing_else_does() {
        let lens = [5000, 300, 4096, 130];
        assert!(!opens(&lens, |_, at| at.value += B128::ONE));
        assert!(!opens(&lens, |_, at| at.rows[3] += B128::ONE));
        assert!(!opens(&lens, |_, at| at.lanes[3] += B128::ONE));
        // Another array, with what it has there: its codeword isn't the one in the leaves
        assert!(!opens(&lens, |all, at| {
            all.array.set(77, B128::ZERO);
            let (lanes, mask) = all.at(&at.rows);
            let lanes = FieldBuffer::<B128>::from_values(&lanes);
            at.value = mask + at.mask * evaluate(&lanes, &at.lanes);
        }));
        // Leaves that aren't those of the tree
        assert!(!opens(&lens, |all, _| {
            all.lanes.as_mut().iter_mut().for_each(|w| *w += *w * *w)
        }));
    }
}
