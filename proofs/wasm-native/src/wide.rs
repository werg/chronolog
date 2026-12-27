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

use std::{borrow::BorrowMut, mem::MaybeUninit};

use binius_alloc::{Allocator, GlobalAllocator, VecLike};
use binius_core::Word;
use binius_field::{PackedField, Random, WideMul, field::FieldOps};
use binius_hash_prover::BinaryMerkleTree;
use binius_iop::{
    basefold::{
        layout::{RoundLayout, layout_rounds},
        verify_sumcheck_basefold,
    },
    channel::{OracleSchedule, OracleSpec},
    fri::FRIParams,
    merkle_channel::{
        Error as MerkleError, MerkleIPVerifierChannel, TranscriptMerkleCommitment,
        VerifierMerkleTranscriptChannel,
    },
    merkle_tree::{BinaryMerkleTreeScheme, Commitment, MerkleTreeScheme},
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
    FieldBuffer, FieldSlice, FieldVec, ntt::AdditiveNTT,
    multilinear::eq::{eq_ind_partial_eval, eq_ind_partial_eval_scalars},
    reed_solomon::ReedSolomonCode,
};
use binius_transcript::{ProverTranscript, VerifierTranscript, fiat_shamir::Challenger};
use binius_verifier::{
    config::B128,
};
use digest::Output;
use rand::{CryptoRng, SeedableRng, rngs::StdRng};
use rayon::prelude::*;

use crate::{
    Error,
    drawn::{Drawn, Suite, n_queries},
};

/// How many lanes there are, as a power of two. Beside them is the mask.
pub const LOG_LANES: usize = 4;
pub const LANES: usize = 1 << LOG_LANES;
/// A leaf: the lanes, the mask, and a salt.
const LEAF: usize = LANES + 2;

type LeafHash = <Suite as binius_hash::HashSuite>::LeafHash;
type Digest = Output<LeafHash>;
type Tree<A> = BinaryMerkleTree<Digest, A>;
type Hasher<A> = BinaryMerkleTreeProver<B128, Suite, A>;

/// Where the tables lie, and how the polynomial is opened that they come down to.
pub struct Shape {
    lens: Vec<usize>,
    layout: RoundLayout,
    fri: FRIParams<B128>,
    /// An array for each root.
    pins: Vec<Pins>,
}

/// Elements that make a task of their own, where little is done with each.
pub const TASK: usize = 1 << 12;

/// Two words of a table as what is committed to.
pub fn element([low, high]: &[Word; 2]) -> B128 {
    B128::new(low.as_u64() as u128 | (high.as_u64() as u128) << 64)
}

/// The same number everywhere, by all threads: memory that is written for the first time costs more than what is written.
pub fn filled<P: PackedField<Scalar = B128>, A: Allocator>(
    alloc: &A,
    log_len: usize,
    with: P,
) -> FieldVec<P, A> {
    let n = 1 << log_len.saturating_sub(P::LOG_WIDTH);
    let mut all = alloc.alloc::<P>(n);
    let empty = &mut all.spare_capacity_mut()[..n];
    let parts = empty.par_chunks_mut(TASK);
    parts.for_each(|part| part.fill(MaybeUninit::new(with)));
    // SAFETY: all of them were written.
    unsafe { all.set_len(n) };
    FieldBuffer::new(log_len, all)
}

/// `n` random things into an empty vector. Each task has a generator of its own, by a seed that `rng` gives.
fn randoms<T: Send>(
    to: &mut impl VecLike<T>,
    n: usize,
    rng: &mut impl CryptoRng,
    of: impl Fn(&mut StdRng) -> T + Sync,
) {
    assert_eq!(to.len(), 0);
    let seeds: Vec<[u8; 32]> = (0..n.div_ceil(TASK))
        .map(|_| {
            let mut seed = [0; 32];
            rng.fill_bytes(&mut seed);
            seed
        })
        .collect();
    let empty = &mut to.spare_capacity_mut()[..n];
    empty.par_chunks_mut(TASK).zip(seeds).for_each(|(part, seed)| {
        let mut rng = StdRng::from_seed(seed);
        part.iter_mut().for_each(|to| {
            to.write(of(&mut rng));
        });
    });
    // SAFETY: all of them were written.
    unsafe { to.set_len(n) };
}

/// Where the pinned columns lie. They have an array of their own, whose size goes by them alone, so whoever pins the same columns gets the same root whatever is proved beside them.
///
/// It has fewer rows than that of the tables, and is opened as if each of its rows were the last of a block of rows, with zeros in the others. As the rows of a code are taken backwards, the codeword of that
/// longer array has each number of the shorter one's as often as a block has rows, one after the other. So a query reads the shorter one at the block that it falls into. Nothing hides them.
pub struct Pins {
    /// Elements of each table, 0 for one without.
    lens: Vec<usize>,
    /// Which of a table's elements is its first pinned one.
    begins: Vec<usize>,
    /// Their places, as those of the tables.
    places: Vec<(usize, usize)>,
    size: PinSize,
    log_inverse_rate: usize,
}

/// How large the array of the pinned columns is, as powers of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinSize {
    pub log_lanes: usize,
    pub log_rows: usize,
}
impl PinSize {
    /// Of an array with so many elements. Few lanes make the leaves small. Many make the rows few, and the tables have to have as many.
    pub fn of(log_len: usize) -> Self {
        let log_lanes = log_len.saturating_sub(10).clamp(2, LOG_LANES);
        Self {
            log_lanes,
            log_rows: log_len.saturating_sub(log_lanes).max(4),
        }
    }
    /// `pinned`: how many words each table has pinned.
    pub fn of_tables(pinned: &[usize]) -> Option<Self> {
        // Two words make an element
        let pins = Pins::new(pinned.iter().map(|words| (words / 2, 0)).collect(), 1);
        pins.map(|pins| pins.size)
    }
    /// How much tables have to take that stand beside such an array, as a power of two of words.
    pub fn beside(self) -> usize {
        self.log_rows + LOG_LANES + 1
    }
}

impl Pins {
    /// How many elements the pinned columns of each table have, and after how many others. Nothing if there are none.
    pub fn new(pins: Vec<(usize, usize)>, log_inverse_rate: usize) -> Option<Self> {
        let (lens, begins): (Vec<usize>, Vec<usize>) = pins.into_iter().unzip();
        let there = lens.iter().copied().filter(|len| *len > 0);
        let specs: Vec<_> = there.map(|len| OracleSpec { len, is_zk: false }).collect();
        if specs.is_empty() {
            return None;
        }
        let schedule = OracleSchedule::from_rounds([specs]);
        let layout = layout_rounds(&schedule, 0).remove(0);
        let mut offsets = layout.block_offsets.iter();
        let places = lens.iter().map(|len| match len {
            0 => (0, 0),
            len => (
                len.next_power_of_two().ilog2() as usize,
                *offsets.next().expect("a place for each"),
            ),
        });
        Some(Self {
            places: places.collect(),
            lens,
            begins,
            size: PinSize::of(layout.log_len),
            log_inverse_rate,
        })
    }
    fn code(&self) -> ReedSolomonCode<B128> {
        ReedSolomonCode::new(self.size.log_rows, self.log_inverse_rate)
    }
    /// The domain that the code needs, as a power of two. Larger ones do as well.
    pub fn log_domain(&self) -> usize {
        self.size.log_rows + self.log_inverse_rate
    }

    /// `columns`: of each table that has some, the elements of its pinned columns.
    pub fn pin<P, N>(&self, columns: &[Vec<B128>], ntt: &N) -> Pinned<P>
    where
        P: PackedField<Scalar = B128>,
        N: AdditiveNTT<Field = B128> + Sync,
    {
        let PinSize { log_lanes, log_rows } = self.size;
        let mut array = vec![B128::zero(); 1 << (log_rows + log_lanes)];
        for (columns, (len, (log, offset))) in
            (columns.iter()).zip(self.lens.iter().zip(&self.places))
        {
            assert_eq!(columns.len(), *len);
            array[offset << log..][..*len].copy_from_slice(columns);
        }
        let array = FieldBuffer::<P, _>::from_values_in(&GlobalAllocator, &array);
        // As the tables: the rows backwards
        let code = self.code();
        let words = 1 << (log_rows + log_lanes - P::LOG_WIDTH);
        let mut lanes = GlobalAllocator.alloc::<P>(words << code.log_inv_rate());
        lanes.resize(words, P::zero());
        let last = (1 << log_rows) - 1;
        let within = (1 << log_lanes) - 1;
        lanes.par_iter_mut().enumerate().for_each(|(k, to)| {
            *to = P::from_fn(|i| {
                let at = (k << P::LOG_WIDTH) + i;
                array.get((last - (at >> log_lanes)) << log_lanes | at & within)
            });
        });
        let lanes = FieldBuffer::new(log_rows + log_lanes, lanes);
        let lanes = code.encode_batch_in_place(ntt, lanes, log_lanes);
        let leaves = (0..1usize << code.log_len()).into_par_iter().map(|i| {
            let lanes = lanes.as_view();
            (0..1 << log_lanes).map(move |lane| lanes.get(i << log_lanes | lane))
        });
        let hasher = Hasher::with_allocator(GlobalAllocator);
        let (commitment, tree) = hasher.commit_iterated(leaves, 1 << log_lanes);
        Pinned {
            root: commitment.root.into(),
            size: self.size,
            array,
            lanes,
            tree,
        }
    }

    /// Only the root of [`Pins::pin`], in a fraction of the room: four lanes at a time, whose 64 bytes in a leaf are just what its hash takes in one step. `word`: of each table that has some, a word of its
    /// pinned columns, which stand one after the other.
    ///
    /// `gap`: of each `2^gap` rows only the last has anything, and no others are asked for. Then the codeword has each row of a shorter one so many times, one after the other: that of the array without the gaps.
    pub fn root<P, N>(&self, word: impl Fn(usize, usize) -> u64 + Sync, gap: usize, ntt: &N) -> Root
    where
        P: PackedField<Scalar = B128>,
        N: AdditiveNTT<Field = B128> + Sync,
    {
        const FEW: usize = 2;
        assert!(P::LOG_WIDTH <= FEW);
        let PinSize { log_lanes, log_rows } = self.size;
        let element = |at: usize| {
            let own = |t: &usize| {
                let (log, offset) = self.places[*t];
                (offset << log..(offset << log) + self.lens[*t]).contains(&at)
            };
            (0..self.lens.len()).find(own).map_or(B128::zero(), |t| {
                let (log, offset) = self.places[t];
                let first = 2 * (at - (offset << log));
                B128::new(word(t, first) as u128 | (word(t, first + 1) as u128) << 64)
            })
        };
        let log_rows = log_rows - gap;
        let code = ReedSolomonCode::<B128>::new(log_rows, self.log_inverse_rate);
        let last = (1 << log_rows) - 1;
        let platform = blake3::platform::Platform::detect();
        let mut leaves = vec![START; 1 << code.log_len()];
        let n = 1 << (log_lanes - FEW);
        for few in 0..n {
            let words = 1 << (log_rows + FEW - P::LOG_WIDTH);
            let mut lanes = GlobalAllocator.alloc::<P>(words << code.log_inv_rate());
            lanes.resize(words, P::zero());
            lanes.par_iter_mut().enumerate().for_each(|(k, to)| {
                *to = P::from_fn(|i| {
                    let at = (k << P::LOG_WIDTH) + i;
                    element(((last - (at >> FEW) + 1 << gap) - 1) << log_lanes | few << FEW | at & ((1 << FEW) - 1))
                });
            });
            let lanes = code.encode_batch_in_place(ntt, FieldBuffer::new(log_rows + FEW, lanes), FEW);
            // Which step of a hash it is: the first, and the last, which gives it
            let flags = if few == 0 { 1 } else { 0 } | if few + 1 == n { 2 | 8 } else { 0 };
            leaves.par_iter_mut().enumerate().for_each(|(i, leaf)| {
                let mut block = [0; 64];
                for (lane, to) in block.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                    *to = u128::from(lanes.get(i << FEW | lane)).to_le_bytes();
                }
                platform.compress_in_place(leaf, &block, 64, 0, flags);
            });
        }
        let mut nodes: Vec<Root> = leaves.into_iter().map(|leaf| {
            let mut out = [0; 32];
            out.as_chunks_mut::<4>().0.iter_mut().zip(leaf).for_each(|(to, word)| *to = word.to_le_bytes());
            out
        }).collect();
        for _ in 0..gap {
            nodes.par_iter_mut().for_each(|node| *node = blake3::hash([*node; 2].as_flattened()).into());
        }
        while nodes.len() > 1 {
            nodes = nodes.par_chunks(2).map(|two| blake3::hash(two.as_flattened()).into()).collect();
        }
        nodes[0]
    }
}

/// What BLAKE3 begins with.
const START: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
/// The root of the hash tree over the pinned columns.
pub type Root = [u8; 32];

impl Shape {
    /// `lens`: how many elements each table has. `pins`: for each root how many the pinned columns of each table have, and after how many others.
    pub fn new(lens: Vec<usize>, pins: Vec<Vec<(usize, usize)>>, log_inverse_rate: usize) -> Self {
        assert!(pins.iter().all(|of| of.len() == lens.len()));
        let queries = n_queries(log_inverse_rate);
        let specs = lens.iter().map(|len| OracleSpec {
            len: *len,
            is_zk: true,
        });
        let schedule = OracleSchedule::from_rounds([specs.collect::<Vec<_>>()]);
        // A row of the pad for each query
        let mut layout = layout_rounds(&schedule, queries << LOG_LANES).remove(0);
        let pins = pins.into_iter().map(|of| Pins::new(of, log_inverse_rate));
        let pins: Vec<_> = pins.map(|p| p.expect("columns for each root")).collect();
        // One code opens all of them, so tables that are smaller than what is pinned have empty rows
        let least = pins.iter().map(|p| p.size.log_rows).max().unwrap_or(0);
        layout.log_len = layout.log_len.max(least + LOG_LANES);
        let log_rows = layout.log_len - LOG_LANES;
        let scheme = BinaryMerkleTreeScheme::<B128, Suite>::new();
        // The steps that upstream finds best for a mask beside its message are so for one codeword as well
        let like = OracleSpec {
            len: 1 << log_rows,
            is_zk: true,
        };
        let (like, _) = FRIParams::optimal_for_batch(&scheme, &[like], log_inverse_rate, queries);
        let code = ReedSolomonCode::new(log_rows, log_inverse_rate);
        let fri = FRIParams::new(code, 0, like.fold_arities().to_vec(), queries);
        Self {
            lens,
            layout,
            fri,
            pins,
        }
    }
    /// How large each array of pinned columns is.
    pub fn pin_sizes(&self) -> Vec<PinSize> {
        self.pins.iter().map(|p| p.size).collect()
    }
    /// In which array a table's pinned columns are, how many elements they have, which of the table's elements is the first, and their place as of `place`.
    pub fn pins(&self, table: usize) -> Option<(usize, usize, usize, (usize, usize))> {
        let array = self.pins.iter().position(|p| p.lens[table] > 0)?;
        let p = &self.pins[array];
        Some((array, p.lens[table], p.begins[table], p.places[table]))
    }

    /// Elements, as a power of two, pad and all.
    pub fn log_len(&self) -> usize {
        self.layout.log_len
    }
    pub fn log_rows(&self) -> usize {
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
    pub fn log_inverse_rate(&self) -> usize {
        self.fri.rs_code().log_inv_rate()
    }
    /// The domain that the codes need, as a power of two.
    pub fn log_domain(&self) -> usize {
        self.fri.rs_code().log_len()
    }

    /// The lanes' codewords, made in the place of the array that `lanes` begins with. They are the largest thing that a prover has, so they are only there while leaves are hashed.
    fn encode<P, N>(&self, lanes: Vec<P>, ntt: &N) -> FieldVec<P, GlobalAllocator>
    where
        P: PackedField<Scalar = B128>,
        N: AdditiveNTT<Field = B128> + Sync,
    {
        self.fri.rs_code().encode_batch_in_place(ntt, self.backwards(lanes), LOG_LANES)
    }
    /// So the pad is the lowest coefficients.
    fn backwards<P: PackedField<Scalar = B128>>(
        &self,
        mut lanes: Vec<P>,
    ) -> FieldVec<P, GlobalAllocator> {
        let row = LANES >> P::LOG_WIDTH;
        let (low, high) = lanes.split_at_mut(1 << (self.log_len() - 1 - P::LOG_WIDTH));
        (low.par_chunks_mut(row))
            .zip(high.par_chunks_mut(row).rev())
            .with_min_len(TASK / row)
            .for_each(|(a, b)| a.swap_with_slice(b));
        FieldBuffer::new(self.log_len(), lanes)
    }
    /// What `encode` has at these places. Every layer of the transform halves what a place depends on, so the last ones are done for each place by itself. And it takes a few lanes after the other: at
    /// this point there is no room for a codeword of all of them, least of all in one piece.
    fn encode_at<P, N>(&self, array: &[P], ntt: &N, places: &[usize]) -> Vec<Vec<B128>>
    where
        P: PackedField<Scalar = B128>,
        N: AdditiveNTT<Field = B128> + Sync,
    {
        let code = self.fri.rs_code();
        // With 230 places, each on its own, this is as much as one layer for a code of a million
        let last = 12.min(code.log_dim());
        let log_few = 2.max(P::LOG_WIDTH);
        let (row, few) = (LANES >> P::LOG_WIDTH, 1 << (log_few - P::LOG_WIDTH));
        let mut out = vec![Vec::with_capacity(LANES); places.len()];
        for from in (0..row).step_by(few) {
            let n = array.len() / row * few;
            let mut all = Vec::with_capacity(n << code.log_inv_rate());
            all.spare_capacity_mut()[..n]
                .par_chunks_mut(few)
                .zip(array.par_chunks(row).rev())
                .with_min_len(TASK / row)
                .for_each(|(to, lanes)| {
                    to.write_copy_of_slice(&lanes[from..][..few]);
                });
            // SAFETY: the rows are as many as in the array, and each was written.
            unsafe { all.set_len(n) };
            let mut all = FieldBuffer::new(code.log_dim() + log_few, all);
            all.repeat_extend(code.log_len() + log_few);
            ntt.forward_transform(all.as_mut_view(), code.log_inv_rate(), last + log_few);
            let at = |place: &usize| {
                let mut block = place >> last;
                let mut part = all.as_ref()[(block * few) << last..][..few << last].to_vec();
                for left in (0..last).rev() {
                    let by = P::broadcast(ntt.twiddle(code.log_len() - 1 - left, block));
                    let high = part.split_off(few << left);
                    part.iter_mut().zip(&high).for_each(|(low, high)| *low += *high * by);
                    let bit = place >> left & 1;
                    if bit == 1 {
                        part.iter_mut().zip(&high).for_each(|(low, high)| *low += *high);
                    }
                    block = block << 1 | bit;
                }
                part
            };
            let parts: Vec<Vec<P>> = places.par_iter().map(at).collect();
            out.iter_mut().zip(parts).for_each(|(out, part)| out.extend(P::iter_slice(&part)));
        }
        out
    }
    /// Room for an array, zeros so far, and for the codewords that it becomes.
    fn room<P: PackedField<Scalar = B128>>(&self) -> Vec<P> {
        let n = 1 << (self.log_len() - P::LOG_WIDTH);
        let mut all = Vec::with_capacity(n << self.fri.rs_code().log_inv_rate());
        let empty = all.spare_capacity_mut()[..n].par_chunks_mut(TASK);
        empty.for_each(|part| part.fill(MaybeUninit::new(P::zero())));
        // SAFETY: all of them were written.
        unsafe { all.set_len(n) };
        all
    }

    /// The tables in their places, and the random rows. `tables`: the words of each, two to an element.
    fn lay_out<P: PackedField<Scalar = B128>>(
        &self,
        tables: &[&[Word]],
        pad: &[B128],
        array: &mut [P],
    ) {
        let mut array = FieldBuffer::new(self.log_len(), array);
        for (i, (table, len)) in tables.iter().zip(&self.lens).enumerate() {
            let (log, offset) = self.place(i);
            // What is after the table's own elements are its pinned columns
            let words = table[..2 * len].as_chunks::<2>().0;
            // Another table may lie in what this one leaves of its place
            let whole = len >> P::LOG_WIDTH;
            let from = offset << log;
            let mut done = 0;
            if from.is_multiple_of(P::WIDTH) {
                let to = &mut array.as_mut()[from >> P::LOG_WIDTH..][..whole];
                to.par_chunks_mut(TASK)
                    .zip(words.par_chunks(TASK << P::LOG_WIDTH))
                    .for_each(|(to, from)| {
                        for (to, from) in to.iter_mut().zip(from.chunks_exact(P::WIDTH)) {
                            *to = P::from_fn(|i| element(&from[i]));
                        }
                    });
                done = whole << P::LOG_WIDTH;
            }
            (done..*len).for_each(|k| array.set(from + k, element(&words[k])));
        }
        self.layout.pad().zip(pad).for_each(|(i, x)| array.set(i, *x));
    }

    /// Says the root of the hash tree, which is all that a proof begins with. `tables`: the words of each, two to an element.
    pub fn commit<P, A, N>(
        &self,
        tables: &[&[Word]],
        transcript: &mut ProverTranscript<Drawn>,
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
        let pad: Vec<B128> = self.layout.pad().map(|_| B128::random(&mut rng)).collect();
        let log_rows = self.log_rows();
        let mut masks = alloc.alloc::<P>(1 << (log_rows - P::LOG_WIDTH));
        randoms(&mut masks, 1 << (log_rows - P::LOG_WIDTH), &mut rng, |rng| P::random(rng));
        let mask = FieldBuffer::new(log_rows, masks);

        let row = LANES >> P::LOG_WIDTH;
        let code = self.fri.rs_code();
        let mut lanes = self.room::<P>();
        self.lay_out(tables, &pad, &mut lanes);
        let lanes = self.encode(lanes, ntt);
        let mask_code = encode_interleaved(&self.fri, 0, ntt, mask.as_view(), alloc);

        let masks = mask_code.as_view();
        let mut salts: Vec<B128> = Vec::with_capacity(1 << code.log_len());
        randoms(&mut salts, 1 << code.log_len(), &mut rng, |rng| B128::random(rng));
        let leaves = lanes
            .as_ref()
            .par_chunks(row)
            .enumerate()
            .map(|(i, leaf)| P::iter_slice(leaf).chain([masks.get(i), salts[i]]));
        let hasher = Hasher::with_allocator(*alloc);
        let (commitment, tree) = hasher.commit_iterated(leaves, LEAF);
        transcript.message().write(&commitment.root);
        Committed {
            array: None,
            pad,
            mask,
            mask_code,
            salts,
            tree,
            alloc: *alloc,
        }
    }

    /// The root that a proof begins with.
    pub fn receive<C>(&self, channel: &mut C) -> Result<C::Commitment, Error>
    where
        C: MerkleIPVerifierChannel<B128>,
    {
        let depth = self.fri.rs_code().log_len();
        Ok(channel.recv_merkle_commitment(LEAF, depth)?)
    }

    /// That what is committed comes down to `at`. In the open.
    pub fn verify<C>(
        &self,
        commitment: C::Commitment,
        pinned: Vec<C::Commitment>,
        at: &At<C::Elem>,
        channel: &mut C,
    ) -> Result<(), Error>
    where
        C: MerkleIPVerifierChannel<B128>,
        C::Elem: FieldOps<Scalar = B128> + From<B128>,
    {
        if pinned.len() != self.pins.len() || at.pins.len() != self.pins.len() {
            return Err("pinned columns without a root, or a root without any".into());
        }
        let block = |p: &Pins| self.log_rows() - p.size.log_rows;
        let mut channel = Folding {
            weights: at.weights(),
            pins: at.pin_weights(&self.pin_sizes()).into_iter().zip(self.pins.iter().map(block)).collect(),
            inner: channel,
        };
        verify_sumcheck_basefold(
            &self.fri,
            &[Of::Tables((commitment, pinned))],
            at.value.clone(),
            self.log_rows(),
            None,
            |rho, _| {
                let same = at.rows.iter().zip(rho);
                same.map(|(a, b)| C::Elem::one() + a.clone() + b.clone())
                    .product()
            },
            &mut channel,
        )?;
        Ok(())
    }
}

/// A proof's own bytes, as what a check reads.
pub fn hashes(
    transcript: &mut VerifierTranscript<Drawn>,
) -> VerifierMerkleTranscriptChannel<
    &mut VerifierTranscript<Drawn>,
    Drawn,
    B128,
    Suite,
> {
    VerifierMerkleTranscriptChannel::new(transcript)
}
/// A channel that can open leaves of trees whose roots it doesn't get from the proof. `which`: the first, the second and so on of those that a proof is checked with.
pub trait KnownRoots: MerkleIPVerifierChannel<B128> {
    fn known_root(&mut self, which: usize, root: Root, leaf_size: usize, depth: usize) -> Self::Commitment;
}
impl<T, C> KnownRoots for VerifierMerkleTranscriptChannel<T, C, B128, Suite>
where
    T: BorrowMut<VerifierTranscript<C>>,
    C: Challenger,
{
    fn known_root(&mut self, _: usize, root: Root, leaf_size: usize, depth: usize) -> Self::Commitment {
        TranscriptMerkleCommitment {
            commitment: Commitment {
                root: root.into(),
                depth,
            },
            leaf_size,
        }
    }
}

/// What a prover keeps of the pinned columns. Everybody makes the same.
pub struct Pinned<P: PackedField<Scalar = B128>> {
    pub root: Root,
    size: PinSize,
    array: FieldVec<P, GlobalAllocator>,
    lanes: FieldVec<P, GlobalAllocator>,
    tree: Tree<GlobalAllocator>,
}
impl<P: PackedField<Scalar = B128>> Pinned<P> {
    pub fn array(&self) -> FieldSlice<'_, P> {
        self.array.as_view()
    }
    /// What each lane has at a point for the array's own rows.
    pub fn at(&self, rows: &[B128]) -> Vec<B128> {
        let eq = eq_ind_partial_eval::<B128>(rows);
        assert_eq!(rows.len(), self.size.log_rows);
        let log_lanes = self.size.log_lanes;
        (0..1 << log_lanes)
            .into_par_iter()
            .map(|lane| {
                let each = eq.as_ref().iter().enumerate();
                each.map(|(row, e)| self.array.get(row << log_lanes | lane) * *e)
                    .sum()
            })
            .collect()
    }
}

/// Where the lanes and the mask are opened together, and what they have there.
#[derive(Clone, Debug)]
pub struct At<E> {
    /// The point, for the rows.
    pub rows: Vec<E>,
    /// The random numbers that bring the lanes together, and the one that brings them to the mask.
    pub lanes: Vec<E>,
    pub mask: E,
    /// The one that brings the pinned lanes to them, for each array.
    pub pins: Vec<E>,
    pub value: E,
}
impl<E: FieldOps> At<E> {
    /// For each array.
    fn pin_weights(&self, sizes: &[PinSize]) -> Vec<Vec<E>> {
        let each = self.pins.iter().zip(sizes).map(|(by, size)| {
            let eq = eq_ind_partial_eval_scalars(&self.lanes[..size.log_lanes]).into_iter();
            eq.map(|w| w * by.clone()).collect()
        });
        each.collect()
    }
    fn weights(&self) -> Vec<E> {
        let eq = eq_ind_partial_eval_scalars(&self.lanes).into_iter();
        eq.map(|w| w * self.mask.clone()).collect()
    }
}

/// What the prover keeps of the tables.
pub struct Committed<P: PackedField<Scalar = B128>, A: Allocator> {
    /// Not there until they are opened: it has nothing that the tables themselves don't.
    array: Option<FieldVec<P, GlobalAllocator>>,
    pad: Vec<B128>,
    mask: FieldVec<P, A>,
    mask_code: FieldVec<P, A>,
    /// One random number in each leaf, hashed and never opened into anything: without it whoever guesses the tables could check the guess against the hash of a leaf beside an opened one, whose
    /// lanes and mask follow from the guess and the codeword that is opened there.
    salts: Vec<B128>,
    tree: Tree<A>,
    alloc: A,
}

impl<P, A> Committed<P, A>
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
{
    /// Lays the tables out for the opening. Nothing needs them any more after that.
    pub fn lay_out(&mut self, shape: &Shape, tables: &[&[Word]]) {
        let mut array = filled(&GlobalAllocator, shape.log_len(), P::zero());
        shape.lay_out(tables, &self.pad, array.as_mut());
        self.array = Some(array);
    }
    /// The lanes of these leaves.
    fn leaves<N>(&self, shape: &Shape, ntt: &N, places: &[usize]) -> Vec<Vec<B128>>
    where
        N: AdditiveNTT<Field = B128> + Sync,
    {
        shape.encode_at(self.laid_out().as_ref(), ntt, places)
    }
    fn laid_out(&self) -> &FieldVec<P, GlobalAllocator> {
        self.array.as_ref().expect("tables that are laid out")
    }
    pub fn array(&self) -> FieldSlice<'_, P> {
        self.laid_out().as_view()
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
        let sums = (self.laid_out().as_ref().par_chunks(words << 8))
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
    pub fn open<N, B>(
        &self,
        shape: &Shape,
        pinned: &[&Pinned<P>],
        at: &At<B128>,
        transcript: &mut ProverTranscript<Drawn>,
        ntt: &N,
        alloc: &B,
    ) where
        N: AdditiveNTT<Field = B128> + Sync,
        B: Allocator,
    {
        let words = LANES >> P::LOG_WIDTH;
        let weights: Vec<P> = (at.weights().chunks(P::WIDTH))
            .map(|w| P::from_scalars(w.iter().copied()))
            .collect();
        let mut one = alloc.alloc::<P>(self.mask.as_ref().len());
        one.resize(self.mask.as_ref().len(), P::zero());
        one.par_iter_mut()
            .zip(self.mask.as_ref())
            .zip(self.laid_out().as_ref().par_chunks(words << P::LOG_WIDTH))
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
        for (p, weights) in pinned.iter().zip(at.pin_weights(&shape.pin_sizes())) {
            let PinSize { log_lanes, log_rows } = p.size;
            // Its rows are the last ones of their blocks
            let log_block = shape.log_rows() - log_rows;
            let sum = |row: usize| -> B128 {
                let each = weights.iter().enumerate();
                each.map(|(lane, w)| p.array.get(row << log_lanes | lane) * *w).sum()
            };
            one.par_iter_mut().enumerate().for_each(|(k, to)| {
                let last = (1 << log_block) - 1;
                let first = k << P::LOG_WIDTH;
                // Most words have none
                if log_block > P::LOG_WIDTH && (first + P::WIDTH - 1) & last != last {
                    return;
                }
                *to += P::from_fn(|i| match (first + i) & last == last {
                    true => sum((first + i) >> log_block),
                    false => B128::zero(),
                });
            });
        }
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
            shape,
            ntt,
            pinned,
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
struct Opening<'a, P: PackedField<Scalar = B128>, A: Allocator, B: Allocator, N> {
    transcript: &'a mut ProverTranscript<Drawn>,
    tables: &'a Committed<P, A>,
    shape: &'a Shape,
    ntt: &'a N,
    pinned: &'a [&'a Pinned<P>],
    alloc: &'a B,
}
type Hashes<'t, A> = ProverMerkleTranscriptChannel<
    &'t mut ProverTranscript<Drawn>,
    Drawn,
    B128,
    Suite,
    A,
>;
impl<P: PackedField<Scalar = B128>, A: Allocator, B: Allocator, N> Opening<'_, P, A, B, N> {
    fn own(&mut self) -> Hashes<'_, B> {
        let hasher = Hasher::with_allocator(*self.alloc);
        ProverMerkleTranscriptChannel::with_merkle_prover(self.transcript, hasher)
    }
}
impl<P: PackedField<Scalar = B128>, A: Allocator, B: Allocator, N: AdditiveNTT<Field = B128> + Sync> IPProverChannel<B128>
    for Opening<'_, P, A, B, N> {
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
impl<P: PackedField<Scalar = B128>, A: Allocator, B: Allocator, N: AdditiveNTT<Field = B128> + Sync> WordIPProverChannel<B128>
    for Opening<'_, P, A, B, N> {
    type Word = Word;
    fn observe_words(&mut self, words: &[Word]) {
        WordIPProverChannel::<B128>::observe_words(self.transcript, words);
    }
    fn sample_bits(&mut self, bits: usize) -> Word {
        WordIPProverChannel::<B128>::sample_bits(self.transcript, bits)
    }
}
impl<P: PackedField<Scalar = B128>, A: Allocator, B: Allocator, N: AdditiveNTT<Field = B128> + Sync> MerkleIPProverChannel<B128>
    for Opening<'_, P, A, B, N>
{
    type Commitment = Of<(), <Hashes<'static, B> as MerkleIPProverChannel<B128>>::Commitment>;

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
        let (tables, hasher) = (self.tables, Hasher::with_allocator(self.tables.alloc));
        let layer = (hasher.scheme()).optimal_verify_layer(indices.len(), tables.tree.log_len);
        let mut advice = self.transcript.decommitment();
        advice.write_slice(hasher.layer(&tables.tree, layer));
        let places: Vec<usize> = (indices.iter())
            .map(|i| usize::try_from(i.as_u64()).expect("a place in the tables"))
            .collect();
        let leaves = tables.leaves(self.shape, self.ntt, &places);
        for (index, leaf) in places.into_iter().zip(leaves) {
            let (mask, salt) = (tables.mask_code.get(index), tables.salts[index]);
            advice.write_scalar_iter(leaf.into_iter().chain([mask, salt]));
            hasher.prove_opening(&tables.tree, layer, index, &mut advice);
        }
        for p in self.pinned {
            let hasher = Hasher::with_allocator(GlobalAllocator);
            let layer = (hasher.scheme()).optimal_verify_layer(indices.len(), p.tree.log_len);
            advice.write_slice(hasher.layer(&p.tree, layer));
            let log_block = tables.tree.log_len - p.tree.log_len;
            let log_lanes = p.size.log_lanes;
            for index in indices {
                let index = usize::try_from(index.as_u64()).expect("a place in the tables") >> log_block;
                let leaf = (0..1 << log_lanes).map(|lane| p.lanes.get(index << log_lanes | lane));
                advice.write_scalar_iter(leaf);
                hasher.prove_opening(&p.tree, layer, index, &mut advice);
            }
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
struct Folding<'a, C: IPVerifierChannel<B128>> {
    inner: &'a mut C,
    weights: Vec<C::Elem>,
    /// Of the pinned lanes of each array, and how many rows there are to one of theirs, as a power of two.
    pins: Vec<(Vec<C::Elem>, usize)>,
}
impl<C: IPVerifierChannel<B128>> IPVerifierChannel<B128> for Folding<'_, C> {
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
impl<C: WordIPVerifierChannel<B128>> WordIPVerifierChannel<B128> for Folding<'_, C> {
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
impl<C: MerkleIPVerifierChannel<B128>> MerkleIPVerifierChannel<B128> for Folding<'_, C> {
    type Commitment = Of<(C::Commitment, Vec<C::Commitment>), C::Commitment>;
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
    ) -> Result<Vec<C::Elem>, MerkleError> {
        match commitment {
            Of::Own(own) => self.inner.recv_openings(own, indices),
            Of::Tables((tables, pinned)) => {
                let sum = |lanes: &[C::Elem], weights: &[C::Elem]| {
                    let each = lanes.iter().zip(weights);
                    each.map(|(a, w)| a.clone() * w.clone()).sum::<C::Elem>()
                };
                let leaves = self.inner.recv_openings(tables, indices)?;
                let mut together: Vec<_> = leaves
                    .chunks(LEAF)
                    .map(|leaf| leaf[LANES].clone() + sum(&leaf[..LANES], &self.weights))
                    .collect();
                for (pinned, (weights, log_block)) in pinned.iter().zip(&self.pins) {
                    let block = |index: &C::Word| index.clone() >> *log_block as u32;
                    let blocks: Vec<_> = indices.iter().map(block).collect();
                    let leaves = self.inner.recv_openings(pinned, &blocks)?;
                    for (all, leaf) in together.iter_mut().zip(leaves.chunks(weights.len())) {
                        *all += sum(leaf, weights);
                    }
                }
                Ok(together)
            }
        }
    }
    fn recv_committed_vector(
        &mut self,
        commitment: &Self::Commitment,
    ) -> Result<Vec<C::Elem>, MerkleError> {
        match commitment {
            Of::Own(own) => self.inner.recv_committed_vector(own),
            Of::Tables(_) => unreachable!("BaseFold commits to its last codeword itself"),
        }
    }
}

#[cfg(test)]
mod tests {
    use binius_alloc::BufferPool;
    use binius_field::Field;
    use binius_math::{
        multilinear::evaluate::evaluate,
        ntt::{NeighborsLastMultiThread, domain_context::GaoMateerPreExpanded},
    };
    use binius_hash::hash_serialize;
    use rand::{Rng, SeedableRng, rng, rngs::StdRng};

    use super::*;
    use crate::system::Packed;

    type Array<'a> = Committed<Packed, &'a BufferPool>;

    /// Whether an opening of tables of these sizes holds, with `change` between the commitment and the opening.
    fn opens(lens: &[usize], change: impl Fn(&mut Array, &mut At<B128>)) -> bool {
        let shape = Shape::new(lens.to_vec(), vec![], 1);
        let pool = BufferPool::new();
        let mut rng = StdRng::from_rng(&mut rng());
        let tables: Vec<Vec<Word>> = lens
            .iter()
            .map(|len| (0..2 * len).map(|_| Word(rng.next_u64())).collect())
            .collect();
        let views: Vec<_> = tables.iter().map(|t| &t[..]).collect();
        let ntt =
            NeighborsLastMultiThread::new(GaoMateerPreExpanded::generate(shape.log_domain()), 1);
        let mut transcript = ProverTranscript::new(Drawn::default());
        let mut committed = shape.commit(&views, &mut transcript, &ntt, &mut rng, &&pool);
        committed.lay_out(&shape, &views);
        // Each table is where the shape says
        for (i, (table, len)) in tables.iter().zip(lens).enumerate() {
            let (log, offset) = shape.place(i);
            let from = offset << log;
            let own = |k: usize| table[2 * k].0 as u128 | (table[2 * k + 1].0 as u128) << 64;
            assert!((0..*len).all(|k| committed.array().get(from + k) == B128::new(own(k))));
        }
        let mut point = |n| -> Vec<_> { (0..n).map(|_| B128::random(&mut rng)).collect() };
        let (rows, by_lane) = (point(shape.log_rows()), point(LOG_LANES));
        let (lanes, mask) = committed.at(&rows);
        let within = |low: &[B128]| evaluate(committed.laid_out(), &[low, &rows].concat());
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
            pins: vec![],
        };
        change(&mut committed, &mut at);
        committed.open(&shape, &[], &at, &mut transcript, &ntt, &&pool);
        let mut transcript =
            VerifierTranscript::new(Drawn::default(), transcript.finalize());
        let commitment = shape.receive(&mut hashes(&mut transcript)).unwrap();
        let opened = shape.verify(commitment, vec![], &at, &mut hashes(&mut transcript));
        opened.is_ok() && transcript.finalize().is_ok()
    }

    #[test]
    fn what_was_committed_opens() {
        for lens in [&[128][..], &[5000, 300, 4096, 130], &[1 << 14; 3]] {
            assert!(opens(lens, |_, _| ()));
        }
    }

    /// Whoever knows the tables and the mask's codeword at a leaf (from the codeword that is opened beside it) can't tell from the leaf's hash whether they are right.
    #[test]
    fn a_leaf_beside_an_opened_one_tells_nothing() {
        let lens = [5000, 300];
        let shape = Shape::new(lens.to_vec(), vec![], 1);
        let tables = lens.map(|n| vec![Word(7); 2 * n]);
        let views = tables.each_ref().map(|t| &t[..]);
        let ntt = NeighborsLastMultiThread::new(GaoMateerPreExpanded::generate(shape.log_domain()), 1);
        let mut transcript = ProverTranscript::new(Drawn::default());
        let mut all = shape.commit::<B128, _, _>(&views, &mut transcript, &ntt, StdRng::seed_from_u64(1), &GlobalAllocator);
        all.lay_out(&shape, &views);
        let hasher = Hasher::with_allocator(GlobalAllocator);
        let leaves = hasher.layer(&all.tree, all.tree.log_len);
        let places = [0, 1, 77, (1 << shape.fri.rs_code().log_len()) - 1];
        for (i, lanes) in places.into_iter().zip(all.leaves(&shape, &ntt, &places)) {
            let known: Vec<B128> = lanes.into_iter().chain([all.mask_code.get(i)]).collect();
            let guess = hash_serialize::<B128, LeafHash>(&known).unwrap();
            assert_ne!(guess, leaves[i]);
            let salted = [known, vec![all.salts[i]]].concat();
            assert_eq!(hash_serialize::<B128, LeafHash>(&salted).unwrap(), leaves[i]);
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
            all.array.as_mut().unwrap().set(77, B128::ZERO);
            let (lanes, mask) = all.at(&at.rows);
            let lanes = FieldBuffer::<B128>::from_values(&lanes);
            at.value = mask + at.mask * evaluate(&lanes, &at.lanes);
        }));
        // Leaves that aren't those of the tree
        assert!(!opens(&lens, |all, _| {
            all.mask_code.as_mut().iter_mut().for_each(|w| *w += *w * *w)
        }));
    }
}
