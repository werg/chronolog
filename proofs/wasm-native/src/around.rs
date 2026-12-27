//! The check of a proof that hides: the inner check over numbers that nobody sees, and the wrapper's proof (Binius64's Iron Spartan) that it went well.
//!
//! Every number that the prover says is hidden under a random one, which the wrapper commits to. What the verifier does with numbers that all may know, such as the random ones that it draws, it does
//! itself, and hands the results to the wrapper as its public words. Upstream has a channel for that over plain field elements (`ZKWrappedVerifierChannel`). This one is over whatever the channel below
//! has, so that a proof's bytes and the recorder (`record`) go through the same check. Which wire has which number has to be as in the circuit that upstream's builder made: `CircuitElem` does the
//! arithmetic for both.

use std::{cell::RefCell, rc::Rc, sync::Arc};

use binius_core::Word;
use binius_field::{Field, field::FieldOps};
use binius_iop::{
    basefold::channel::{BaseFoldOracle, BaseFoldVerifierChannel},
    channel::{IOPVerifierChannel, OracleSpec, TransparentEvalFn},
    merkle_channel::MerkleIPVerifierChannel,
};
use binius_ip::channel::{Error, IPVerifierChannel, WordIPVerifierChannel};
use binius_spartan_frontend::{
    circuit_builder::{CircuitBuilder, WireAllocator},
    compiler::compile,
    constraint_system::{ConstraintWire, WireKind, WitnessLayout},
};
use binius_spartan_verifier::{
    IOPVerifier,
    constraint_system::ConstraintSystemPadded,
    wrapper::{IronSpartanBuilderChannel, circuit_elem::CircuitElem},
};
use binius_verifier::config::B128;

use crate::record::Num;

/// What a check computes with: field elements, or cells that write down what is done with them.
pub(crate) trait Number: FieldOps<Scalar = B128> + From<B128> + Copy + 'static {
    fn value(&self) -> B128;
    /// A number that the check doesn't make itself, only what has to hold for it.
    fn said(value: B128) -> Self;
}
impl Number for B128 {
    fn value(&self) -> B128 {
        *self
    }
    fn said(value: B128) -> Self {
        value
    }
}
impl Number for Num {
    fn value(&self) -> B128 {
        Num::value(self)
    }
    fn said(value: B128) -> Self {
        Num::said(value)
    }
}

/// The circuit of the wrapper: that a verifier would have been content.
pub(crate) struct Around {
    pub verifier: IOPVerifier<B128>,
    pub layout: Arc<WitnessLayout<B128>>,
    constants: Vec<B128>,
    /// How many products it has, before they are filled up to a power of two.
    pub products: usize,
}
impl Around {
    pub fn new(inner: IronSpartanBuilderChannel<B128>) -> Self {
        let (cs, layout) = compile(inner.finish());
        if std::env::var_os("WASM_NATIVE_TIMES").is_some() {
            eprintln!(
                "around it: {} public, {} random, {} private, {} products",
                cs.n_public(),
                cs.n_precommit(),
                cs.n_private(),
                cs.mul_constraints().len()
            );
        }
        Self {
            constants: cs.constants().to_vec(),
            products: cs.mul_constraints().len(),
            verifier: IOPVerifier::new(ConstraintSystemPadded::new(cs)),
            layout: Arc::new(layout.with_blinding()),
        }
    }
}

/// Makes the wrapper's public words, each where the circuit has it. A wire has a number if all may know it, and none otherwise.
pub(crate) struct Public<E> {
    derived: WireAllocator,
    words: Vec<E>,
    layout: Arc<WitnessLayout<B128>>,
    /// The wrapper's circuit has nothing of what is computed from here on, so nobody would hold a hint.
    closed: bool,
}
impl<E: Number> Public<E> {
    fn new(of: &Around) -> Self {
        let mut words = vec![E::from(B128::ZERO); of.layout.public_size()];
        words.iter_mut().zip(&of.constants).for_each(|(w, c)| *w = E::from(*c));
        Self {
            derived: WireAllocator::new(WireKind::Derived),
            words,
            layout: of.layout.clone(),
            closed: false,
        }
    }
    fn put(&mut self, wire: ConstraintWire, value: E) -> Option<E> {
        // One that no constraint reads has no place
        if let Some(at) = self.layout.get(&wire) {
            assert!(!self.closed, "a public word after the last");
            self.words[at.index as usize] = value;
        }
        Some(value)
    }
    fn derive(&mut self, value: E) -> Option<E> {
        let wire = self.derived.alloc();
        self.put(wire, value)
    }
}
impl<E: Number> CircuitBuilder for Public<E> {
    type Wire = Option<E>;
    type Field = B128;

    // The wrapper's constraints hold these, over the public words
    fn assert_zero(&mut self, _: Self::Wire) {}
    fn assert_eq(&mut self, _: Self::Wire, _: Self::Wire) {}

    fn constant(&mut self, value: B128) -> Self::Wire {
        Some(value.into())
    }
    fn add(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire {
        let sum = a? + b?;
        self.derive(sum)
    }
    fn mul(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire {
        let product = a? * b?;
        self.derive(product)
    }
    // What a hint has to fulfill is in the constraints as well, so here it is only said
    fn hint<H: Fn([B128; IN]) -> [B128; OUT], const IN: usize, const OUT: usize>(
        &mut self,
        inputs: [Self::Wire; IN],
        f: H,
    ) -> [Self::Wire; OUT] {
        assert!(!self.closed, "{NO_HINTS}");
        if inputs.iter().any(Option::is_none) {
            return [None; OUT];
        }
        f(inputs.map(|x| x.expect("looked at above").value())).map(|x| self.derive(E::said(x)))
    }
    fn hint_varsize<H: FnOnce(&[B128]) -> Vec<B128>>(
        &mut self,
        inputs: &[Self::Wire],
        out_len: usize,
        f: H,
    ) -> Vec<Self::Wire> {
        assert!(!self.closed, "{NO_HINTS}");
        let values: Option<Vec<B128>> = inputs.iter().map(|x| x.map(|x| x.value())).collect();
        let Some(values) = values else {
            return vec![None; out_len];
        };
        let out = f(&values);
        assert_eq!(out.len(), out_len);
        out.into_iter().map(|x| self.derive(E::said(x))).collect()
    }
}

const NO_HINTS: &str = "a hint where a commitment is opened: no constraint would hold it";

type Elem<E> = CircuitElem<B128, Public<E>>;
/// What everybody knows of a number, if everybody does.
pub(crate) fn known<E: Number>(of: &Elem<E>) -> Option<E> {
    match of {
        CircuitElem::Constant(value) => Some((*value).into()),
        CircuitElem::Wire { wire, .. } => *wire,
    }
}

/// The channel of the inner check.
pub(crate) struct Hidden<'a, C: MerkleIPVerifierChannel<B128, Elem: Number>> {
    below: BaseFoldVerifierChannel<'a, B128, C>,
    around: &'a Around,
    /// The numbers that hide, which are committed to before anything else.
    keys: BaseFoldOracle,
    public: Rc<RefCell<Public<C::Elem>>>,
    shown: WireAllocator,
    key: WireAllocator,
    /// How many commitments are left for the wrapper itself.
    last: usize,
}
impl<'a, C: MerkleIPVerifierChannel<B128, Elem: Number>> Hidden<'a, C> {
    pub fn new(
        mut below: BaseFoldVerifierChannel<'a, B128, C>,
        around: &'a Around,
    ) -> Result<Self, binius_iop::channel::Error> {
        let schedule = around.verifier.oracle_schedule();
        let (own, all) = (schedule.specs(), below.remaining_oracle_specs());
        let last = own.len() - 1;
        assert!(all[0] == own[0] && all[all.len() - last..] == own[1..], "the wrapper's commitments");
        let keys = below.recv_oracle(own[0].len, true)?;
        Ok(Self {
            below,
            around,
            keys,
            public: Rc::new(RefCell::new(Public::new(around))),
            shown: WireAllocator::new(WireKind::InOut),
            key: WireAllocator::new(WireKind::Precommit),
            last,
        })
    }

    fn show(&mut self, value: C::Elem) -> Elem<C::Elem> {
        let wire = self.shown.alloc();
        let wire = self.public.borrow_mut().put(wire, value);
        CircuitElem::wire(&self.public, wire)
    }
    fn hide(&mut self) -> (Elem<C::Elem>, usize) {
        let wire = self.key.alloc();
        (CircuitElem::wire(&self.public, None), wire.id() as usize)
    }

    /// The wrapper's own proof, and all commitments opened at once.
    pub fn finish(mut self) -> Result<C, crate::Error> {
        let words = self.public.borrow().words.clone();
        self.around.verifier.verify(self.keys, &words, &mut self.below)?;
        // What is opened still computes with elements of `public`: sums and products, which are written down like any others
        self.public.borrow_mut().closed = true;
        let channel = self.below.finish()?;
        Ok(channel)
    }
}

impl<C: MerkleIPVerifierChannel<B128, Elem: Number>> IPVerifierChannel<B128> for Hidden<'_, C> {
    type Elem = Elem<C::Elem>;

    fn recv_one(&mut self) -> Result<Self::Elem, Error> {
        let value = self.below.recv_one()?;
        let shown = self.show(value);
        Ok(shown - self.hide().0)
    }
    fn recv_public_claim(&mut self) -> Result<Self::Elem, Error> {
        let value = self.below.recv_one()?;
        Ok(self.show(value))
    }
    fn sample(&mut self) -> Self::Elem {
        let value = self.below.sample();
        self.show(value)
    }
    fn observe_one(&mut self, value: B128) -> Self::Elem {
        let value = self.below.observe_one(value);
        self.show(value)
    }
    fn assert_zero(&mut self, value: Self::Elem) -> Result<(), Error> {
        match value {
            CircuitElem::Constant(c) if c != B128::ZERO => Err(Error::InvalidAssert),
            // The wrapper shows it
            _ => Ok(()),
        }
    }
}

/// What is 1 at one place of an array and 0 at all others, at a point. The lowest bit of the place is the first coordinate.
fn one_at<E: Number>(place: usize, point: &[E]) -> E {
    assert!(place >> point.len() == 0);
    let bits = point.iter().enumerate().map(|(i, x)| match place >> i & 1 {
        1 => *x,
        _ => E::one() - *x,
    });
    bits.product()
}

const NO_WORDS: &str = "the inner check only says words";
impl<C: MerkleIPVerifierChannel<B128, Elem: Number>> WordIPVerifierChannel<B128> for Hidden<'_, C> {
    type Word = C::Word;

    fn observe_words(&mut self, words: &[Word]) -> Vec<C::Word> {
        self.below.observe_words(words)
    }
    fn subset_sum(&mut self, _: &[Self::Elem], _: &C::Word) -> Self::Elem {
        unimplemented!("{NO_WORDS}")
    }
    fn select(&mut self, _: &[Self::Elem], _: &C::Word) -> Self::Elem {
        unimplemented!("{NO_WORDS}")
    }
    fn sample_bits(&mut self, _: usize) -> C::Word {
        unimplemented!("{NO_WORDS}")
    }
    fn pack_words(&mut self, _: &[C::Word]) -> Vec<Self::Elem> {
        unimplemented!("{NO_WORDS}")
    }
}

impl<C: MerkleIPVerifierChannel<B128, Elem: Number>> IOPVerifierChannel<B128> for Hidden<'_, C> {
    type Oracle = BaseFoldOracle;

    fn remaining_oracle_specs(&self) -> &[OracleSpec] {
        let all = self.below.remaining_oracle_specs();
        &all[..all.len() - self.last]
    }
    fn recv_oracle(
        &mut self,
        len: usize,
        is_witness_dependent: bool,
    ) -> Result<BaseFoldOracle, binius_iop::channel::Error> {
        assert!(!self.remaining_oracle_specs().is_empty(), "a commitment too many");
        self.below.recv_oracle(len, is_witness_dependent)
    }
    /// The claim is hidden like any number that is said. What is opened is what was shown for it, with the number that hides it, which the wrapper's commitment has, as one more operand.
    fn verify_multi_oracle_relation(
        &mut self,
        operands: impl IntoIterator<Item = (BaseFoldOracle, TransparentEvalFn<Self::Elem>)>,
        claim: Self::Elem,
    ) -> Result<(), binius_iop::channel::Error> {
        let shown = self.below.recv_one()?;
        let own = self.show(shown);
        let (key, at) = self.hide();
        self.assert_zero(claim - (own - key))?;
        let of_key: TransparentEvalFn<C::Elem> =
            Box::new(move |point: &[C::Elem]| one_at(at, point));
        let operands: Vec<_> = operands
            .into_iter()
            .map(|(oracle, of)| {
                let public = self.public.clone();
                let of = move |point: &[C::Elem]| {
                    assert!(public.borrow().closed, "opened before all was said");
                    let point: Vec<_> = (point.iter())
                        .map(|x| CircuitElem::wire(&public, Some(*x)))
                        .collect();
                    known(&of(&point)).expect("what is opened depends on random numbers alone")
                };
                (oracle, Box::new(of) as TransparentEvalFn<C::Elem>)
            })
            .collect();
        let all = operands.into_iter().chain([(self.keys.clone(), of_key)]);
        self.below.verify_multi_oracle_relation(all, shown)
    }
}

#[cfg(test)]
mod tests {
    use binius_alloc::GlobalAllocator;
    use binius_iop::{
        basefold::compiler::BaseFoldVerifierCompiler,
        channel::oracle_setup::{DummyElem, OracleSetupChannel},
        merkle_tree::BinaryMerkleTreeScheme,
    };
    use binius_field::arithmetic_traits::{InvertOrZero, Square};
    use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
    use binius_ip_prover::channel::IPProverChannel;
    use binius_math::{
        FieldBuffer,
        ntt::{NeighborsLastMultiThread, domain_context::GaoMateerPreExpanded},
    };
    use binius_spartan_prover::{
        IOPProver,
        wrapper::{ReplayChannel, ZKWrappedProverChannel},
    };
    use binius_transcript::{ProverTranscript, VerifierTranscript};
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;
    use crate::{
        drawn::{Drawn, Suite, n_queries},
        record::{self, record},
        system::Packed,
        wide::hashes,
    };

    const RATE: usize = 2;

    /// Two hidden numbers whose product is `product`, a drawn one, and one that is said in the open: its inverse. The hidden ones are committed to as well, and are opened together.
    /// `hint`: whether that opening asks for a hint.
    fn inner<C>(product: B128, hint: bool, channel: &mut C) -> Result<[C::Elem; 4], crate::Error>
    where
        C: IOPVerifierChannel<B128, Elem: From<B128>>,
    {
        let both = channel.recv_oracle(2, true)?;
        let [a, b] = channel.recv_array()?;
        let drawn = channel.sample();
        let open = channel.recv_public_claim()?;
        channel.assert_zero(a.clone() * b.clone() - C::Elem::from(product))?;
        // SAFETY: it is zero for one of 2^128 proofs, which is then refused
        channel.assert_zero(unsafe { drawn.clone().invert() } - open.clone())?;
        // One more hidden number, which depends on what was drawn
        let line = channel.recv_one()?;
        channel.assert_zero(a.clone() * drawn.clone() + b - line.clone())?;
        let by = drawn.clone();
        let of = move |point: &[C::Elem]| {
            let x = point[0].clone();
            let by = if hint { unsafe { by.clone().invert() } } else { by.clone() };
            by * (C::Elem::one() - x.clone()) + x
        };
        channel.verify_oracle_relation(both, Box::new(of), line)?;
        Ok([a, drawn.clone(), open, drawn.square()])
    }

    fn around(product: B128) -> (Around, BaseFoldVerifierCompiler<B128>) {
        let mut builder = IronSpartanBuilderChannel::new();
        drop(inner(product, false, &mut builder).unwrap());
        let around = Around::new(builder);
        let mut dry = OracleSetupChannel::new(true);
        let cs = around.verifier.constraint_system();
        <OracleSetupChannel as IOPVerifierChannel<B128>>::recv_oracle(&mut dry, cs.precommit_len(), true).unwrap();
        let _ = inner(product, false, &mut dry).unwrap();
        let public = vec![DummyElem::<B128>::default(); 1 << cs.log_public()];
        let _ = around.verifier.verify((), &public, &mut dry);
        let scheme = BinaryMerkleTreeScheme::<B128, Suite>::new();
        let compiler = BaseFoldVerifierCompiler::new(&scheme, dry.into_oracle_schedule(), RATE, n_queries(RATE));
        (around, compiler)
    }

    /// A proof by the circuit for this product.
    fn prove(product: B128, [a, b]: [B128; 2]) -> Vec<u8> {
        let (around, compiler) = around(product);
        let domain = GaoMateerPreExpanded::generate(compiler.max_log_domain_size());
        let compiler = BaseFoldProverCompiler::from_verifier_compiler(
            &compiler,
            NeighborsLastMultiThread::new(domain, 0),
        );
        let prover = IOPProver::new(around.verifier.constraint_system().clone());
        let mut transcript = ProverTranscript::new(Drawn::default());
        let mut rng = StdRng::seed_from_u64(1);
        let below = compiler.create_channel_from_transcript::<Suite, _, _, _>(
            &mut transcript,
            StdRng::seed_from_u64(2),
            GlobalAllocator,
        );
        let replay = |channel: &mut ReplayChannel<B128>| drop(inner(product, false, channel).unwrap());
        let mut channel = ZKWrappedProverChannel::<Packed, _, _, _, _>::new(
            below,
            &prover,
            around.layout.clone(),
            &GlobalAllocator,
            &mut rng,
            replay,
        );
        let two = |[x, y]: [B128; 2]| {
            let mut two = FieldBuffer::<Packed, _>::zeros_in(&GlobalAllocator, 1);
            two.set(0, x);
            two.set(1, y);
            two
        };
        let both = channel.send_oracle(two([a, b]).as_view());
        channel.send_one(a);
        channel.send_one(b);
        let drawn: B128 = channel.sample();
        channel.send_public_claim(drawn.invert_or_zero());
        let line = a * drawn + b;
        channel.send_one(line);
        channel.prove_oracle_relation(both, two([drawn, B128::ONE]), line);
        channel.finish(&mut rng).unwrap();
        transcript.finalize()
    }

    /// Everything but the wrapper's own proof is done, and then that. Whether each went well.
    fn check(product: B128, proof: &[u8]) -> (bool, bool) {
        check_with(product, proof, false)
    }
    fn check_with(product: B128, proof: &[u8], hint: bool) -> (bool, bool) {
        let (around, compiler) = around(product);
        let mut transcript = VerifierTranscript::new(Drawn::default(), proof.to_vec());
        let below = compiler.create_channel(hashes(&mut transcript));
        let mut channel = Hidden::new(below, &around).unwrap();
        let shown = inner(product, hint, &mut channel).map(|all| all.map(|x| known(&x)));
        let Ok([a, drawn, open, square]) = shown else {
            return (false, false);
        };
        // What is hidden has no value here, and what is drawn or said in the open has
        assert!(a.is_none());
        assert_eq!(square, drawn.map(|x| x * x));
        assert!(open.is_some());
        (true, channel.finish().is_ok() && transcript.finalize().is_ok())
    }
    fn recorded(product: B128, proof: &[u8]) -> bool {
        let (around, compiler) = around(product);
        let (out, tape) = record(|| -> Result<(), crate::Error> {
            let channel = record::Channel::new(Some(proof.to_vec()), vec![], vec![]);
            let mut channel = Hidden::new(compiler.create_channel(channel), &around)?;
            drop(inner(product, false, &mut channel)?);
            Ok(channel.finish()?.finish()?)
        });
        out.is_ok() && tape.wrong().is_none()
    }

    /// No constraint of the wrapper would hold it.
    #[test]
    #[should_panic(expected = "a hint where a commitment is opened")]
    fn an_opening_asks_for_no_hints() {
        let [a, b] = [3, 5].map(B128::new);
        check_with(a * b, &prove(a * b, [a, b]), true);
    }

    /// What the inner check finds wrong with hidden numbers, only the wrapper's proof can tell.
    #[test]
    fn only_the_wrapper_sees_what_is_wrong_with_hidden_numbers() {
        let [a, b] = [3, 5].map(B128::new);
        let (right, wrong) = (a * b, a * b + B128::new(1));
        let proof = prove(right, [a, b]);
        assert_eq!(check(right, &proof), (true, true));
        assert!(recorded(right, &proof));
        // By a circuit that wants another product, and is the same in everything else. The numbers that are shown look like any others
        assert_eq!(check(wrong, &proof), (true, false));
        assert!(!recorded(wrong, &proof));
        let other = prove(wrong, [wrong, B128::ONE]);
        assert_eq!(other.len(), proof.len());
        assert_eq!(check(wrong, &other), (true, true));
        assert_eq!(check(right, &other), (true, false));
        assert!(!recorded(right, &other));
        // And any byte of it
        for at in (0..proof.len()).step_by(proof.len() / 40) {
            let mut other = proof.clone();
            other[at] ^= 4;
            assert!(!check(right, &other).1, "byte {at}");
            assert!(!recorded(right, &other), "byte {at}");
        }
    }
}
