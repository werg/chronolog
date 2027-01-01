//! The circuits of the kinds (docs/HOMOMORPHIC.md §8.2), as `prio`'s proof system takes them: two of the draft and two of our own.

use crate::kind::{bitlen, Kind};
use crate::round::Value;
use crate::HeError;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::{Add, Mul as Times, Sub};
use prio::field::{Field128, FieldElement};
use prio::flp::gadgets::{Mul, ParallelSum, ParallelSumGadget};
use prio::flp::types::{MultihotCountVec, SumVec};
use prio::flp::{Flp, FlpError, Gadget, Type};

type F = Field128;
type Gadgets = Vec<Box<dyn Gadget<F>>>;
type Result<T> = core::result::Result<T, FlpError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Circuit {
    Choose(MultihotCountVec<F, ParallelSum<F, Mul>>),
    Numbers(SumVec<F, ParallelSum<F, Mul>>),
    Ours(Ours),
}
impl Circuit {
    /// `budget` is the contribution's, and there is one with `order` alone.
    pub(crate) fn new(kind: &Kind, budget: Option<u64>) -> core::result::Result<Self, HeError> {
        kind.check()?;
        let refused = |_| HeError::NotCanonical;
        Ok(match (*kind, budget) {
            (Kind::Choose { k, most }, None) => Circuit::Choose(MultihotCountVec::new(k as usize, most as usize, kind.chunk()).map_err(refused)?),
            (Kind::Numbers { len, most }, None) => Circuit::Numbers(SumVec::new(most as u128, len as usize, kind.chunk()).map_err(refused)?),
            (Kind::Spread { .. }, None) => Circuit::Ours(Ours { kind: *kind, covers: 0 }),
            (Kind::Order { scale, .. }, Some(budget)) => Circuit::Ours(Ours { kind: *kind, covers: (budget as u128 * scale as u128).min(kind.dearest()) }),
            _ => return Err(HeError::Kind),
        })
    }
    /// The algorithm id, which is in every hash of Prio3.
    pub(crate) fn id(&self) -> u32 {
        match self {
            Circuit::Choose(_) => 5,
            Circuit::Numbers(_) => 3,
            Circuit::Ours(Ours { kind: Kind::Spread { .. }, .. }) => 0xFFFF_4801,
            Circuit::Ours(_) => 0xFFFF_4802,
        }
    }
}

/// `spread` and `order`: a list of checks `a·b = z` and values that have to be 0, all affine in the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ours {
    kind: Kind,
    /// Of an order: `min(budget·scale, most·highest price)`.
    covers: u128,
}

/// What the equations need of a field. The tests go through all inputs over a small one with the same code.
pub(crate) trait Number: Copy + From<u128> + Add<Output = Self> + Sub<Output = Self> + Times<Output = Self> {}
impl<T: Copy + From<u128> + Add<Output = T> + Sub<Output = T> + Times<Output = T>> Number for T {}

/// `Σ 2^i·b_i`.
fn binary<T: Number>(bits: &[T]) -> T {
    bits.iter().rev().fold(T::from(0), |x, b| x + x + *b)
}
/// What the highest bit stands for where a number from 0 to `most` is encoded as the draft does it: the others are plain bits, and all of them together
/// make `most`. So no bits make more than that.
fn last_weight(most: u128) -> u128 {
    most - ((1 << (bitlen(most) - 1)) - 1)
}

impl Ours {
    /// The checks as `[a, b, z]`, and the further values. `one` is 1 divided by the number of shares, and every constant is a multiple of it, so that the
    /// shares' constants add up to the constant.
    pub(crate) fn equations<T: Number>(&self, x: &[T], one: T) -> (Vec<[T; 3]>, Vec<T>) {
        let bit = |b: &T| [*b, *b - one, T::from(0)];
        match self.kind {
            Kind::Order { levels, first, step, most, .. } => {
                let (v, bits) = x.split_at(levels as usize);
                let (of_q, slack) = bits.split_at(bitlen(most as u128) as usize);
                let (low, high) = of_q.split_at(of_q.len() - 1);
                let q = binary(low) + high[0] * T::from(last_weight(most as u128));
                let checks = bits.iter().map(bit).chain(v.iter().map(|v| [*v, *v - q, T::from(0)])).collect();
                let units = v.iter().fold(T::from(0), |sum, v| sum + *v);
                let price = |p: usize| T::from(first as u128 + p as u128 * step as u128);
                let cost = v.iter().enumerate().fold(T::from(0), |sum, (p, v)| sum + price(p) * *v);
                (checks, vec![units - q, cost + binary(slack) - one * T::from(self.covers)])
            }
            _ => {
                let (bits, y) = x.split_at(x.len() - 1);
                let number = binary(bits);
                (bits.iter().map(bit).chain([[number, number, y[0]]]).collect(), vec![])
            }
        }
    }

    /// Refuses what is no contribution of the kind, which an honest device never says.
    fn encode(&self, value: &Value) -> core::result::Result<Vec<F>, &'static str> {
        let bits = |x: u128, count: u32| (0..count).map(move |i| F::from(x >> i & 1));
        match (self.kind, value) {
            (Kind::Spread { bits: count }, Value::Spread(x)) => {
                let x = *x as u128;
                if x >> count != 0 {
                    return Err("the number is too large");
                }
                Ok(bits(x, count as u32).chain([F::from(x * x)]).collect())
            }
            (Kind::Order { levels, first, step, most, .. }, Value::Order { level, amount, .. }) => {
                let (q, most) = (*amount as u128, most as u128);
                if *level >= levels || q > most {
                    return Err("there is no such price, or the order is too large");
                }
                let slack = self.covers.checked_sub((first as u128 + *level as u128 * step as u128) * q).ok_or("the budget does not cover the order")?;
                let of_q = bitlen(most) - 1;
                let high = (q >= 1 << of_q) as u128;
                let mut x: Vec<F> = (0..levels).map(|p| F::from(q * (p == *level) as u128)).collect();
                x.extend(bits(q - high * last_weight(most), of_q));
                x.push(F::from(high));
                x.extend(bits(slack, bitlen(self.kind.dearest())));
                Ok(x)
            }
            _ => Err("a value of another kind"),
        }
    }
}

impl Flp for Ours {
    type Field = F;
    fn gadget(&self) -> Gadgets {
        vec![Box::new(ParallelSum::new(Mul::new(self.kind.calls()), self.kind.chunk()))]
    }
    fn num_gadgets(&self) -> usize {
        1
    }
    fn valid(&self, gadgets: &mut Gadgets, input: &[F], joint_rand: &[F], num_shares: usize) -> Result<Vec<F>> {
        self.valid_call_check(input, joint_rand)?;
        let (checks, zeros) = self.equations(input, F::from(num_shares as u128).inv());
        let chunk = self.kind.chunk();
        let mut sum = F::zero();
        for (of, r) in checks.chunks(chunk).zip(joint_rand) {
            let (mut wires, mut power) = (vec![F::zero(); 2 * chunk], *r);
            for (wire, [a, b, z]) in wires.chunks_exact_mut(2).zip(of) {
                wire[0] = power * *a;
                wire[1] = *b;
                sum -= power * *z;
                power *= *r;
            }
            sum += gadgets[0].eval(&wires)?;
        }
        Ok([vec![sum], zeros].concat())
    }
    fn input_len(&self) -> usize {
        self.kind.elements() as usize
    }
    fn proof_len(&self) -> usize {
        self.kind.proof_len()
    }
    fn verifier_len(&self) -> usize {
        2 + 2 * self.kind.chunk()
    }
    fn joint_rand_len(&self) -> usize {
        self.kind.calls()
    }
    fn eval_output_len(&self) -> usize {
        if matches!(self.kind, Kind::Order { .. }) { 3 } else { 1 }
    }
    fn prove_rand_len(&self) -> usize {
        2 * self.kind.chunk()
    }
}

/// The same of whichever circuit it is.
macro_rules! of {
    ($it:expr, $c:ident => $what:expr) => {
        match $it {
            Circuit::Choose($c) => $what,
            Circuit::Numbers($c) => $what,
            Circuit::Ours($c) => $what,
        }
    };
}
impl Flp for Circuit {
    type Field = F;
    fn gadget(&self) -> Gadgets {
        of!(self, c => c.gadget())
    }
    fn num_gadgets(&self) -> usize {
        of!(self, c => c.num_gadgets())
    }
    fn valid(&self, gadgets: &mut Gadgets, input: &[F], joint_rand: &[F], num_shares: usize) -> Result<Vec<F>> {
        of!(self, c => c.valid(gadgets, input, joint_rand, num_shares))
    }
    fn input_len(&self) -> usize {
        of!(self, c => c.input_len())
    }
    fn proof_len(&self) -> usize {
        of!(self, c => c.proof_len())
    }
    fn verifier_len(&self) -> usize {
        of!(self, c => c.verifier_len())
    }
    fn joint_rand_len(&self) -> usize {
        of!(self, c => c.joint_rand_len())
    }
    fn eval_output_len(&self) -> usize {
        of!(self, c => c.eval_output_len())
    }
    fn prove_rand_len(&self) -> usize {
        of!(self, c => c.prove_rand_len())
    }
}

impl Type for Circuit {
    type Measurement = Value;
    type AggregateResult = Vec<u128>;

    fn encode_measurement(&self, value: &Value) -> Result<Vec<F>> {
        let refuse = |why: &str| FlpError::Encode(String::from(why));
        match (self, value) {
            (Circuit::Choose(c), Value::Choose(picks)) => {
                let mut places = vec![false; c.output_len()];
                for pick in picks {
                    match places.get_mut(*pick as usize) {
                        Some(place) if !*place => *place = true,
                        _ => return Err(refuse("there is no such option, or it is picked twice")),
                    }
                }
                c.encode_measurement(&places)
            }
            (Circuit::Numbers(c), Value::Numbers(numbers)) => c.encode_measurement(&numbers.iter().map(|x| *x as u128).collect()),
            (Circuit::Ours(c), value) => c.encode(value).map_err(refuse),
            _ => Err(refuse("a value of another kind")),
        }
    }
    fn truncate(&self, mut input: Vec<F>) -> Result<Vec<F>> {
        match self {
            Circuit::Choose(c) => c.truncate(input),
            Circuit::Numbers(c) => c.truncate(input),
            Circuit::Ours(c) => {
                self.truncate_call_check(&input)?;
                if let Kind::Order { levels, .. } = c.kind {
                    input.truncate(levels as usize);
                    return Ok(input);
                }
                let (bits, y) = input.split_at(input.len() - 1);
                Ok(vec![binary(bits), y[0]])
            }
        }
    }
    fn decode_result(&self, data: &[F], _: usize) -> Result<Vec<u128>> {
        Ok(data.iter().map(|x| u128::from(*x)).collect())
    }
    fn output_len(&self) -> usize {
        match self {
            Circuit::Choose(c) => c.output_len(),
            Circuit::Numbers(c) => c.output_len(),
            Circuit::Ours(c) => c.kind.outputs() as usize,
        }
    }
}
