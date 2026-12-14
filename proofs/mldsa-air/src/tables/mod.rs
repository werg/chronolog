//! The AIR tables of the batch proof, one enum so `p3-batch-stark` can prove them together.

use std::sync::Arc;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::common::{ex, range1, F};

pub mod hint;
pub mod keccak;
pub mod lookup;
pub mod ntt;
pub mod sample;
pub mod sib;
pub mod sponge;
pub mod unpack;

/// Current and next rows of the main and preprocessed traces, copied out of the builder.
pub struct Rows<V> {
    pub m: Vec<V>,
    pub mn: Vec<V>,
    pub p: Vec<V>,
    pub pn: Vec<V>,
}

pub fn rows<AB: AirBuilder>(b: &AB) -> Rows<AB::Var> {
    let main = b.main();
    let prep = b.preprocessed();
    Rows {
        m: main.current_slice().to_vec(),
        mn: main.next_slice().to_vec(),
        p: prep.current_slice().to_vec(),
        pn: prep.next_slice().to_vec(),
    }
}

/// Limb expressions `(a0, a1, b0, b1)` of one product term of an inner product mod q.
pub type Term<E> = (E, E, E, E);

/// `Σ a·b = q·k + r` over the integers, for `T` terms with 12/11-bit limbs and `q = 1 + 2^12·2046`:
///
/// ```text
/// L0 = Σ a0·b0 − k0 − r0                         = 2^12·c0
/// L1 = c0 + Σ (a0·b1 + a1·b0) − k1 − 2046·k0 − r1 = 2^12·c1
/// L2 = c1 + Σ a1·b1 − 2046·k1                     = 0
/// ```
///
/// Then `Σ a·b − q·k − r = 2^24·L2 = 0`. With `k0, r0 < 2^12`, `r1 < 2^11`, `k1 < 2^k1_bits` and
/// the carries range-checked (`c0 + 2 < 2^c0_bits`, `c1 + 2^12 < 2^c1_bits`), every equation is
/// bounded by 2^28 < p/2 in absolute value, so holding mod p means holding over ℤ.
#[allow(clippy::too_many_arguments)]
pub fn ip_constraints<AB: InteractionBuilder>(
    b: &mut AB,
    terms: &[Term<AB::Expr>],
    w: [AB::Expr; 6],
    k1_bits: u32,
    c0_bits: u32,
    c1_bits: u32,
) {
    let [k0, k1, r0, r1, c0, c1] = w;
    let mut l0 = AB::Expr::ZERO - k0.clone() - r0.clone() - c0.clone() * ex::<AB>(4096);
    let mut l1 = c0.clone() - k1.clone() - k0.clone() * ex::<AB>(2046) - r1.clone() - c1.clone() * ex::<AB>(4096);
    let mut l2 = c1.clone() - k1.clone() * ex::<AB>(2046);
    for (a0, a1, b0, b1) in terms {
        l0 += a0.clone() * b0.clone();
        l1 += a0.clone() * b1.clone() + a1.clone() * b0.clone();
        l2 += a1.clone() * b1.clone();
    }
    b.assert_zero(l0);
    b.assert_zero(l1);
    b.assert_zero(l2);
    range1(b, k0, 12);
    range1(b, k1, k1_bits);
    range1(b, r0, 12);
    range1(b, r1, 11);
    range1(b, c0 + ex::<AB>(2), c0_bits);
    range1(b, c1 + ex::<AB>(4096), c1_bits);
}

pub fn cnt<E>(e: E, w: u32) -> Count<E> {
    Count::bounded(e, w)
}

use p3_field::PrimeCharacteristicRing;

#[derive(Clone)]
pub enum MlDsaAir {
    Keccak(keccak::KeccakTable),
    Sponge(sponge::SpongeTable),
    Range(lookup::RangeTable),
    Xor(lookup::XorTable),
    Const(lookup::ConstTable),
    Bfly(ntt::BflyTable),
    Pw(ntt::PwTable),
    Sample(sample::SampleTable),
    T1(unpack::T1Table),
    Z(unpack::ZTable),
    Signs(sib::SignsTable),
    Step(sib::StepTable),
    Mem(sib::MemTable),
    Hint(hint::HintTable),
    UseHint(hint::UseHintTable),
}

macro_rules! each {
    ($self:ident, $x:ident => $e:expr) => {
        match $self {
            MlDsaAir::Keccak($x) => $e,
            MlDsaAir::Sponge($x) => $e,
            MlDsaAir::Range($x) => $e,
            MlDsaAir::Xor($x) => $e,
            MlDsaAir::Const($x) => $e,
            MlDsaAir::Bfly($x) => $e,
            MlDsaAir::Pw($x) => $e,
            MlDsaAir::Sample($x) => $e,
            MlDsaAir::T1($x) => $e,
            MlDsaAir::Z($x) => $e,
            MlDsaAir::Signs($x) => $e,
            MlDsaAir::Step($x) => $e,
            MlDsaAir::Mem($x) => $e,
            MlDsaAir::Hint($x) => $e,
            MlDsaAir::UseHint($x) => $e,
        }
    };
}

/// Shared shape of a table: main width, preprocessed matrix, public values.
pub trait Table {
    fn name(&self) -> &'static str;
    fn width(&self) -> usize;
    fn prep(&self) -> Option<&Arc<RowMajorMatrix<F>>>;
    fn num_public_values(&self) -> usize {
        0
    }
}

impl MlDsaAir {
    pub fn name(&self) -> &'static str {
        each!(self, t => t.name())
    }
}

impl BaseAir<F> for MlDsaAir {
    fn width(&self) -> usize {
        each!(self, t => Table::width(t))
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        each!(self, t => t.prep().map(|m| (**m).clone()))
    }
    fn preprocessed_width(&self) -> usize {
        each!(self, t => t.prep().map_or(0, |m| m.width))
    }
    fn num_public_values(&self) -> usize {
        each!(self, t => Table::num_public_values(t))
    }
}

impl<AB: InteractionBuilder<F = F>> Air<AB> for MlDsaAir {
    fn eval(&self, b: &mut AB) {
        each!(self, t => t.eval(b))
    }
}
