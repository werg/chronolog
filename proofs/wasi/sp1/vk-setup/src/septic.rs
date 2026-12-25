//! Septic extension `F_{p^7} = F_p[z]/(z^7 - 3z - 5)` and elliptic curve
//! `y^2 = x^3 + 45x + 41z^3` over KoalaBear (`p = 2130706433`), matching
//! `sp1-hypercube/src/septic_{extension,curve,digest}.rs` and `Program::initial_global_cumulative_sum`.

use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub};
use slop_algebra::{AbstractField, Field, PrimeField32};
use slop_symmetric::Permutation;
use sp1_primitives::consts::split_page_idx;
use sp1_primitives::{poseidon2_init, SP1Field, SP1Perm};

use crate::elf_parse::ParsedProgram;

const KOALA_BEAR_ORDER: u64 = 2_130_706_433;
const LEGENDRE_EXP: u64 = (KOALA_BEAR_ORDER - 1) / 2;
const CIPOLLA_EXP: u64 = (KOALA_BEAR_ORDER + 1) / 2;

const INTERACTION_KIND_MEMORY: u32 = 1;
const INTERACTION_KIND_PAGE_PROT_ACCESS: u32 = 19;

const CURVE_CUMULATIVE_SUM_START_X: [u32; 7] = [
    0x1414213, 0x5623730, 0x9504880, 0x1688724, 0x2096980, 0x7856967, 0x1875376,
];
const CURVE_CUMULATIVE_SUM_START_Y: [u32; 7] = [
    2020310104, 1513506566, 1843922297, 2003644209, 805967281, 1882435203, 1623804682,
];

const Z_POW_P: [[u32; 7]; 7] = [
    [1, 0, 0, 0, 0, 0, 0],
    [1272123317, 1950759909, 1879852731, 746569225, 180350946, 1600835585, 333893434],
    [129050189, 1749509219, 983995729, 711096547, 1505254548, 639452798, 68186395],
    [1911662442, 1095215454, 1794102427, 1173566779, 140526665, 110899104, 1387282150],
    [1366416596, 1212861, 2104391040, 1447859676, 308944373, 106444152, 1362577042],
    [1411781189, 1580508159, 1332301780, 1528790701, 380217034, 1752756730, 989817517],
    [37669840, 439102875, 410223214, 964813232, 1250258104, 877333757, 222095778],
];

const Z_POW_P2: [[u32; 7]; 7] = [
    [1, 0, 0, 0, 0, 0, 0],
    [1330073564, 1724372201, 942213154, 258987814, 1836986639, 566030553, 2086945921],
    [473977877, 99096011, 1919717963, 733784355, 1167998744, 19619652, 1354518805],
    [1040563478, 1866766699, 1875293643, 846885082, 1921678452, 2127718474, 1489297699],
    [1350284585, 1583164394, 512913106, 1818487640, 2116891899, 318922921, 1013732863],
    [887772098, 1971095075, 843183752, 711838602, 1717807390, 521017530, 1548716569],
    [372606377, 357514301, 335089633, 330400379, 1545190367, 1813349020, 1393941056],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SepticExtension(pub [SP1Field; 7]);

impl SepticExtension {
    #[inline]
    pub fn zero() -> Self {
        Self([SP1Field::zero(); 7])
    }

    #[inline]
    pub fn one() -> Self {
        let mut a = [SP1Field::zero(); 7];
        a[0] = SP1Field::one();
        Self(a)
    }

    #[inline]
    fn from_u32s(v: [u32; 7]) -> Self {
        Self(v.map(SP1Field::from_canonical_u32))
    }

    #[inline]
    fn square(self) -> Self {
        self * self
    }

    #[inline]
    fn cube(self) -> Self {
        self * self * self
    }

    #[inline]
    fn mul_scalar(self, s: SP1Field) -> Self {
        Self(self.0.map(|x| x * s))
    }

    fn frobenius(&self) -> Self {
        let mut r = Self::zero();
        r.0[0] += self.0[0];
        for idx in 1..7 {
            let zp = Self::from_u32s(Z_POW_P[idx]);
            r += zp.mul_scalar(self.0[idx]);
        }
        r
    }

    fn double_frobenius(&self) -> Self {
        let mut r = Self::zero();
        r.0[0] += self.0[0];
        for idx in 1..7 {
            let zp2 = Self::from_u32s(Z_POW_P2[idx]);
            r += zp2.mul_scalar(self.0[idx]);
        }
        r
    }

    fn pow_r_1(&self) -> Self {
        let base = self.frobenius() * self.double_frobenius();
        let base_p2 = base.double_frobenius();
        let base_p4 = base_p2.double_frobenius();
        base * base_p2 * base_p4
    }

    pub fn inverse(&self) -> Self {
        let pow_r_1 = self.pow_r_1();
        let pow_r = pow_r_1 * *self;
        pow_r_1.mul_scalar(pow_r.0[0].inverse())
    }

    fn is_square(&self) -> (SP1Field, bool) {
        let pow_r_1 = self.pow_r_1();
        let pow_r = pow_r_1 * *self;
        (pow_r.0[0], pow_r.0[0].exp_u64(LEGENDRE_EXP) == SP1Field::one())
    }

    pub fn sqrt(&self) -> Option<Self> {
        let n = *self;
        if n == Self::zero() || n == Self::one() {
            return Some(n);
        }
        let (numerator, is_sq) = n.is_square();
        if !is_sq {
            return None;
        }

        let mut n_iter = n;
        let mut n_power = n;
        for i in 1..30 {
            n_iter *= n_iter;
            if i >= 23 {
                n_power *= n_iter;
            }
        }

        let mut n_frobenius = n_power.frobenius();
        let mut denominator = n_frobenius;
        n_frobenius = n_frobenius.double_frobenius();
        denominator *= n_frobenius;
        n_frobenius = n_frobenius.double_frobenius();
        denominator *= n_frobenius;
        denominator *= n;

        let base = numerator.inverse();
        let g = SP1Field::generator();
        let mut a = SP1Field::one();
        let mut nonresidue = SP1Field::one() - base;
        while nonresidue.exp_u64(LEGENDRE_EXP) == SP1Field::one() {
            a *= g;
            nonresidue = a.square() - base;
        }

        let mut x = CipollaExt { real: a, imag: SP1Field::one() };
        x = x.pow(CIPOLLA_EXP, nonresidue);

        Some(denominator.mul_scalar(x.real))
    }

    #[inline]
    pub fn is_send(&self) -> bool {
        let top = self.0[6].as_canonical_u32();
        SP1Field::ORDER_U32 - 63 * (1 << 24) <= top && top <= (SP1Field::ORDER_U32 - 1)
    }

    #[inline]
    pub fn is_exception(&self) -> bool {
        let top = self.0[6].as_canonical_u32();
        top == 0 || (63 * (1 << 24) < top && top < SP1Field::ORDER_U32 - 63 * (1 << 24))
    }
}

impl Add for SepticExtension {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

impl AddAssign for SepticExtension {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        for i in 0..7 {
            self.0[i] += rhs.0[i];
        }
    }
}

impl Sub for SepticExtension {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] - rhs.0[i]))
    }
}

impl Neg for SepticExtension {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self(self.0.map(|x| -x))
    }
}

impl Mul for SepticExtension {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let mut res = [SP1Field::zero(); 13];
        for i in 0..7 {
            for j in 0..7 {
                res[i + j] += self.0[i] * rhs.0[j];
            }
        }
        let five = SP1Field::from_canonical_u32(5);
        let three = SP1Field::from_canonical_u32(3);
        let mut ret: [SP1Field; 7] = core::array::from_fn(|i| res[i]);
        for i in 7..13 {
            ret[i - 7] += res[i] * five;
            ret[i - 6] += res[i] * three;
        }
        Self(ret)
    }
}

impl MulAssign for SepticExtension {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

#[derive(Clone, Copy)]
struct CipollaExt {
    real: SP1Field,
    imag: SP1Field,
}

impl CipollaExt {
    #[inline]
    fn mul_ext(self, other: Self, nonresidue: SP1Field) -> Self {
        Self {
            real: self.real * other.real + nonresidue * self.imag * other.imag,
            imag: self.real * other.imag + self.imag * other.real,
        }
    }

    fn pow(self, mut exp: u64, nonresidue: SP1Field) -> Self {
        let mut result = Self { real: SP1Field::one(), imag: SP1Field::zero() };
        let mut base = self;
        while exp > 0 {
            if exp & 1 == 1 {
                result = result.mul_ext(base, nonresidue);
            }
            base = base.mul_ext(base, nonresidue);
            exp >>= 1;
        }
        result
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SepticCurve {
    pub x: SepticExtension,
    pub y: SepticExtension,
}

impl SepticCurve {
    #[inline]
    pub fn zero_digest_point() -> Self {
        Self {
            x: SepticExtension::from_u32s(CURVE_CUMULATIVE_SUM_START_X),
            y: SepticExtension::from_u32s(CURVE_CUMULATIVE_SUM_START_Y),
        }
    }

    #[inline]
    pub fn neg(self) -> Self {
        Self { x: self.x, y: -self.y }
    }

    #[inline]
    fn curve_formula(x: SepticExtension) -> SepticExtension {
        let mut res = x.cube() + x.mul_scalar(SP1Field::from_canonical_u16(45));
        res.0[3] += SP1Field::from_canonical_u32(41);
        res
    }

    fn add_incomplete(self, other: Self) -> Self {
        let slope = (other.y - self.y) * (other.x - self.x).inverse();
        let result_x = slope.square() - self.x - other.x;
        let result_y = slope * (self.x - result_x) - self.y;
        Self { x: result_x, y: result_y }
    }

    fn double(self) -> Self {
        let mut num = self.x.square().mul_scalar(SP1Field::from_canonical_u8(3));
        num.0[0] += SP1Field::from_canonical_u16(45);
        let slope = num * self.y.mul_scalar(SP1Field::two()).inverse();
        let result_x = slope.square() - self.x.mul_scalar(SP1Field::two());
        let result_y = slope * (self.x - result_x) - self.y;
        Self { x: result_x, y: result_y }
    }

    fn lift_x(perm: &SP1Perm, m: [SP1Field; 8]) -> Result<Self, String> {
        let shift16 = SP1Field::from_canonical_u32(1 << 16);
        for offset in 0..=255u8 {
            let mut state = [SP1Field::zero(); 16];
            state[..7].copy_from_slice(&m[..7]);
            state[7] = m[7] + shift16 * SP1Field::from_canonical_u8(offset);
            perm.permute_mut(&mut state);
            let x_trial = SepticExtension(state[..7].try_into().unwrap());
            let y_sq = Self::curve_formula(x_trial);
            if let Some(y) = y_sq.sqrt() {
                if y.is_exception() {
                    continue;
                }
                if y.is_send() {
                    return Ok(Self { x: x_trial, y: -y });
                }
                return Ok(Self { x: x_trial, y });
            }
        }
        Err("septic curve point not found after 256 attempts".into())
    }
}

#[derive(Debug, Clone, Copy)]
enum SepticCurveComplete {
    Infinity,
    Affine(SepticCurve),
}

impl SepticCurveComplete {
    fn add(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Infinity, r) => r,
            (l, Self::Infinity) => l,
            (Self::Affine(p1), Self::Affine(p2)) => {
                if p1.x != p2.x {
                    Self::Affine(p1.add_incomplete(p2))
                } else if p1.y == p2.y {
                    Self::Affine(p1.double())
                } else {
                    Self::Infinity
                }
            }
        }
    }
}

/// Compute `Program::initial_global_cumulative_sum()` identically to `sp1-core-executor`.
pub fn initial_global_cumulative_sum(program: &ParsedProgram) -> Result<SepticCurve, String> {
    let perm = poseidon2_init();
    let mut acc = SepticCurveComplete::Affine(SepticCurve::zero_digest_point());

    for (&addr, &word) in &program.memory_image {
        let limb_1 = (word & 0xFFFF) as u32 + (1 << 16) * ((word >> 32) & 0xFF) as u32;
        let limb_2 = ((word >> 16) & 0xFFFF) as u32 + (1 << 16) * ((word >> 40) & 0xFF) as u32;
        let values = [
            INTERACTION_KIND_MEMORY << 24,
            0,
            (addr & 0xFFFF) as u32,
            ((addr >> 16) & 0xFFFF) as u32,
            ((addr >> 32) & 0xFFFF) as u32,
            limb_1,
            limb_2,
            ((word >> 48) & 0xFFFF) as u32,
        ];
        let pt = SepticCurve::lift_x(&perm, values.map(SP1Field::from_canonical_u32))?;
        acc = acc.add(SepticCurveComplete::Affine(pt.neg()));
    }

    if program.enable_untrusted_programs {
        for (&page_idx, &page_prot) in &program.page_prot_image {
            let page_idx_limbs = split_page_idx(page_idx);
            let values = [
                INTERACTION_KIND_PAGE_PROT_ACCESS << 24,
                0,
                u32::from(page_idx_limbs[0]),
                u32::from(page_idx_limbs[1]),
                u32::from(page_idx_limbs[2]),
                u32::from(page_prot),
                0,
                0,
            ];
            let pt = SepticCurve::lift_x(&perm, values.map(SP1Field::from_canonical_u32))?;
            acc = acc.add(SepticCurveComplete::Affine(pt.neg()));
        }
    }

    match acc {
        SepticCurveComplete::Affine(p) => Ok(p),
        SepticCurveComplete::Infinity => Err("initial global cumulative sum is point at infinity".into()),
    }
}
