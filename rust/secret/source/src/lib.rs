//! Hidden numbers, for programs that run as ordinary WebAssembly and as a circuit: docs/SECRET_PROGRAMS.md §2.
//!
//! A `Secret` has no `==`, no `<`, no `Debug` and can't be an index, so that the ways in which a program would be refused mostly don't compile. That is a help and no guarantee: what
//! refuses a program is its compilation to a circuit.
//!
//! ```
//! use chronolog_secret::{Pick, Secret};
//! fn dearer(a: Secret<u64>, b: Secret<u64>) -> Secret<u64> {
//!     Secret::pick(a.lt(b), b, a)
//! }
//! assert_eq!(dearer(Secret::known(3), Secret::known(5)).reveal(), 5);
//! ```
#![no_std]
#![allow(clippy::should_implement_trait, clippy::needless_range_loop)]

use core::ops::{Add, BitAnd, BitOr, BitXor, Mul, Neg, Not, Shl, Shr, Sub};

/// A number that nobody who runs the program may learn. All reckoning wraps around, as WebAssembly's does.
#[derive(Clone, Copy)]
pub struct Secret<T>(T);
impl<T: Copy> Secret<T> {
    /// A number that isn't hidden, among those that are.
    pub const fn known(n: T) -> Self {
        Secret(n)
    }
}

/// A hidden yes or no.
#[derive(Clone, Copy)]
pub struct Choice(u32);

impl Choice {
    pub const NO: Choice = Choice(0);
    pub const YES: Choice = Choice(1);
    /// 1 for yes, 0 for no.
    pub fn bit(self) -> Secret<u32> {
        Secret(self.0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn reveal(self) -> bool {
        self.0 == 1
    }
}
impl BitAnd for Choice {
    type Output = Choice;
    fn bitand(self, o: Choice) -> Choice {
        Choice(self.0 & o.0)
    }
}
impl BitOr for Choice {
    type Output = Choice;
    fn bitor(self, o: Choice) -> Choice {
        Choice(self.0 | o.0)
    }
}
impl BitXor for Choice {
    type Output = Choice;
    fn bitxor(self, o: Choice) -> Choice {
        Choice(self.0 ^ o.0)
    }
}
impl Not for Choice {
    type Output = Choice;
    fn not(self) -> Choice {
        Choice(self.0 ^ 1)
    }
}

/// What takes the place of `if`: both are there, and one is taken.
pub trait Pick: Copy {
    fn pick(on: Choice, then: Self, other: Self) -> Self;
}
impl Pick for Choice {
    fn pick(on: Choice, then: Choice, other: Choice) -> Choice {
        Choice(other.0 ^ (on.0 & (then.0 ^ other.0)))
    }
}
impl<A: Pick, B: Pick> Pick for (A, B) {
    fn pick(on: Choice, then: Self, other: Self) -> Self {
        (A::pick(on, then.0, other.0), B::pick(on, then.1, other.1))
    }
}
impl<T: Pick, const N: usize> Pick for [T; N] {
    fn pick(on: Choice, then: Self, other: Self) -> Self {
        let mut out = other;
        for i in 0..N {
            out[i] = T::pick(on, then[i], other[i]);
        }
        out
    }
}

/// What has an order that can be asked for without learning it.
pub trait Ordered: Pick {
    fn less(self, than: Self) -> Choice;
}
/// By the first, and not by the second: for a number with what belongs to it.
impl<A: Ordered, B: Pick> Ordered for (A, B) {
    fn less(self, than: Self) -> Choice {
        self.0.less(than.0)
    }
}

/// A kind of number that inputs and outputs can have.
pub trait Word: Copy {
    const BYTES: usize;
    #[doc(hidden)]
    fn from_word(word: u64) -> Self;
    #[doc(hidden)]
    fn word(self) -> u64;
}

macro_rules! numbers {
    ($($t:ident $u:ident),*) => {$(
        impl Secret<$t> {
            /// For tests on the developer's own machine. A program has no such way.
            #[cfg(not(target_arch = "wasm32"))]
            pub fn reveal(self) -> $t {
                self.0
            }
            pub fn lt(self, o: Self) -> Choice {
                Choice((self.0 < o.0) as u32)
            }
            pub fn le(self, o: Self) -> Choice {
                !o.lt(self)
            }
            pub fn gt(self, o: Self) -> Choice {
                o.lt(self)
            }
            pub fn ge(self, o: Self) -> Choice {
                !self.lt(o)
            }
            pub fn eq(self, o: Self) -> Choice {
                Choice((self.0 == o.0) as u32)
            }
            pub fn ne(self, o: Self) -> Choice {
                !self.eq(o)
            }
            pub fn min(self, o: Self) -> Self {
                Self::pick(o.lt(self), o, self)
            }
            pub fn max(self, o: Self) -> Self {
                Self::pick(self.lt(o), o, self)
            }
            /// Moved by as many bits as a hidden number says, modulo the width. Five or six choices, where a public distance costs nothing.
            pub fn shl_hidden(self, by: Secret<u32>) -> Self {
                Secret(self.0.wrapping_shl(by.0))
            }
            pub fn shr_hidden(self, by: Secret<u32>) -> Self {
                Secret(self.0.wrapping_shr(by.0))
            }
            /// By a public number. 0 stops the program, and so does -1 for a kind with a sign.
            pub fn div_known(self, d: $t) -> Self {
                assert!(d != 0 && (d as i64 != -1 || $t::MIN == 0));
                Secret(self.0.wrapping_div(d))
            }
            pub fn rem_known(self, d: $t) -> Self {
                assert!(d != 0 && (d as i64 != -1 || $t::MIN == 0));
                Secret(self.0.wrapping_rem(d))
            }
        }
        impl Pick for Secret<$t> {
            fn pick(on: Choice, then: Self, other: Self) -> Self {
                let all = (on.0 as $t).wrapping_neg();
                Secret(other.0 ^ (all & (then.0 ^ other.0)))
            }
        }
        impl Ordered for Secret<$t> {
            fn less(self, than: Self) -> Choice {
                self.lt(than)
            }
        }
        impl Word for Secret<$t> {
            const BYTES: usize = core::mem::size_of::<$t>();
            fn from_word(word: u64) -> Self {
                Secret(word as $t)
            }
            fn word(self) -> u64 {
                self.0 as $u as u64
            }
        }
        impl Add for Secret<$t> {
            type Output = Self;
            fn add(self, o: Self) -> Self {
                Secret(self.0.wrapping_add(o.0))
            }
        }
        impl Sub for Secret<$t> {
            type Output = Self;
            fn sub(self, o: Self) -> Self {
                Secret(self.0.wrapping_sub(o.0))
            }
        }
        impl Mul for Secret<$t> {
            type Output = Self;
            fn mul(self, o: Self) -> Self {
                Secret(self.0.wrapping_mul(o.0))
            }
        }
        impl Neg for Secret<$t> {
            type Output = Self;
            fn neg(self) -> Self {
                Secret(self.0.wrapping_neg())
            }
        }
        impl Not for Secret<$t> {
            type Output = Self;
            fn not(self) -> Self {
                Secret(!self.0)
            }
        }
        impl BitAnd for Secret<$t> {
            type Output = Self;
            fn bitand(self, o: Self) -> Self {
                Secret(self.0 & o.0)
            }
        }
        impl BitOr for Secret<$t> {
            type Output = Self;
            fn bitor(self, o: Self) -> Self {
                Secret(self.0 | o.0)
            }
        }
        impl BitXor for Secret<$t> {
            type Output = Self;
            fn bitxor(self, o: Self) -> Self {
                Secret(self.0 ^ o.0)
            }
        }
        /// By a public distance, modulo the width.
        impl Shl<u32> for Secret<$t> {
            type Output = Self;
            fn shl(self, by: u32) -> Self {
                Secret(self.0.wrapping_shl(by))
            }
        }
        impl Shr<u32> for Secret<$t> {
            type Output = Self;
            fn shr(self, by: u32) -> Self {
                Secret(self.0.wrapping_shr(by))
            }
        }
    )*};
}
numbers!(u8 u8, u16 u16, u32 u32, u64 u64, i32 u32, i64 u64);

macro_rules! divides {
    ($($t:ident),*) => {$(
        impl Secret<$t> {
            /// Quotient and rest by a hidden number, for one comparison and one subtraction a bit: dear. By 0 the quotient is all ones and the rest the number itself,
            /// since nobody may see that it was 0.
            pub fn div_rem(self, d: Self) -> (Self, Self) {
                let (mut quotient, mut rest) = (Secret(0 as $t), Secret(0 as $t));
                for i in (0..$t::BITS).rev() {
                    let top = (rest >> ($t::BITS - 1)).eq(Secret(1));
                    rest = (rest << 1) | ((self >> i) & Secret(1));
                    let fits = top | rest.ge(d);
                    rest = Self::pick(fits, rest - d, rest);
                    quotient = quotient | (Secret(fits.0 as $t) << i);
                }
                (quotient, rest)
            }
        }
    )*};
}
divides!(u32, u64);

impl Secret<u32> {
    pub fn wide(self) -> Secret<u64> {
        Secret(self.0 as u64)
    }
}
impl Secret<i32> {
    pub fn wide(self) -> Secret<i64> {
        Secret(self.0 as i64)
    }
}
impl Secret<u64> {
    /// Its lower half.
    pub fn low(self) -> Secret<u32> {
        Secret(self.0 as u32)
    }
}

/// A number with `F` bits behind the point. Every result is rounded down, and the same everywhere. No floats: a circuit for them would cost hundreds of times more.
#[derive(Clone, Copy)]
pub struct Fixed<const F: u32>(pub Secret<i64>);
impl<const F: u32> Fixed<F> {
    pub const fn known_whole(n: i32) -> Self {
        Fixed(Secret((n as i64) << F))
    }
    pub fn lt(self, o: Self) -> Choice {
        self.0.lt(o.0)
    }
    /// The whole number below it.
    pub fn whole(self) -> Secret<i64> {
        self.0 >> F
    }
}
impl<const F: u32> Add for Fixed<F> {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        Fixed(self.0 + o.0)
    }
}
impl<const F: u32> Sub for Fixed<F> {
    type Output = Self;
    fn sub(self, o: Self) -> Self {
        Fixed(self.0 - o.0)
    }
}
impl<const F: u32> Mul for Fixed<F> {
    type Output = Self;
    /// Exact before it is rounded: the product has 128 bits.
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn mul(self, o: Self) -> Self {
        let product = (self.0 .0 as i128).wrapping_mul(o.0 .0 as i128);
        Fixed(Secret((product >> F) as i64))
    }
}
impl<const F: u32> Pick for Fixed<F> {
    fn pick(on: Choice, then: Self, other: Self) -> Self {
        Fixed(Secret::pick(on, then.0, other.0))
    }
}
impl<const F: u32> Ordered for Fixed<F> {
    fn less(self, than: Self) -> Choice {
        self.lt(than)
    }
}
impl<const F: u32> Word for Fixed<F> {
    const BYTES: usize = 8;
    fn from_word(word: u64) -> Self {
        Fixed(Secret::from_word(word))
    }
    fn word(self) -> u64 {
        self.0.word()
    }
}

/// The entry at a hidden place. It goes through all of them, so that none stands out. Beyond the end: what is `otherwise`.
pub fn lookup<T: Pick>(table: &[T], index: Secret<u32>, otherwise: T) -> T {
    let mut out = otherwise;
    for (i, entry) in table.iter().enumerate() {
        out = T::pick(index.eq(Secret(i as u32)), *entry, out);
    }
    out
}
/// The same for writing.
pub fn put<T: Pick>(table: &mut [T], index: Secret<u32>, value: T) {
    for (i, entry) in table.iter_mut().enumerate() {
        *entry = T::pick(index.eq(Secret(i as u32)), value, *entry);
    }
}

/// Sorts, smallest first. Which two are compared depends on how many there are and on nothing else (Batcher's network, Knuth 5.2.2 M): about `n log²n / 4` comparisons. Equal
/// ones can change places.
pub fn sort<T: Ordered>(all: &mut [T]) {
    let n = all.len();
    if n < 2 {
        return;
    }
    let mut top = 1usize;
    while top * 2 < n {
        top *= 2;
    }
    let mut p = top;
    while p > 0 {
        let (mut q, mut r, mut d) = (top, 0, p);
        loop {
            for i in 0..n - d {
                if i & p == r {
                    let (a, b) = (all[i], all[i + d]);
                    let turn = b.less(a);
                    all[i] = T::pick(turn, b, a);
                    all[i + d] = T::pick(turn, a, b);
                }
            }
            if q == p {
                break;
            }
            d = q - p;
            q /= 2;
            r = p;
        }
        p /= 2;
    }
}

/// The places where a program has its inputs and its output, with the functions that the compiler asks for. Once in a program:
///
/// ```text
/// chronolog_secret::areas!(public: 256, secret: 4096, output: 4096);
/// ```
/// It gives `secret(at)`, `public_u32(at)` and `output(at, value)`; `at` counts bytes. Then each function
/// `#[no_mangle] pub extern "C" fn name(public_len: usize, secret_len: usize) -> usize` is a program. It returns how many bytes of output there are.
#[macro_export]
macro_rules! areas {
    (public: $public:expr, secret: $secret:expr, output: $output:expr) => {
        static mut PUBLIC: [u8; $public] = [0; $public];
        static mut SECRET: [u8; $secret] = [0; $secret];
        static mut OUTPUT: [u8; $output] = [0; $output];

        /// Where it is, and above 32 bits how large.
        #[no_mangle]
        pub extern "C" fn public_area() -> u64 {
            (($public as u64) << 32) | (&raw const PUBLIC) as usize as u64
        }
        #[no_mangle]
        pub extern "C" fn secret_area() -> u64 {
            (($secret as u64) << 32) | (&raw const SECRET) as usize as u64
        }
        #[no_mangle]
        pub extern "C" fn output_area() -> u64 {
            (($output as u64) << 32) | (&raw const OUTPUT) as usize as u64
        }
        /// The one way by which something hidden comes in. The check for developers knows it by its name.
        #[no_mangle]
        #[inline(never)]
        pub extern "C" fn secret_word(at: usize, bytes: usize) -> u64 {
            assert!(bytes <= 8 && at <= $secret && bytes <= $secret - at);
            let mut word = 0u64;
            for i in 0..bytes {
                // SAFETY: inside of it, and nothing else runs
                word |= (unsafe { (&raw const SECRET).cast::<u8>().add(at + i).read_volatile() } as u64) << (8 * i);
            }
            word
        }
        #[allow(dead_code)]
        fn secret<T: $crate::Word>(at: usize) -> T {
            T::from_word(secret_word(at, T::BYTES))
        }
        #[allow(dead_code)]
        fn public_u32(at: usize) -> u32 {
            assert!(at <= $public && 4 <= $public - at);
            let mut word = 0u32;
            for i in 0..4 {
                // SAFETY: as above
                word |= (unsafe { (&raw const PUBLIC).cast::<u8>().add(at + i).read_volatile() } as u32) << (8 * i);
            }
            word
        }
        #[allow(dead_code)]
        fn output<T: $crate::Word>(at: usize, value: T) {
            assert!(at <= $output && T::BYTES <= $output - at);
            let word = value.word();
            for i in 0..T::BYTES {
                // SAFETY: as above
                unsafe { (&raw mut OUTPUT).cast::<u8>().add(at + i).write_volatile((word >> (8 * i)) as u8) }
            }
        }
        #[cfg(target_arch = "wasm32")]
        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo) -> ! {
            core::arch::wasm32::unreachable()
        }
    };
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn sorts_every_order_of_up_to_seven() {
        for n in 0..=7usize {
            for code in 0..(n as u32).pow(n as u32) {
                let mut left = code;
                let given: Vec<u32> = (0..n).map(|_| { let v = left % n as u32; left /= n as u32; v }).collect();
                let mut all: Vec<Secret<u32>> = given.iter().map(|v| Secret(*v)).collect();
                sort(&mut all);
                let mut right = given.clone();
                right.sort_unstable();
                assert_eq!(all.iter().map(|v| v.0).collect::<Vec<_>>(), right, "{given:?}");
            }
        }
    }
    #[test]
    fn divides_by_hidden_numbers() {
        for (a, d) in [(0u32, 1u32), (7, 2), (u32::MAX, 1), (u32::MAX, u32::MAX), (5, u32::MAX), (1 << 31, 3), (u32::MAX, (1 << 31) + 1)] {
            let (q, r) = Secret(a).div_rem(Secret(d));
            assert_eq!((q.0, r.0), (a / d, a % d), "{a} / {d}");
        }
        let (q, r) = Secret(9u64).div_rem(Secret(0));
        assert_eq!((q.0, r.0), (u64::MAX, 9));
    }
    #[test]
    fn looks_up_puts_and_picks() {
        let mut table = [3u64, 1, 4, 1].map(Secret);
        assert_eq!(lookup(&table, Secret(2), Secret(0)).0, 4);
        assert_eq!(lookup(&table, Secret(4), Secret(77)).0, 77);
        put(&mut table, Secret(1), Secret(9));
        assert_eq!(table.map(|v| v.0), [3, 9, 4, 1]);
        assert_eq!(Secret::<i32>::pick(Choice::NO, Secret(-1), Secret(-2)).0, -2);
        assert_eq!(Secret::<i32>::pick(Choice::YES, Secret(-1), Secret(-2)).0, -1);
    }
    #[test]
    fn rounds_down() {
        let half = Fixed::<16>(Secret(1 << 15));
        assert_eq!((half * Fixed::known_whole(-3)).whole().0, -2);
        assert_eq!((half * Fixed::known_whole(3)).whole().0, 1);
    }
}
