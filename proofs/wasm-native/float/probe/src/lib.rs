//! `_start` reads the number of an operation and pairs of operands from standard input, and writes what comes out. Operation 0 gives back its first operand.
#![no_std]

use chronolog_wasm_native_float::{self as float, F32, F64};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn fd_read(fd: u32, list: *const Buffer, n: u32, got: *mut u32) -> u32;
    fn fd_write(fd: u32, list: *const Buffer, n: u32, got: *mut u32) -> u32;
}
#[repr(C)]
struct Buffer(*mut u64, u32);

type Op = fn(u64, u64) -> u64;
fn or_trap(v: Result<u64, float::Trap>) -> u64 {
    v.unwrap_or_else(|_| core::arch::wasm32::unreachable())
}
macro_rules! ops {
    (one: $($one:ident)*; two: $($two:ident)*; may_trap: $($trap:ident)*;) => {
        const OPS: &[Op] = &[
            |a, _| a,
            $(|a, _| float::$one::<F32>(a), |a, _| float::$one::<F64>(a),)*
            $(|a, b| float::$two::<F32>(a, b), |a, b| float::$two::<F64>(a, b),)*
            $(|a, _| or_trap(float::$trap::<F32>(a)), |a, _| or_trap(float::$trap::<F64>(a)),)*
            |a, _| float::promote(a),
            |a, _| float::demote(a),
            |a, _| bodies(a),
        ];
    };
}
float::each!(ops);

#[cfg(not(feature = "others"))]
const OTHERS: &[Op] = &[];
/// The Rust standard library's (`compiler-builtins`), by the names that compilers call them, `libm`'s, and the crate `softfloat`'s: add, sub, mul, div, root, nearest and what is converted.
#[cfg(feature = "others")]
const OTHERS: &[Op] = {
    unsafe extern "C" {
        safe fn __adddf3(a: f64, b: f64) -> f64;
        safe fn __addsf3(a: f32, b: f32) -> f32;
        safe fn __muldf3(a: f64, b: f64) -> f64;
        safe fn __mulsf3(a: f32, b: f32) -> f32;
        safe fn __divdf3(a: f64, b: f64) -> f64;
        safe fn __divsf3(a: f32, b: f32) -> f32;
        safe fn __ltdf2(a: f64, b: f64) -> i32;
        safe fn __floatundidf(a: u64) -> f64;
        safe fn __floatunsidf(a: u32) -> f64;
        safe fn __fixdfdi(a: f64) -> i64;
        safe fn __truncdfsf2(a: f64) -> f32;
        safe fn __extendsfdf2(a: f32) -> f64;
    }
    macro_rules! f64s { ($($f:expr),*) => { [$(|a, b| ($f as fn(f64, f64) -> f64)(f64::from_bits(a), f64::from_bits(b)).to_bits()),*] }; }
    const fn d(a: f64) -> softfloat::F64 {
        softfloat::F64::from_native_f64(a)
    }
    const fn s(a: u64) -> softfloat::F32 {
        softfloat::F32::from_bits(a as u32)
    }
    const DOUBLE: [Op; 11] = f64s!(
        |a, b| __adddf3(a, b),
        |a, b| d(a).add(d(b)).to_native_f64(),
        |a, b| __muldf3(a, b),
        |a, b| d(a).mul(d(b)).to_native_f64(),
        |a, b| __divdf3(a, b),
        |a, b| d(a).div(d(b)).to_native_f64(),
        |a, _| libm::sqrt(a),
        |a, _| d(a).sqrt().to_native_f64(),
        |a, _| libm::trunc(a),
        |a, _| libm::floor(a),
        |a, _| d(a).floor().to_native_f64()
    );
    const REST: [Op; 13] = [
        |a, b| __addsf3(f32::from_bits(a as u32), f32::from_bits(b as u32)).to_bits() as u64,
        |a, b| s(a).add(s(b)).to_bits() as u64,
        |a, b| __mulsf3(f32::from_bits(a as u32), f32::from_bits(b as u32)).to_bits() as u64,
        |a, b| s(a).mul(s(b)).to_bits() as u64,
        |a, b| __divsf3(f32::from_bits(a as u32), f32::from_bits(b as u32)).to_bits() as u64,
        |a, b| s(a).div(s(b)).to_bits() as u64,
        |a, _| libm::sqrtf(f32::from_bits(a as u32)).to_bits() as u64,
        |a, b| (__ltdf2(f64::from_bits(a), f64::from_bits(b)) < 0) as u64,
        |a, _| __floatundidf(a).to_bits(),
        |a, _| __floatunsidf(a as u32).to_bits(),
        |a, _| __fixdfdi(f64::from_bits(a)) as u64,
        |a, _| __truncdfsf2(f64::from_bits(a)).to_bits() as u64,
        |a, _| __extendsfdf2(f32::from_bits(a as u32)).to_bits(),
    ];
    const ALL: [Op; 24] = {
        let mut all = [REST[0]; 24];
        let mut i = 0;
        while i < 11 {
            all[i] = DOUBLE[i];
            i += 1;
        }
        while i < 24 {
            all[i] = REST[i - 11];
            i += 1;
        }
        all
    };
    &ALL
};

/// The well-known n-body simulation (Computer Language Benchmarks Game) for `steps` steps, with 5 bodies: a program that does little but compute in f64. What it says is a hash of the end.
fn bodies(steps: u64) -> u64 {
    #[inline(never)]
    fn add(a: u64, b: u64) -> u64 {
        float::add::<F64>(a, b)
    }
    #[inline(never)]
    fn mul(a: u64, b: u64) -> u64 {
        float::mul::<F64>(a, b)
    }
    #[inline(never)]
    fn div(a: u64, b: u64) -> u64 {
        float::div::<F64>(a, b)
    }
    #[inline(never)]
    fn sqrt(a: u64) -> u64 {
        float::sqrt::<F64>(a)
    }
    let sub = |a, b| add(a, b ^ 1 << 63);
    let step = 0.01f64.to_bits();
    // Place, speed and mass
    let mut all = BODIES.map(|b| b.map(f64::to_bits));
    for _ in 0..steps {
        for i in 0..5 {
            for j in i + 1..5 {
                let d = [0, 1, 2].map(|k| sub(all[i][k], all[j][k]));
                let far = add(add(mul(d[0], d[0]), mul(d[1], d[1])), mul(d[2], d[2]));
                let by = div(step, mul(far, sqrt(far)));
                let (mine, other) = (mul(all[j][6], by), mul(all[i][6], by));
                for k in 0..3 {
                    all[i][3 + k] = sub(all[i][3 + k], mul(d[k], mine));
                    all[j][3 + k] = add(all[j][3 + k], mul(d[k], other));
                }
            }
        }
        for b in &mut all {
            for k in 0..3 {
                b[k] = add(b[k], mul(step, b[3 + k]));
            }
        }
    }
    all.iter()
        .flatten()
        .fold(0, |h: u64, v| h.rotate_left(7) ^ v)
}
static BODIES: [[f64; 7]; 5] = [
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 39.47841760435743],
    [
        4.84143144246472,
        -1.1603200440274284,
        -0.10362204447112311,
        0.606326392995832,
        2.81198684491626,
        -0.02521836165988763,
        0.03769367487038949,
    ],
    [
        8.34336671824458,
        4.124798564124305,
        -0.4035234171143214,
        -1.0107743461787924,
        1.8256623712304119,
        0.008415761376584154,
        0.011286326131968767,
    ],
    [
        12.894369562139131,
        -15.111151401698631,
        -0.22330757889265573,
        1.0827910064415354,
        0.8687130181696082,
        -0.010832637401363636,
        0.0017237240570597112,
    ],
    [
        15.379697114850917,
        -25.919314609987964,
        0.17925877295037118,
        0.979090732243898,
        0.5946989986476762,
        -0.034755955504078104,
        0.0020336868699246304,
    ],
];

const ROOM: usize = 8193;
static mut WORDS: [u64; ROOM] = [0; ROOM];

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    // SAFETY: nothing else runs, and the buffers are as long as they say.
    let words = unsafe { &mut *core::ptr::addr_of_mut!(WORDS) };
    let mut got = 0;
    unsafe { fd_read(0, &Buffer(words.as_mut_ptr(), 8 * ROOM as u32), 1, &mut got) };
    let n = words[0] as usize;
    let op = if n < OPS.len() {
        OPS[n]
    } else {
        OTHERS[n - OPS.len()]
    };
    let pairs = (got as usize / 8 - 1) / 2;
    for i in 0..pairs {
        words[i] = op(words[2 * i + 1], words[2 * i + 2]);
    }
    unsafe {
        fd_write(
            1,
            &Buffer(words.as_mut_ptr(), 8 * pairs as u32),
            1,
            &mut got,
        )
    };
}
