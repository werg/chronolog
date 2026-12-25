//! Pure `#![no_std]`, zero-dependency KoalaBear (`p = 2^31 - 2^24 + 1`) Poseidon2-16 sponge
//! matching `sp1_primitives::hash_deferred_proof` bit-for-bit.

pub const KOALABEAR_P: u32 = 0x7f00_0001;
const MONTY_MU: u32 = 0x8100_0001;

#[inline]
const fn to_monty(x: u32) -> u32 {
    (((x as u64) << 32) % (KOALABEAR_P as u64)) as u32
}

#[inline]
const fn monty_reduce(x: u64) -> u32 {
    let t = x.wrapping_mul(MONTY_MU as u64) & 0xffff_ffff;
    let u = t * (KOALABEAR_P as u64);
    let (x_sub_u, over) = x.overflowing_sub(u);
    let hi = (x_sub_u >> 32) as u32;
    if over {
        hi.wrapping_add(KOALABEAR_P)
    } else {
        hi
    }
}

#[inline]
const fn from_monty(x: u32) -> u32 {
    monty_reduce(x as u64)
}

#[inline]
const fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= KOALABEAR_P {
        s - KOALABEAR_P
    } else {
        s
    }
}

#[inline]
const fn neg(a: u32) -> u32 {
    if a == 0 {
        0
    } else {
        KOALABEAR_P - a
    }
}

#[inline]
const fn mul(a: u32, b: u32) -> u32 {
    monty_reduce((a as u64) * (b as u64))
}

#[inline]
const fn cube(x: u32) -> u32 {
    mul(mul(x, x), x)
}

#[inline]
fn apply_mat4(x: &mut [u32; 4]) {
    let t01 = add(x[0], x[1]);
    let t23 = add(x[2], x[3]);
    let t0123 = add(t01, t23);
    let t01123 = add(t0123, x[1]);
    let t01233 = add(t0123, x[3]);
    x[3] = add(t01233, add(x[0], x[0]));
    x[1] = add(t01123, add(x[2], x[2]));
    x[0] = add(t01123, t01);
    x[2] = add(t01233, t23);
}

fn external_linear(state: &mut [u32; 16]) {
    for chunk in 0..4 {
        let off = chunk * 4;
        let mut s4 = [state[off], state[off + 1], state[off + 2], state[off + 3]];
        apply_mat4(&mut s4);
        state[off..off + 4].copy_from_slice(&s4);
    }
    let mut sums = [0u32; 4];
    for k in 0..4 {
        let mut acc = 0u32;
        for j in 0..4 {
            acc = add(acc, state[j * 4 + k]);
        }
        sums[k] = acc;
    }
    for (i, s) in state.iter_mut().enumerate() {
        *s = add(*s, sums[i & 3]);
    }
}

const DIAG_SHIFTS: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15];

fn internal_linear(state: &mut [u32; 16]) {
    let mut part_sum: u64 = 0;
    for &x in &state[1..] {
        part_sum += x as u64;
    }
    let full_sum = part_sum + state[0] as u64;
    let s0 = part_sum + neg(state[0]) as u64;
    state[0] = monty_reduce(s0);
    for i in 1..16 {
        let si = full_sum + ((state[i] as u64) << DIAG_SHIFTS[i - 1]);
        state[i] = monty_reduce(si);
    }
}

const BEGIN_EXT_RC: [[u32; 16]; 4] = [
    [0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b, 0x1970b7d5, 0x662b60e8, 0x3e4990c6, 0x679f91f5, 0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872, 0x5f25b071, 0x5e5d5998, 0x5e6fd3e7, 0x5b2e2660],
    [0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00, 0x43d486d5, 0x1982c70f, 0x0ea53af9, 0x61d6165b, 0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947, 0x08256cef, 0x1a0109f6, 0x1f51faf3, 0x5cef1c62],
    [0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d, 0x38900cd1, 0x2c22cc3f, 0x28852bb2, 0x06c65a02, 0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a, 0x6dd212a0, 0x18d6830a, 0x5001be82, 0x64dac34e],
    [0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5, 0x245f8e49, 0x43bb297e, 0x7873dbd9, 0x3cc987df, 0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55, 0x481837a2, 0x03d6da84, 0x73726ac7, 0x760e7fdf],
];

const PARTIAL_RC: [u32; 20] = [
    0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb,
    0x44061375, 0x154077a5, 0x45744faa, 0x4eb5e5ee, 0x3794e83f,
    0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58,
    0x46b8758a, 0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

const END_EXT_RC: [[u32; 16]; 4] = [
    [0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa, 0x343e5628, 0x485cd4c2, 0x16e269f5, 0x165b60c6, 0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5, 0x5a821dba, 0x5fc4177f, 0x54153bf5, 0x5e3f1194],
    [0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6, 0x6846166a, 0x03f4238d, 0x463335fb, 0x5e3d3551, 0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2, 0x08fc60b5, 0x34bcca80, 0x24f007f3, 0x62731c6f],
    [0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc, 0x16d22734, 0x18e11467, 0x7b2c3730, 0x770075e4, 0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed, 0x7d5311c6, 0x5b62ae7d, 0x559c5fa8, 0x77f15048],
    [0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b, 0x4e0ac711, 0x2edf69c9, 0x3b5a8850, 0x65809421, 0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff, 0x617e181e, 0x5e7ab57b, 0x33ad7833, 0x3466c7ca],
];

fn permute_mut(state: &mut [u32; 16]) {
    external_linear(state);
    for rc in &BEGIN_EXT_RC {
        for i in 0..16 {
            state[i] = cube(add(state[i], to_monty(rc[i])));
        }
        external_linear(state);
    }
    for &rc in &PARTIAL_RC {
        state[0] = cube(add(state[0], to_monty(rc)));
        internal_linear(state);
    }
    for rc in &END_EXT_RC {
        for i in 0..16 {
            state[i] = cube(add(state[i], to_monty(rc[i])));
        }
        external_linear(state);
    }
}

/// Padding-free sponge (width=16, rate=8, out=8) over canonical KoalaBear `u32` inputs,
/// matching `sp1_primitives::hash_deferred_proof`.
pub fn hash_deferred_proof(
    prev_digest: &[u32; 8],
    vk_digest: &[u32; 8],
    pv_digest: &[u8; 32],
) -> [u32; 8] {
    let mut input = [0u32; 48];
    input[..8].copy_from_slice(prev_digest);
    input[8..16].copy_from_slice(vk_digest);
    for (i, &b) in pv_digest.iter().enumerate() {
        input[16 + i] = b as u32;
    }
    let mut state = [0u32; 16];
    for chunk in input.chunks_exact(8) {
        for (i, &v) in chunk.iter().enumerate() {
            state[i] = to_monty(v);
        }
        permute_mut(&mut state);
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = from_monty(state[i]);
    }
    out
}
