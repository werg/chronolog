//! Import-free `wasm32` SP1 Hypercube `v6.10.0` (`RV64IM`) ELF-to-VK computer.
//!
//! Computes the exact bit-for-bit `vk.hash_koalabear()` (32 bytes, 8 little-endian canonical
//! KoalaBear `u32` limbs) produced by `SP1LightNode::setup(elf)` with zero host imports,
//! zero `rayon`, zero `tokio`, and low linear memory footprint (~20–64 MiB).

mod commit;
mod elf_parse;
mod septic;

use slop_algebra::{AbstractField, PrimeField32};
use sp1_primitives::{poseidon2_hash, SP1Field};

fn no_rng(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_rng);

/// Maximum ELF input size accepted across the wasm32 C ABI (32 MiB).
pub const MAX_ELF_BYTES: usize = 32 * 1024 * 1024;

/// Compute the exact 32-byte SP1 Hypercube `v6.10.0` verifying key hash (`vk.hash_koalabear()`,
/// serialized as 8 little-endian canonical KoalaBear `u32` limbs) for a RISC-V RV64IM ELF.
pub fn compute_sp1_elf_vk(elf: &[u8]) -> Result<[u8; 32], String> {
    if elf.is_empty() || elf.len() > MAX_ELF_BYTES {
        return Err("ELF size out of bounds".into());
    }
    let mut program = elf_parse::ParsedProgram::from_elf(elf)?;
    let pc_start = [
        SP1Field::from_canonical_u16((program.pc_start_abs & 0xFFFF) as u16),
        SP1Field::from_canonical_u16(((program.pc_start_abs >> 16) & 0xFFFF) as u16),
        SP1Field::from_canonical_u16(((program.pc_start_abs >> 32) & 0xFFFF) as u16),
    ];
    let enable_untrusted_programs = program.enable_untrusted_programs;
    let initial_global_cumulative_sum = septic::initial_global_cumulative_sum(&program)?;
    // Free memory & page-prot maps before allocating stacked preprocessed trace columns.
    program.memory_image = hashbrown::HashMap::new();
    program.page_prot_image = hashbrown::HashMap::new();
    let preprocessed_commit = commit::compute_preprocessed_commit(program);

    // MachineVerifyingKey::hash_koalabear() (standard non-mprotect configuration):
    // 8 (preprocessed_commit) + 3 (pc_start) + 7 (cum_sum.x) + 7 (cum_sum.y) + 1 (enable_untrusted) = 26 elements.
    let mut inputs = Vec::with_capacity(26);
    inputs.extend_from_slice(&preprocessed_commit);
    inputs.extend_from_slice(&pc_start);
    inputs.extend_from_slice(&initial_global_cumulative_sum.x.0);
    inputs.extend_from_slice(&initial_global_cumulative_sum.y.0);
    inputs.push(SP1Field::from_bool(enable_untrusted_programs));

    let vk_hash = poseidon2_hash(inputs);
    let mut out = [0u8; 32];
    for (i, limb) in vk_hash.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&limb.as_canonical_u32().to_le_bytes());
    }
    Ok(out)
}

#[no_mangle]
pub extern "C" fn chronolog_sp1_vk_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_ELF_BYTES {
        return core::ptr::null_mut();
    }
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` must be an unfreed allocation returned by `chronolog_sp1_vk_alloc` with the same `len`.
#[no_mangle]
pub unsafe extern "C" fn chronolog_sp1_vk_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len != 0 {
        drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)));
    }
}

/// Compute the 32-byte SP1 Hypercube v6.10.0 VK hash (`vk.hash_koalabear()` LE) of an ELF buffer.
/// Returns `1` on success (writing 32 bytes to `out_vk32`), or `0` on invalid ELF / error.
///
/// # Safety
/// `elf_ptr` must point to `elf_len` readable bytes and `out_vk32` must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn chronolog_sp1_elf_vk(
    elf_ptr: *const u8,
    elf_len: usize,
    out_vk32: *mut u8,
) -> i32 {
    if elf_ptr.is_null() || out_vk32.is_null() || elf_len == 0 || elf_len > MAX_ELF_BYTES {
        return 0;
    }
    let elf_bytes = core::slice::from_raw_parts(elf_ptr, elf_len);
    match compute_sp1_elf_vk(elf_bytes) {
        Ok(vk) => {
            core::slice::from_raw_parts_mut(out_vk32, 32).copy_from_slice(&vk);
            1
        }
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{reverse_bits, DifFftPlan, StreamingMerkleTree};
    use slop_algebra::TwoAdicField;
    use slop_challenger::IopCtx;
    use slop_symmetric::{CryptographicHasher, PseudoCompressionFunction};
    use sp1_primitives::SP1GlobalContext;

    #[test]
    fn dif_fft_matches_naive_bitrev_dft() {
        let log_n = 6;
        let n = 1usize << log_n;
        let g = SP1Field::two_adic_generator(log_n);
        let input: Vec<SP1Field> = (0..n).map(|i| SP1Field::from_canonical_usize(i * 13 + 7)).collect();

        let mut fast = input.clone();
        DifFftPlan::new(log_n).fft_bitrev_output(&mut fast);

        for r in 0..n {
            let k = reverse_bits(r, log_n);
            let mut expected = SP1Field::zero();
            let wk = g.exp_u64(k as u64);
            let mut w = SP1Field::one();
            for &a_j in &input {
                expected += a_j * w;
                w *= wk;
            }
            assert_eq!(fast[r], expected, "mismatch at bitrev index {r}");
        }
    }

    #[test]
    fn streaming_merkle_tree_matches_explicit_layers() {
        let (hasher, compressor) = SP1GlobalContext::default_hasher_and_compressor();
        let log_n = 5;
        let n = 1usize << log_n;
        let leaves: Vec<[SP1Field; 8]> = (0..n)
            .map(|i| hasher.hash_iter([SP1Field::from_canonical_usize(i), SP1Field::from_canonical_usize(i * 3 + 1)]))
            .collect();

        let mut stream = StreamingMerkleTree::new();
        for &leaf in &leaves {
            stream.push(leaf, &compressor);
        }
        let stream_root = stream.finalize(log_n);

        let mut layer = leaves;
        while layer.len() > 1 {
            layer = layer
                .chunks_exact(2)
                .map(|pair| compressor.compress([pair[0], pair[1]]))
                .collect();
        }
        assert_eq!(stream_root, layer[0]);
    }

    #[test]
    fn rejects_invalid_elfs() {
        assert!(compute_sp1_elf_vk(&[]).is_err());
        assert!(compute_sp1_elf_vk(b"not an elf binary").is_err());
        assert!(compute_sp1_elf_vk(b"\x7fELF\x02\x01\x01\x00").is_err());

        // Exercise C ABI allocation, error refusal, and deallocation.
        unsafe {
            assert!(chronolog_sp1_vk_alloc(0).is_null());
            assert!(chronolog_sp1_vk_alloc(MAX_ELF_BYTES + 1).is_null());
            let bad_len = 16;
            let buf = chronolog_sp1_vk_alloc(bad_len);
            let out = chronolog_sp1_vk_alloc(32);
            assert!(!buf.is_null() && !out.is_null());
            core::slice::from_raw_parts_mut(buf, bad_len).copy_from_slice(b"not an elf bytes");
            assert_eq!(chronolog_sp1_elf_vk(buf, bad_len, out), 0);
            assert_eq!(chronolog_sp1_elf_vk(core::ptr::null(), bad_len, out), 0);
            assert_eq!(chronolog_sp1_elf_vk(buf, bad_len, core::ptr::null_mut()), 0);
            chronolog_sp1_vk_free(buf, bad_len);
            chronolog_sp1_vk_free(out, 32);
        }
    }

    #[test]
    fn matches_pinned_vk_aggregator() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../artifacts/sp1/wasi-sp1-aggregator");
        let elf = std::fs::read(&path).expect("wasi-sp1-aggregator ELF");
        let vk = compute_sp1_elf_vk(&elf).expect("compute VK");
        assert_eq!(
            hex::encode(vk),
            "2f9d1d17072d8e168fcd3e5a21b14d363653af149beca74cf28c16063f570e0a"
        );
    }

    #[test]
    fn matches_pinned_vk_ref() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../artifacts/sp1/wasi-sp1-ref");
        let elf = std::fs::read(&path).expect("wasi-sp1-ref ELF");
        let vk = compute_sp1_elf_vk(&elf).expect("compute VK");
        assert_eq!(
            hex::encode(vk),
            "8a1b5b5c7598e6468ea2d77267cf2246836bf30d400a3e0770d4355457261319"
        );
    }

    #[test]
    fn matches_pinned_vk_compiler() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../artifacts/sp1/wasi-sp1-compiler");
        let elf = std::fs::read(&path).expect("wasi-sp1-compiler ELF");
        let vk = compute_sp1_elf_vk(&elf).expect("compute VK");
        assert_eq!(
            hex::encode(vk),
            "3bf8386de95876665952b83a1d908c67604d40415c0e910f9ae7c6507485a272"
        );
    }

    #[test]
    fn matches_pinned_vk_quantum() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../artifacts/sp1/wasi-sp1-quantum");
        let elf = std::fs::read(&path).expect("wasi-sp1-quantum ELF");
        let vk = compute_sp1_elf_vk(&elf).expect("compute VK");
        assert_eq!(
            hex::encode(vk),
            "87a036134c9dc847bf37f5614dde051a04c011277a6d63678e2695339bf7750e"
        );
    }
}
