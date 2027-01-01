//! The calls of the runtime (docs/WASI_PROCESSES.md, "Content by hash") for lib.rs, which says what goes in and comes out.

#[cfg(target_arch = "wasm32")]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let args: Vec<String> = std::env::args().collect();
    let [_, request, names] = &args[..] else {
        eprintln!("usage: he-eval <request> <names>");
        return ExitCode::from(2);
    };
    match runtime::admit(names).and_then(|()| chronolog_he_eval::answer(&mut runtime::Runtime, runtime::SEAL, request)) {
        Ok(Some(said)) => {
            print!("{said}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::from(1),
        Err(why) => {
            eprintln!("he-eval: {}", why.0);
            ExitCode::from(2)
        }
    }
}
#[cfg(not(target_arch = "wasm32"))]
fn main() {
    panic!("this is a program for wasm32");
}

#[cfg(target_arch = "wasm32")]
mod runtime {
    use chronolog_he_eval::content::{hash_in, hex, unhex};
    use chronolog_he_eval::{Hash, Host, Stop};

    /// The module that proofs are about. Being a part of this one, it is pinned by this one's hash.
    pub const SEAL: &[u8] = include_bytes!("../../seal/he-seal.wasm");
    /// More than any node of content has: a piece, or a list of 64.
    const ROOM: usize = 70_000;

    #[link(wasm_import_module = "chronolog_proc")]
    extern "C" {
        fn cas_get(hash: *const u8, hash_len: u32, out: *mut u8, room: u32) -> i32;
        fn cas_put(bytes: *const u8, len: u32, links: *const u8, links_len: u32, out_hex: *mut u8) -> i32;
        fn sha256(bytes: *const u8, len: u32, out_hex: *mut u8) -> i32;
        fn zk_verify_module(proof: *const u8, proof_len: u32, run: *const u8, run_len: u32, module: *const u8, module_len: u32) -> i32;
    }

    fn hash_from(hex: &[u8; 64]) -> Option<Hash> {
        unhex(std::str::from_utf8(hex).ok()?)
    }
    /// Makes known to the runtime what this node links.
    pub fn admit(names: &str) -> Result<(), Stop> {
        Runtime.node(&hash_in(names).ok_or(Stop("a name of content that is none"))?).map(|_| ())
    }

    pub struct Runtime;
    impl Host for Runtime {
        fn node(&self, hash: &Hash) -> Result<Vec<u8>, Stop> {
            let (name, mut out) = (hex(hash), vec![0; ROOM]);
            // SAFETY: both lie in memory for as long as it says
            let len = unsafe { cas_get(name.as_ptr(), name.len() as u32, out.as_mut_ptr(), ROOM as u32) };
            let len = usize::try_from(len).map_err(|_| Stop("content that the run was not told of"))?;
            // One that is larger is no content, and neither are the first bytes of it
            out.truncate(len);
            Ok(out)
        }
        fn keep(&mut self, bytes: &[u8], links: &[Hash]) -> Result<Hash, Stop> {
            let links = format!("[{}]", links.iter().map(|l| format!("\"{}\"", hex(l))).collect::<Vec<_>>().join(","));
            let mut out = [0; 64];
            // SAFETY: as above; the call writes 64 digits
            let done = unsafe { cas_put(bytes.as_ptr(), bytes.len() as u32, links.as_ptr(), links.len() as u32, out.as_mut_ptr()) };
            hash_from(&out).filter(|_| done == 64).ok_or(Stop("the store takes no content"))
        }
        fn sha256(&self, bytes: &[u8]) -> Hash {
            let mut out = [0; 64];
            // SAFETY: as above
            unsafe { sha256(bytes.as_ptr(), bytes.len() as u32, out.as_mut_ptr()) };
            hash_from(&out).expect("the runtime writes 64 digits")
        }
        fn holds(&self, proof: &[u8], run: &Hash, module: &[u8]) -> Result<bool, Stop> {
            // SAFETY: as above. 0, a proof too long, and one whose check takes too much are the same on every device
            Ok(1 == unsafe { zk_verify_module(proof.as_ptr(), proof.len() as u32, run.as_ptr(), 32, module.as_ptr(), module.len() as u32) })
        }
    }
}
