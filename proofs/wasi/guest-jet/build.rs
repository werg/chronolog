//! Compile the translated module (`CHRONOLOG_WASI_JET_DIR`, written by `chronolog-wasi-prover
//! jet-build`) and the jet runtime with the pinned clang for RV32IM, soft float, no libc.
use std::path::PathBuf;
use std::process::Command;

pub const CFLAGS: &[&str] = &[
    "--target=riscv32-unknown-elf", "-march=rv32im", "-mabi=ilp32", "-O2", "-std=c11", "-g0",
    "-ffreestanding", "-nostdlibinc", "-fno-ident", "-fno-common", "-ffp-contract=off",
    "-ffunction-sections", "-fdata-sections", "-fno-asynchronous-unwind-tables",
    "-D__STDC_NO_THREADS__", "-DWASM_RT_MEMCHECK_BOUNDS_CHECK=1", "-DWASM_RT_USE_MMAP=0",
    "-DWASM_RT_NONCONFORMING_UNCHECKED_STACK_EXHAUSTION=1", "-DWASM_RT_SKIP_SIGNAL_RECOVERY=1",
    "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-but-set-variable",
];

fn main() {
    println!("cargo:rerun-if-env-changed=CHRONOLOG_WASI_JET_DIR");
    println!("cargo:rerun-if-env-changed=CHRONOLOG_WASI_JET_CC");
    println!("cargo:rerun-if-env-changed=CHRONOLOG_WASI_JET_AR");
    let target = std::env::var("TARGET").unwrap_or_default();
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let runtime = manifest.join("runtime");
    println!("cargo:rerun-if-changed={}", runtime.display());
    let Ok(dir) = std::env::var("CHRONOLOG_WASI_JET_DIR") else {
        // Host checks (cargo check) of the crate without a translation.
        std::fs::write(
            out.join("jet_meta.rs"),
            "pub const MODULE: [u8; 32] = [0; 32];\npub const MAX_MEMORY_BYTES: u64 = 0;\npub const TRANSLATOR: &str = \"\";\npub const WHOLE_ROOT: bool = false;\npub const WHOLE_CHILD: bool = false;\n",
        )
        .unwrap();
        assert!(!target.starts_with("riscv32im-risc0"), "CHRONOLOG_WASI_JET_DIR is required to build the jet guest");
        return;
    };
    let dir = PathBuf::from(dir);
    for f in ["module.c", "module.h", "glue.c", "jet_meta.rs"] {
        println!("cargo:rerun-if-changed={}", dir.join(f).display());
    }
    std::fs::copy(dir.join("jet_meta.rs"), out.join("jet_meta.rs")).unwrap();
    let cc = std::env::var("CHRONOLOG_WASI_JET_CC").expect("CHRONOLOG_WASI_JET_CC");
    let ar = std::env::var("CHRONOLOG_WASI_JET_AR").expect("CHRONOLOG_WASI_JET_AR");
    let mut objects = Vec::new();
    for (src, obj) in [(dir.join("module.c"), "module.o"), (dir.join("glue.c"), "glue.o"), (runtime.join("jet-rt.c"), "jet-rt.o")] {
        let o = out.join(obj);
        let status = Command::new(&cc)
            .args(CFLAGS)
            .arg(format!("-ffile-prefix-map={}=/jet", dir.display()))
            .arg(format!("-ffile-prefix-map={}=/runtime", runtime.display()))
            .arg("-isystem").arg(runtime.join("include"))
            .arg("-I").arg(&dir)
            .arg("-c").arg(&src).arg("-o").arg(&o)
            .status()
            .expect("run clang");
        assert!(status.success(), "clang failed for {}", src.display());
        objects.push(o);
    }
    let lib = out.join("libchronologjet.a");
    let _ = std::fs::remove_file(&lib);
    let status = Command::new(&ar).arg("crsD").arg(&lib).args(&objects).status().expect("run llvm-ar");
    assert!(status.success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=chronologjet");
}
