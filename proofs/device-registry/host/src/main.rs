use chronolog_device_registry_methods::{CHRONOLOG_DEVICE_REGISTRY_GUEST_ELF as ELF, CHRONOLOG_DEVICE_REGISTRY_GUEST_ID as IMAGE};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, InnerReceipt, ProverOpts};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("image") {
        println!("pub const IMAGE_ID: [u32; 8] = {:?};", IMAGE);
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("execute") {
        let witness: chronolog_device_registry_core::Witness = serde_json::from_slice(&std::fs::read(&args[2])?)?;
        let env = ExecutorEnv::builder().segment_limit_po2(18).write(&witness)?.build()?;
        let session = default_executor().execute(env, ELF)?;
        if session.journal.bytes != chronolog_device_registry_core::replay(&witness)? {
            return Err("native/guest execution statement mismatch".into());
        }
        println!("Guest execution: {} segments, {} user cycles", session.segments.len(), session.cycles());
        return Ok(());
    }
    if args.len() != 4 { return Err("usage: prover image | prover <witness.json> <receipt.bin> <journal.json>".into()); }
    let witness: chronolog_device_registry_core::Witness = serde_json::from_slice(&std::fs::read(&args[1])?)?;
    let expected = chronolog_device_registry_core::replay(&witness)?;
    let env = ExecutorEnv::builder().segment_limit_po2(18).write(&witness)?.build()?;
    let result = default_prover().prove_with_opts(env, ELF, &ProverOpts::composite())?;
    let receipt = result.receipt;
    if !matches!(receipt.inner, InnerReceipt::Composite(_)) { return Err("transparent composite receipt required".into()); }
    receipt.verify(IMAGE)?;
    if receipt.journal.bytes != expected { return Err("native/guest statement mismatch".into()); }
    std::fs::write(&args[2], bincode::serialize(&receipt)?)?;
    std::fs::write(&args[3], &receipt.journal.bytes)?;
    println!("Verified real composite ZK-STARK receipt; {} segments, {} total cycles", result.stats.segments, result.stats.total_cycles);
    Ok(())
}
