//! Build a deliberately non-authorizing receipt for runtime resource measurement.
//! The STARK is real and independently verified; its intermediate execution claim
//! must fail the final image/Halted(0)/journal predicate. Never publish as evidence.
use bincode::Options;
use risc0_zkvm::{InnerReceipt, Receipt, ReceiptClaim, SuccinctReceipt, Unknown};
#[path = "../../profile.rs"] mod profile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 { return Err("usage: segment-probe <verified-lift.bin> <journal.json> <probe-output.bin>".into()); }
    let bytes = std::fs::read(&args[1])?;
    if bytes.len() > profile::MAX_RECEIPT_BYTES { return Err("probe input byte limit".into()); }
    let proof: SuccinctReceipt<Unknown> = bincode::DefaultOptions::new().with_fixint_encoding()
        .with_limit(profile::MAX_RECEIPT_BYTES as u64).reject_trailing_bytes().deserialize(&bytes)?;
    if !profile::check_succinct(&proof, profile::RECURSION_ROOT) { return Err("probe STARK must verify independently".into()); }
    let typed: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&bincode::serialize(&proof)?)?;
    let journal = std::fs::read(&args[2])?;
    if journal.len() > profile::MAX_JOURNAL_BYTES { return Err("probe journal byte limit".into()); }
    let encoded = bincode::serialize(&Receipt::new(InnerReceipt::Succinct(typed), journal.clone()))?;
    if chronolog_device_registry_verifier::verify(&encoded, &journal) { return Err("intermediate receipt unexpectedly authorized a final statement".into()); }
    std::fs::write(&args[3], &encoded)?;
    println!("Saved {}-byte real-STARK probe with deliberately invalid final claim; no authorization proof asserted", encoded.len());
    Ok(())
}
