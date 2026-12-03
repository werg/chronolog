//! Independent native entry point using only the portable verifier crate.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 { return Err("usage: verify <receipt.bin> <journal.json>".into()); }
    let receipt = std::fs::read(&args[1])?;
    let journal = std::fs::read(&args[2])?;
    if !chronolog_device_registry_verifier::verify(&receipt, &journal) { return Err("STARK verification rejected".into()); }
    println!("Verified pinned succinct STARK: {} receipt bytes, {} journal bytes", receipt.len(), journal.len());
    Ok(())
}
