//! Parallel entry points around the same checked checkpoint and receipt profile
//! as the sequential producer. The guest, its image and proof parameters do not
//! change. Only one worker may write each individual segment or Keccak cache.
use super::*;

/// The IPC protocol accepts a wider patch range; this application deliberately
/// pins the patched prover release as well as the compiled verifier circuits.
pub(super) fn client() -> Result<ApiClient> {
    let path = std::env::var_os("RISC0_SERVER_PATH").unwrap_or_else(|| "r0vm".into());
    let result = std::process::Command::new(&path).arg("--version").output()?;
    let text = std::str::from_utf8(&result.stdout)?;
    if !result.status.success() || !matches!(text.trim(), "r0vm 3.1.0" | "risc0-r0vm 3.1.0") {
        return Err(format!("exact r0vm 3.1.0 required, got {text:?}").into());
    }
    Ok(ApiClient::new_sub_process(path)?)
}

pub(super) fn prepare(witness: &Path, directory: &Path) -> Result<()> {
    let bytes = read_bounded(witness, MAX_WITNESS_BYTES)?;
    let checkpoint = prepare_checkpoint(&bytes, directory)?;
    // These are private local work assets, not published proof contents. They
    // allow another worker to validate the original manifest without receiving
    // an independently regenerated witness or randomized execution.
    atomic_write(&directory.join("witness.json"), &bytes)?;
    atomic_write(&directory.join("journal.json"), &checkpoint.journal)?;
    println!("Prepared {} exact execution segments, {} user cycles, {} Keccak batches; no proof asserted", checkpoint.assets.len(), checkpoint.cycles, checkpoint.requests.len());
    Ok(())
}

fn load(directory: &Path) -> Result<Checkpoint> {
    // A worker must never accidentally start another randomized execution.
    if !directory.join("manifest.json").is_file() { return Err("prepare must finish before starting a proof worker".into()); }
    let bytes = read_bounded(&directory.join("witness.json"), MAX_WITNESS_BYTES)?;
    let checkpoint = prepare_checkpoint(&bytes, directory)?;
    if read_bounded(&directory.join("journal.json"), profile::MAX_JOURNAL_BYTES as u64)? != checkpoint.journal {
        return Err("saved worker journal differs from native replay".into());
    }
    Ok(checkpoint)
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SegmentBinding {
    manifest_sha256: String,
    asset_sha256: String,
    receipt_sha256: String,
}

fn segment(directory: &Path, index: usize) -> Result<()> {
    let checkpoint = load(directory)?;
    let asset = checkpoint.assets.get(index).ok_or("segment index out of range")?;
    let manifest_sha256 = hash(&read_bounded(&directory.join("manifest.json"), MAX_MANIFEST_BYTES)?);
    let asset_sha256 = hash(&asset.as_bytes()?);
    let path = directory.join(format!("segment-{index:04}.bin"));
    let binding_path = directory.join(format!("segment-{index:04}.binding.json"));
    let cached = (|| -> Result<SegmentReceipt> {
        let bytes = read_bounded(&path, MAX_RECEIPT_BYTES as u64)?;
        let binding: SegmentBinding = serde_json::from_slice(&read_bounded(&binding_path, 4096)?)?;
        let expected = SegmentBinding { manifest_sha256: manifest_sha256.clone(), asset_sha256: asset_sha256.clone(), receipt_sha256: hash(&bytes) };
        if binding != expected { return Err("segment cache belongs to another execution asset".into()); }
        let receipt: SegmentReceipt = decode(&bytes, MAX_RECEIPT_BYTES as u64)?;
        check_segment(&receipt, index)?;
        Ok(receipt)
    })();
    let api = client()?;
    let mut receipt = match cached {
        Ok(receipt) => { println!("Verified bound segment cache {index}"); receipt }
        Err(_) => {
            let started = Instant::now();
            let receipt = api.prove_segment(&ProverOpts::composite(), asset.clone(), AssetRequest::Inline)?;
            check_segment(&receipt, index)?;
            let bytes = bincode::serialize(&receipt)?;
            if bytes.len() > MAX_RECEIPT_BYTES { return Err("segment receipt byte limit".into()); }
            atomic_write(&path, &bytes)?;
            atomic_write(&binding_path, &serde_json::to_vec(&SegmentBinding {
                manifest_sha256, asset_sha256, receipt_sha256: hash(&bytes),
            })?)?;
            println!("Saved bound segment {index}: {} bytes, {:.3} seconds", bytes.len(), started.elapsed().as_secs_f64());
            receipt
        }
    };
    if index + 1 == checkpoint.assets.len() {
        if receipt.claim.output.digest() != checkpoint.claim.output.digest() { return Err("last segment output differs from execution claim".into()); }
        if matches!(receipt.claim.output, MaybePruned::Pruned(_)) { receipt.claim.output = checkpoint.claim.output.clone(); }
    }
    cached_succinct(&directory.join(format!("lift-{index:04}.bin")), receipt.claim.digest(), RECURSION_ROOT,
        || Ok(api.lift(&ProverOpts::succinct(), receipt.try_into()?, AssetRequest::Inline)?.into_unknown()))?;
    Ok(())
}

fn keccak(directory: &Path, index: usize) -> Result<()> {
    let checkpoint = load(directory)?;
    let request = checkpoint.requests.get(index).ok_or("Keccak index out of range")?.clone();
    let expected = request_assumption(&request)?;
    let api = client()?;
    cached_succinct(&directory.join(format!("keccak-{index:04}.bin")), expected.claim, KECCAK_ROOT,
        || Ok(api.prove_keccak(request, AssetRequest::Inline)?))?;
    Ok(())
}

pub(super) fn accepts(receipt: &Receipt, image: [u32; 8], journal: &[u8]) -> bool {
    let InnerReceipt::Succinct(succinct) = &receipt.inner else { return false; };
    image != [0; 8] && journal.len() <= profile::MAX_JOURNAL_BYTES
        && receipt.journal.bytes == journal && profile::check_succinct_shape(succinct)
        && receipt.verify_with_context(&profile::context(RECURSION_ROOT), image).is_ok()
}

/// A real valid STARK with unresolved Keccak work must fail the public verifier.
pub(super) fn reject_conditional(receipt: &Receipt, directory: &Path) -> Result<()> {
    let InnerReceipt::Succinct(succinct) = &receipt.inner else { return Err("conditional succinct receipt required".into()); };
    succinct.verify_integrity_with_context(&profile::context(RECURSION_ROOT))?;
    if accepts(receipt, IMAGE, &receipt.journal.bytes) { return Err("unresolved Keccak assumption accepted".into()); }
    let bytes = bincode::serialize(receipt)?;
    if bytes.len() > MAX_RECEIPT_BYTES { return Err("conditional receipt byte limit".into()); }
    atomic_write(&directory.join("unresolved.receipt"), &bytes)?;
    println!("Rejected real conditional receipt before Keccak resolution");
    Ok(())
}

pub(super) fn qualify_rejections(receipt: &Receipt) -> Result<()> {
    if !accepts(receipt, IMAGE, &receipt.journal.bytes) { return Err("pinned successful receipt required for negative qualification".into()); }
    let mut image = IMAGE; image[0] ^= 1;
    if accepts(receipt, image, &receipt.journal.bytes) { return Err("wrong image accepted".into()); }
    let mut journal = receipt.journal.bytes.clone(); journal.push(b' ');
    if accepts(receipt, IMAGE, &journal) { return Err("wrong journal accepted".into()); }
    for mutation in 0..5 {
        let mut changed = receipt.clone();
        let InnerReceipt::Succinct(inner) = &mut changed.inner else { unreachable!() };
        match mutation {
            0 => inner.hashfn = "sha-256".into(),
            1 => inner.control_id = Digest::ZERO,
            2 => inner.verifier_parameters = Digest::ZERO,
            3 => *inner.control_inclusion_proof.digests.first_mut().ok_or("missing control inclusion proof")? = Digest::ZERO,
            _ => *inner.seal.first_mut().ok_or("empty succinct seal")? ^= 1,
        }
        if accepts(&changed, IMAGE, &receipt.journal.bytes) { return Err(format!("receipt mutation {mutation} accepted").into()); }
    }
    println!("Rejected substituted image/journal/hash/controls/parameters/seal");
    Ok(())
}

fn assemble(directory: &Path, receipt_path: &Path, journal_path: &Path) -> Result<()> {
    let checkpoint = load(directory)?;
    let manifest_sha256 = hash(&read_bounded(&directory.join("manifest.json"), MAX_MANIFEST_BYTES)?);
    for (index, asset) in checkpoint.assets.iter().enumerate() {
        let bytes = read_bounded(&directory.join(format!("segment-{index:04}.bin")), MAX_RECEIPT_BYTES as u64)?;
        let binding: SegmentBinding = serde_json::from_slice(&read_bounded(&directory.join(format!("segment-{index:04}.binding.json")), 4096)?)?;
        let expected = SegmentBinding { manifest_sha256: manifest_sha256.clone(), asset_sha256: hash(&asset.as_bytes()?), receipt_sha256: hash(&bytes) };
        if binding != expected { return Err(format!("segment {index} is not bound to this prepared execution").into()); }
        check_segment(&decode(&bytes, MAX_RECEIPT_BYTES as u64)?, index)?;
    }
    let witness = read_bounded(&directory.join("witness.json"), MAX_WITNESS_BYTES)?;
    // The existing composer cryptographically checks every cached segment, lift,
    // join, Keccak batch, union and resolve against its expected claim/root.
    let (receipt, segments, cycles) = prove_checkpointed(&witness, directory)?;
    let bytes = bincode::serialize(&receipt)?;
    if bytes.len() > MAX_RECEIPT_BYTES { return Err("complete receipt exceeds verifier byte limit".into()); }
    atomic_write(receipt_path, &bytes)?;
    atomic_write(journal_path, &receipt.journal.bytes)?;
    println!("Verified real succinct ZK-STARK receipt; {segments} segments, {cycles} user cycles, {} bytes", bytes.len());
    Ok(())
}

fn verify(receipt_path: &Path, journal_path: &Path) -> Result<()> {
    let bytes = read_bounded(receipt_path, MAX_RECEIPT_BYTES as u64)?;
    if bytes.get(..4) != Some(&[1, 0, 0, 0]) { return Err("succinct receipt encoding required".into()); }
    let receipt: Receipt = decode(&bytes, MAX_RECEIPT_BYTES as u64)?;
    let journal = read_bounded(journal_path, profile::MAX_JOURNAL_BYTES as u64)?;
    if !accepts(&receipt, IMAGE, &journal) { return Err("receipt verification failed".into()); }
    qualify_rejections(&receipt)?;
    println!("Verified pinned real succinct STARK receipt");
    Ok(())
}

/// Committed negative fixtures must be genuine conditional proofs, not corrupt
/// bytes which merely fail authorization. Require the exact hydrated claim
/// emitted by the verified segment chain, including the initial state opening
/// needed by recursive resolve and its single accumulated assumption.
fn check_conditional_claim(claim: &ReceiptClaim, image: Digest, journal: &[u8]) -> Result<()> {
    let pre = claim.pre.as_value()?;
    if pre.digest() != image { return Err("conditional initial state differs from the pinned image".into()); }
    let output = claim.output.as_value()?.as_ref().ok_or("conditional output required")?;
    if output.journal.as_value()?.as_slice() != journal { return Err("conditional claim journal mismatch".into()); }
    let assumptions = output.assumptions.as_value()?;
    if assumptions.len() != 1 { return Err("one opened conditional assumption required".into()); }
    let assumption = assumptions[0].as_value()?;
    if assumption.claim == Digest::ZERO ||
        (assumption.control_root != profile::digest(KECCAK_ROOT) && assumption.control_root != profile::digest(RECURSION_ROOT)) {
        return Err("conditional assumption differs from the pinned accumulator profile".into());
    }
    let mut expected = ReceiptClaim::ok(image, journal.to_vec());
    expected.pre = MaybePruned::Value(pre.clone());
    // RISC Zero 3.1's segment decoder represents the absent input commitment
    // as Pruned(ZERO). This is the exact form retained by ReceiptClaim::join.
    expected.input = MaybePruned::Pruned(Digest::ZERO);
    expected.output.as_value_mut()?.as_mut().ok_or("expected output required")?.assumptions = output.assumptions.clone();
    // Equality of the serialized opened fields is deliberately stricter than
    // digest equality. Apart from the independently pinned initial opening and
    // exact absent-input encoding above, require the canonical successful claim.
    if bincode::serialize(claim)? != bincode::serialize(&expected)? {
        return Err("conditional claim differs from the pinned successful execution".into());
    }
    Ok(())
}

fn verify_conditional(receipt_path: &Path, journal_path: &Path) -> Result<()> {
    let bytes = read_bounded(receipt_path, MAX_RECEIPT_BYTES as u64)?;
    if bytes.get(..4) != Some(&[1, 0, 0, 0]) { return Err("succinct receipt encoding required".into()); }
    let receipt: Receipt = decode(&bytes, MAX_RECEIPT_BYTES as u64)?;
    let journal = read_bounded(journal_path, profile::MAX_JOURNAL_BYTES as u64)?;
    let InnerReceipt::Succinct(succinct) = &receipt.inner else { return Err("conditional succinct receipt required".into()); };
    if IMAGE == [0; 8] || receipt.journal.bytes != journal || !profile::check_succinct_shape(succinct) {
        return Err("conditional receipt image, journal or profile mismatch".into());
    }
    check_conditional_claim(succinct.claim.as_value()?, IMAGE.into(), &journal)?;
    // Verify the original, unchanged conditional claim under the pinned root.
    succinct.verify_integrity_with_context(&profile::context(RECURSION_ROOT))?;
    if accepts(&receipt, IMAGE, &journal) { return Err("conditional receipt incorrectly authorized".into()); }
    println!("Verified genuine conditional STARK and rejected unresolved authorization");
    Ok(())
}

pub(super) fn dispatch(args: &[String]) -> Result<bool> {
    let command = args.get(1).map(String::as_str);
    match (command, args.len()) {
        (Some("segment"), 4) => segment(Path::new(&args[2]), args[3].parse()?)?,
        (Some("keccak"), 4) => keccak(Path::new(&args[2]), args[3].parse()?)?,
        (Some("assemble"), 5) => assemble(Path::new(&args[2]), Path::new(&args[3]), Path::new(&args[4]))?,
        (Some("verify"), 4) => verify(Path::new(&args[2]), Path::new(&args[3]))?,
        (Some("verify-conditional"), 4) => verify_conditional(Path::new(&args[2]), Path::new(&args[3]))?,
        (Some("segment" | "keccak" | "assemble" | "verify" | "verify-conditional"), _) => return Err("usage: prover segment|keccak <work-dir> <index> | assemble <work-dir> <receipt.bin> <journal.json> | verify|verify-conditional <receipt.bin> <journal.json>".into()),
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_acceptance_rejects_fake_receipts_with_exact_claims() {
        let journal = b"{}".to_vec();
        let receipt = Receipt::new(InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(ReceiptClaim::ok([1; 8], journal.clone()))), journal.clone());
        assert!(!accepts(&receipt, [1; 8], &journal));
    }

    #[test]
    fn conditional_fixture_requires_the_exact_opened_claim_shape() {
        // This checks statement syntax only. No fabricated receipt is accepted
        // as a cryptographic proof; CI verifies the real conditional fixtures.
        let journal = b"{}".to_vec();
        let pre = risc0_zkvm::SystemState { pc: 0, merkle_root: [7; 8].into() };
        let image = pre.digest();
        let mut claim = ReceiptClaim::ok(image, journal.clone());
        claim.pre = pre.into();
        claim.input = MaybePruned::Pruned(Digest::ZERO);
        assert!(check_conditional_claim(&claim, image, &journal).is_err());
        claim.output.as_value_mut().unwrap().as_mut().unwrap().assumptions = vec![Assumption {
            claim: [1; 8].into(), control_root: profile::digest(KECCAK_ROOT),
        }].into();
        assert!(check_conditional_claim(&claim, image, &journal).is_ok());
        assert!(check_conditional_claim(&claim, [2; 8].into(), &journal).is_err());
        assert!(check_conditional_claim(&claim, image, b"[]").is_err());
        let mut changed = claim.clone(); changed.exit_code = ExitCode::Paused(0);
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.pre = MaybePruned::Pruned(image);
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.pre.as_value_mut().unwrap().pc ^= 1;
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.pre.as_value_mut().unwrap().merkle_root = Digest::ZERO;
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.post = MaybePruned::Pruned(changed.post.digest());
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.input = MaybePruned::Value(None);
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.input = MaybePruned::Pruned([1; 8].into());
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone();
        let output = changed.output.as_value_mut().unwrap().as_mut().unwrap();
        output.assumptions = MaybePruned::Pruned(output.assumptions.digest());
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        let mut changed = claim.clone(); changed.output = MaybePruned::Pruned(changed.output.digest());
        assert!(check_conditional_claim(&changed, image, &journal).is_err());
        for field in ["claim", "control_root"] {
            let mut changed = claim.clone();
            let assumption = changed.output.as_value_mut().unwrap().as_mut().unwrap()
                .assumptions.as_value_mut().unwrap().0[0].as_value_mut().unwrap();
            if field == "claim" { assumption.claim = Digest::ZERO; } else { assumption.control_root = Digest::ZERO; }
            assert!(check_conditional_claim(&changed, image, &journal).is_err());
        }
    }
}
