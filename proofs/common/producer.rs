use std::{cell::RefCell, fs, path::{Path, PathBuf}, rc::Rc, time::{Instant, SystemTime, UNIX_EPOCH}};
use bincode::Options;
use proof_methods::{GUEST_ELF as ELF, GUEST_ID as IMAGE};
use risc0_zkvm::{ApiClient, Asset, AssetRequest, Assumption, CoprocessorCallback, ExecutorEnv, ExitCode,
    InnerReceipt, MaybePruned, ProveKeccakRequest, ProverOpts, Receipt, ReceiptClaim, SegmentReceipt,
    SuccinctReceipt, UnionClaim, Unknown, VerifierContext};
use risc0_zkvm::sha::{Digest, Digestible, Impl, Sha256};
#[path = "../sequence/profile.rs"] mod profile;
use profile::{KECCAK_PO2, KECCAK_ROOT, MAX_RECEIPT_BYTES, RECURSION_ROOT, SEGMENT_PO2};
mod parallel;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
// The guest parser admits at most 256 operations. These separate producer limits
// bound actual execution/proving work, rather than promising every parsed input
// fits a CPU or storage budget. Reject an oversized execution before proving.
const MAX_SEGMENTS: usize = 4096;
const MAX_KECCAK_REQUESTS: usize = 128;
const MAX_SEGMENT_ASSET_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EXECUTION_ASSET_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_REQUEST_BYTES: u64 = 128 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_WITNESS_BYTES: u64 = 8 * 1024 * 1024;

/// Producer-only resource choice. The verifier still enforces the pinned maximum.
/// Checkpoint manifests bind the actual segment size, preventing cache mixing.
fn producer_segment_po2() -> Result<u32> {
    let value = match std::env::var("CHRONOLOG_SEGMENT_PO2") {
        Ok(value) => value.parse::<u32>()?,
        Err(std::env::VarError::NotPresent) => SEGMENT_PO2,
        Err(error) => return Err(error.into()),
    };
    if !(16..=SEGMENT_PO2).contains(&value) { return Err("producer segment size outside pinned range".into()); }
    Ok(value)
}

fn hash(bytes: &[u8]) -> String { Impl::hash_bytes(bytes).to_string() }
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    if fs::metadata(path)?.len() > limit { return Err("checkpoint byte limit".into()); }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 > limit { return Err("checkpoint byte limit".into()); }
    Ok(bytes)
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], limit: u64) -> Result<T> {
    Ok(bincode::DefaultOptions::new().with_fixint_encoding().with_limit(limit).reject_trailing_bytes().deserialize(bytes)?)
}
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?; file.sync_all()?; fs::rename(&temp, path)?;
    if let Some(parent) = path.parent().filter(|value| !value.as_os_str().is_empty()) { fs::File::open(parent)?.sync_all()?; }
    Ok(())
}
fn check_segment(receipt: &SegmentReceipt, index: usize) -> Result<()> {
    // Pinned rv32im v2 seal: version, 91 globals, encoded po2.
    if receipt.seal.first() != Some(&3) || receipt.index != u32::try_from(index)? || receipt.hashfn != "poseidon2"
        || receipt.seal.len() * 4 > MAX_RECEIPT_BYTES
        || !matches!(profile::seal_po2(&receipt.seal, 92), Some(1..=SEGMENT_PO2)) {
        return Err("checkpoint segment index, size or hash suite mismatch".into());
    }
    receipt.verify_integrity_with_context(&VerifierContext::default().with_dev_mode(false))?;
    Ok(())
}
fn request_assumption(request: &ProveKeccakRequest) -> Result<Assumption> {
    if request.control_root != profile::digest(KECCAK_ROOT) || request.po2 != KECCAK_PO2 as usize
        || request.input.is_empty() || request.input.len() > (1usize << KECCAK_PO2) / 200 {
        return Err("unsupported Keccak request profile".into());
    }
    Ok(Assumption { claim: request.claim_digest, control_root: request.control_root })
}
fn union_assumption(a: &Assumption, b: &Assumption) -> Assumption {
    let (a, b) = (a.digest(), b.digest());
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    Assumption { claim: UnionClaim { left, right }.digest(), control_root: profile::digest(RECURSION_ROOT) }
}
// Match the pinned SDK guest's Merkle mountain accumulator: merge equal-height
// peaks while inserting, then fold remaining peaks left-to-right. A plain fold
// over all requests gives a different commitment for some batch counts.
fn assumption_root(requests: &[ProveKeccakRequest]) -> Result<Option<Assumption>> {
    let mut peaks: Vec<(u32, Assumption)> = Vec::new();
    for request in requests {
        let mut peak = (0, request_assumption(request)?);
        while peaks.last().is_some_and(|last| last.0 == peak.0) {
            let last = peaks.pop().unwrap();
            peak = (peak.0 + 1, union_assumption(&peak.1, &last.1));
        }
        peaks.push(peak);
    }
    Ok(peaks.into_iter().map(|(_, item)| item).reduce(|a, b| union_assumption(&a, &b)))
}
fn conditional_claim(journal: &[u8], requests: &[ProveKeccakRequest]) -> Result<ReceiptClaim> {
    let mut claim = ReceiptClaim::ok(IMAGE, journal.to_vec());
    if let Some(assumption) = assumption_root(requests)? {
        claim.output.as_value_mut()?.as_mut().ok_or("missing output")?.assumptions = vec![assumption].into();
    }
    Ok(claim)
}
#[derive(Clone, Default)] struct Requests(Rc<RefCell<Vec<ProveKeccakRequest>>>);
impl CoprocessorCallback for Requests {
    fn prove_keccak(&mut self, request: ProveKeccakRequest) -> anyhow::Result<()> {
        request_assumption(&request).map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let mut requests = self.0.borrow_mut();
        anyhow::ensure!(requests.len() < MAX_KECCAK_REQUESTS, "Keccak request count limit");
        requests.push(request); Ok(())
    }
}
struct Checkpoint { assets: Vec<Asset>, requests: Vec<ProveKeccakRequest>, claim: ReceiptClaim, journal: Vec<u8>, cycles: u64 }

/// Retain the original randomized execution, including coprocessor transcripts.
/// Re-executing the same input changes intermediate memory commitments. Never
/// combine a fresh execution's suffix with an old execution's proof prefix.
fn prepare_checkpoint(witness_bytes: &[u8], checkpoint: &Path) -> Result<Checkpoint> {
    if witness_bytes.len() as u64 > MAX_WITNESS_BYTES { return Err("witness byte limit".into()); }
    let witness: proof_core::Witness = serde_json::from_slice(witness_bytes)?;
    let expected = proof_core::replay(&witness)?;
    if expected.len() > profile::MAX_JOURNAL_BYTES { return Err("journal byte limit".into()); }
    let expected_claim = ReceiptClaim::ok(IMAGE, expected.clone());
    let segment_po2 = producer_segment_po2()?;
    let inputs = serde_json::json!({
        "risc0": "3.1.0", "hashfn": "poseidon2", "receiptKind": "succinct", "segmentPo2": segment_po2,
        "keccakPo2": KECCAK_PO2, "maxSegments": MAX_SEGMENTS, "maxKeccakRequests": MAX_KECCAK_REQUESTS,
        "recursionRoot": RECURSION_ROOT, "keccakRoot": KECCAK_ROOT,
        "image": IMAGE, "elfSha256": hash(ELF), "witnessSha256": hash(witness_bytes), "journalSha256": hash(&expected),
        "claimDigest": expected_claim.digest().to_string(),
    });
    fs::create_dir_all(checkpoint)?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(checkpoint, fs::Permissions::from_mode(0o700))?; }
    let manifest_path = checkpoint.join("manifest.json");
    let asset_dir = checkpoint.join("execution");
    if manifest_path.exists() {
        let manifest: serde_json::Value = serde_json::from_slice(&read_bounded(&manifest_path, MAX_MANIFEST_BYTES)?)?;
        if manifest["format"] != "chronolog-proof-checkpoint/v1" || manifest["inputs"] != inputs {
            return Err("checkpoint inputs differ; use a new checkpoint directory".into());
        }
        let descriptors = manifest["segments"].as_array().ok_or("checkpoint segments missing")?;
        if descriptors.is_empty() || descriptors.len() > MAX_SEGMENTS { return Err("checkpoint execution segment limit".into()); }
        let mut assets = Vec::new(); let mut cycles = 0u64; let mut total_bytes = 0u64;
        for (index, descriptor) in descriptors.iter().enumerate() {
            let po2 = descriptor["po2"].as_u64().ok_or("checkpoint segment size missing")?;
            let count = descriptor["cycles"].as_u64().ok_or("checkpoint cycle count missing")?;
            if descriptor["index"].as_u64() != Some(index as u64) || po2 > SEGMENT_PO2 as u64 || count > 1u64 << po2 {
                return Err("checkpoint segment metadata invalid".into());
            }
            let path = asset_dir.join(format!("segment-{index:04}.bin"));
            let bytes = read_bounded(&path, MAX_SEGMENT_ASSET_BYTES)?;
            total_bytes += bytes.len() as u64;
            if total_bytes > MAX_EXECUTION_ASSET_BYTES || descriptor["bytes"].as_u64() != Some(bytes.len() as u64)
                || descriptor["sha256"].as_str() != Some(hash(&bytes).as_str()) { return Err("checkpoint execution asset mismatch".into()); }
            cycles = cycles.checked_add(count).ok_or("checkpoint cycle count overflow")?;
            assets.push(Asset::Path(path));
        }
        let descriptors = manifest["keccak"].as_array().ok_or("checkpoint Keccak requests missing")?;
        if descriptors.len() > MAX_KECCAK_REQUESTS { return Err("checkpoint Keccak request limit".into()); }
        let mut requests = Vec::new();
        for (index, descriptor) in descriptors.iter().enumerate() {
            let bytes = read_bounded(&asset_dir.join(format!("keccak-{index:04}.bin")), MAX_REQUEST_BYTES)?;
            if descriptor["index"].as_u64() != Some(index as u64) || descriptor["bytes"].as_u64() != Some(bytes.len() as u64)
                || descriptor["sha256"].as_str() != Some(hash(&bytes).as_str()) { return Err("checkpoint Keccak asset mismatch".into()); }
            let request: ProveKeccakRequest = decode(&bytes, MAX_REQUEST_BYTES)?;
            request_assumption(&request)?; requests.push(request);
        }
        let claim = conditional_claim(&expected, &requests)?;
        if manifest["conditionalClaimDigest"].as_str() != Some(claim.digest().to_string().as_str()) { return Err("checkpoint conditional claim mismatch".into()); }
        return Ok(Checkpoint { assets, requests, claim, journal: expected, cycles });
    }
    let execution = checkpoint.join(format!("execution-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()));
    fs::create_dir(&execution)?;
    let client = parallel::client()?;
    let requests = Requests::default();
    let mut builder = ExecutorEnv::builder();
    builder.segment_limit_po2(producer_segment_po2()?).session_limit(Some((MAX_SEGMENTS as u64) << SEGMENT_PO2))
        .keccak_max_po2(KECCAK_PO2)?.coprocessor_callback(requests.clone()).write(&witness)?;
    let env = builder.build()?;
    let mut assets = Vec::new();
    let session = client.execute(&env, Asset::Inline(ELF.into()), AssetRequest::Path(execution.clone()), |info, asset| {
        anyhow::ensure!(assets.len() < MAX_SEGMENTS && info.po2 <= SEGMENT_PO2, "execution segment limit");
        assets.push(asset); Ok(())
    })?;
    let requests = requests.0.borrow().clone();
    let claim = conditional_claim(&expected, &requests)?;
    if session.exit_code != ExitCode::Halted(0) || session.journal.bytes != expected || assets.is_empty()
        || assets.len() != session.segments.len() || session.receipt_claim.as_ref().ok_or("guest claim missing")?.digest() != claim.digest() {
        return Err("native/guest execution or Keccak assumption commitment mismatch".into());
    }
    fs::create_dir_all(&asset_dir)?;
    let mut retained = Vec::new(); let mut segments = Vec::new(); let mut total_bytes = 0u64;
    for (index, (asset, info)) in assets.iter().zip(&session.segments).enumerate() {
        let bytes = asset.as_bytes()?; total_bytes += bytes.len() as u64;
        if bytes.len() as u64 > MAX_SEGMENT_ASSET_BYTES || total_bytes > MAX_EXECUTION_ASSET_BYTES { return Err("execution asset byte limit".into()); }
        let path = asset_dir.join(format!("segment-{index:04}.bin")); atomic_write(&path, &bytes)?;
        segments.push(serde_json::json!({"index": index, "sha256": hash(&bytes), "bytes": bytes.len(), "po2": info.po2, "cycles": info.cycles}));
        retained.push(Asset::Path(path));
    }
    let mut keccak = Vec::new();
    for (index, request) in requests.iter().enumerate() {
        let bytes = bincode::serialize(request)?;
        if bytes.len() as u64 > MAX_REQUEST_BYTES { return Err("Keccak request byte limit".into()); }
        atomic_write(&asset_dir.join(format!("keccak-{index:04}.bin")), &bytes)?;
        keccak.push(serde_json::json!({"index": index, "sha256": hash(&bytes), "bytes": bytes.len()}));
    }
    atomic_write(&manifest_path, &serde_json::to_vec_pretty(&serde_json::json!({
        "format": "chronolog-proof-checkpoint/v1", "inputs": inputs, "segments": segments,
        "keccak": keccak, "conditionalClaimDigest": claim.digest().to_string(),
    }))?)?;
    fs::remove_dir_all(&execution)?;
    Ok(Checkpoint { assets: retained, requests, claim, journal: expected, cycles: session.cycles() })
}

/// Cache receipts uniformly with pruned claims. Their expected claim digest and
/// exact verifier root are independently supplied at every use, never trusted
/// from the cache. Hydration only opens a digest already cryptographically bound.
fn cached_succinct(path: &Path, expected: Digest, root: &str, prove: impl FnOnce() -> Result<SuccinctReceipt<Unknown>>) -> Result<SuccinctReceipt<Unknown>> {
    let valid = |receipt: &SuccinctReceipt<Unknown>| receipt.claim.digest() == expected && profile::check_succinct(receipt, root);
    if path.exists() {
        let cached = read_bounded(path, MAX_RECEIPT_BYTES as u64).and_then(|bytes| decode::<SuccinctReceipt<Unknown>>(&bytes, MAX_RECEIPT_BYTES as u64));
        if let Ok(receipt) = cached { if valid(&receipt) { println!("Verified cached {}", path.file_name().unwrap().to_string_lossy()); return Ok(receipt); } }
        eprintln!("Reproving invalid checkpoint {}", path.display());
    }
    let started = Instant::now(); let receipt = prove()?;
    if !valid(&receipt) { return Err("produced succinct receipt violates claim or STARK profile".into()); }
    let bytes = bincode::serialize(&receipt)?;
    if bytes.len() > MAX_RECEIPT_BYTES { return Err("succinct receipt byte limit".into()); }
    atomic_write(path, &bytes)?;
    println!("Saved verified {}: {} bytes, {:.3} seconds", path.file_name().unwrap().to_string_lossy(), bytes.len(), started.elapsed().as_secs_f64());
    Ok(receipt)
}
fn hydrate(receipt: &SuccinctReceipt<Unknown>, claim: &ReceiptClaim) -> Result<SuccinctReceipt<ReceiptClaim>> {
    if receipt.claim.digest() != claim.digest() { return Err("succinct hydration commitment mismatch".into()); }
    // Pruned MaybePruned serializes identically for Unknown and ReceiptClaim.
    let mut typed: SuccinctReceipt<ReceiptClaim> = decode(&bincode::serialize(receipt)?, MAX_RECEIPT_BYTES as u64)?;
    typed.claim = MaybePruned::Value(claim.clone()); Ok(typed)
}
struct Peak { height: u32, assumption: Assumption, receipt: SuccinctReceipt<Unknown> }
fn merge_peaks(client: &ApiClient, checkpoint: &Path, a: Peak, b: Peak) -> Result<Peak> {
    let assumption = union_assumption(&a.assumption, &b.assumption);
    let path = checkpoint.join(format!("union-{}.bin", assumption.claim));
    let receipt = cached_succinct(&path, assumption.claim, RECURSION_ROOT, || {
        Ok(client.union(&ProverOpts::succinct(), Asset::Inline(bincode::serialize(&a.receipt)?.into()),
            Asset::Inline(bincode::serialize(&b.receipt)?.into()), AssetRequest::Inline)?.into_unknown())
    })?;
    Ok(Peak { height: a.height + 1, assumption, receipt })
}

/// Every RV32 proof, Keccak obligation, lift, join, union and resolution is
/// individually verified before atomic persistence. No composite, fake receipt
/// or Groth16 receipt is ever emitted as a public artifact.
fn prove_checkpointed(witness_bytes: &[u8], checkpoint: &Path) -> Result<(Receipt, usize, u64)> {
    let Checkpoint { assets, requests, claim, journal, cycles } = prepare_checkpoint(witness_bytes, checkpoint)?;
    let count = assets.len();
    println!("Guest execution: {count} segments, {cycles} user cycles, {} Keccak batches; checkpoint {}", requests.len(), checkpoint.display());
    let client = parallel::client()?;
    let mut peaks: Vec<Peak> = Vec::new();
    for (index, request) in requests.into_iter().enumerate() {
        let assumption = request_assumption(&request)?;
        let receipt = cached_succinct(&checkpoint.join(format!("keccak-{index:04}.bin")), assumption.claim, KECCAK_ROOT,
            || Ok(client.prove_keccak(request, AssetRequest::Inline)?))?;
        let mut peak = Peak { height: 0, assumption, receipt };
        while peaks.last().is_some_and(|last| last.height == peak.height) { peak = merge_peaks(&client, checkpoint, peak, peaks.pop().unwrap())?; }
        peaks.push(peak);
    }
    let mut assumption_receipt: Option<Peak> = None;
    for peak in peaks { assumption_receipt = Some(match assumption_receipt { None => peak, Some(previous) => merge_peaks(&client, checkpoint, previous, peak)? }); }
    if let Some(peak) = &assumption_receipt {
        let output = claim.output.as_value()?.as_ref().ok_or("missing conditional output")?;
        let expected = output.assumptions.as_value()?;
        if expected.len() != 1 || expected[0].digest() != peak.assumption.digest() { return Err("proved Keccak root differs from guest assumption".into()); }
    }
    let mut prefix: Option<(SuccinctReceipt<Unknown>, ReceiptClaim)> = None;
    for (index, asset) in assets.into_iter().enumerate() {
        let path = checkpoint.join(format!("segment-{index:04}.bin"));
        let cached = if path.exists() { read_bounded(&path, MAX_RECEIPT_BYTES as u64).and_then(|bytes| decode::<SegmentReceipt>(&bytes, MAX_RECEIPT_BYTES as u64)).ok().filter(|receipt| check_segment(receipt, index).is_ok()) } else { None };
        let mut segment = match cached {
            Some(receipt) => { println!("Verified cached segment {index}"); receipt },
            None => {
                let started = Instant::now();
                let receipt = client.prove_segment(&ProverOpts::composite(), asset, AssetRequest::Inline)?;
                check_segment(&receipt, index)?;
                let bytes = bincode::serialize(&receipt)?;
                if bytes.len() > MAX_RECEIPT_BYTES { return Err("segment receipt byte limit".into()); }
                atomic_write(&path, &bytes)?;
                println!("Saved verified segment {index}: {} bytes, {:.3} seconds", bytes.len(), started.elapsed().as_secs_f64()); receipt
            }
        };
        if index + 1 == count {
            if segment.claim.output.digest() != claim.output.digest() { return Err("final output commitment mismatch".into()); }
            if matches!(segment.claim.output, MaybePruned::Pruned(_)) { segment.claim.output = claim.output.clone(); }
        }
        let segment_claim = segment.claim.clone();
        let lifted = cached_succinct(&checkpoint.join(format!("lift-{index:04}.bin")), segment_claim.digest(), RECURSION_ROOT,
            || Ok(client.lift(&ProverOpts::succinct(), Asset::Inline(bincode::serialize(&segment)?.into()), AssetRequest::Inline)?.into_unknown()))?;
        prefix = Some(match prefix {
            None => (lifted, segment_claim),
            Some((previous, previous_claim)) => {
                let expected = previous_claim.join(&segment_claim);
                let joined = cached_succinct(&checkpoint.join(format!("join-{index:04}.bin")), expected.digest(), RECURSION_ROOT, || {
                    Ok(client.join(&ProverOpts::succinct(), Asset::Inline(bincode::serialize(&hydrate(&previous, &previous_claim)?)?.into()),
                        Asset::Inline(bincode::serialize(&hydrate(&lifted, &segment_claim)?)?.into()), AssetRequest::Inline)?.into_unknown())
                })?;
                (joined, expected)
            }
        });
    }
    let (conditional, proved_claim) = prefix.ok_or("missing execution receipt")?;
    if proved_claim.digest() != claim.digest() { return Err("proved continuation differs from pinned image and native statement".into()); }
    // Recursive resolve needs the initial SystemState opening. The canonical
    // ReceiptClaim::ok used for authority binding deliberately prunes it to the
    // image digest. Retain the opening from the verified segment chain after
    // checking that its entire claim has exactly the canonical digest above.
    if assumption_receipt.is_some() {
        let receipt = Receipt::new(InnerReceipt::Succinct(hydrate(&conditional, &proved_claim)?), journal.clone());
        parallel::reject_conditional(&receipt, checkpoint)?;
    }
    let expected = ReceiptClaim::ok(IMAGE, journal.clone());
    let final_receipt = if let Some(assumption) = assumption_receipt {
        cached_succinct(&checkpoint.join("resolved.bin"), expected.digest(), RECURSION_ROOT, || {
            Ok(client.resolve(&ProverOpts::succinct(), Asset::Inline(bincode::serialize(&hydrate(&conditional, &proved_claim)?)?.into()),
                Asset::Inline(bincode::serialize(&assumption.receipt)?.into()), AssetRequest::Inline)?.into_unknown())
        })?
    } else { conditional };
    let receipt = Receipt::new(InnerReceipt::Succinct(hydrate(&final_receipt, &expected)?), journal);
    receipt.verify_with_context(&profile::context(RECURSION_ROOT), IMAGE)?;
    parallel::qualify_rejections(&receipt)?;
    Ok((receipt, count, cycles))
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("image") && args.len() == 2 {
        println!("pub const IMAGE_ID: [u32; 8] = {:?};", IMAGE); return Ok(());
    }
    if parallel::dispatch(&args)? { return Ok(()); }
    if args.get(1).map(String::as_str) == Some("prepare") && args.len() == 4 {
        parallel::prepare(Path::new(&args[2]), Path::new(&args[3]))?; return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("execute") && args.len() == 3 {
        let witness: proof_core::Witness = serde_json::from_slice(&read_bounded(Path::new(&args[2]), MAX_WITNESS_BYTES)?)?;
        let requests = Requests::default(); let mut builder = ExecutorEnv::builder();
        builder.segment_limit_po2(producer_segment_po2()?).session_limit(Some((MAX_SEGMENTS as u64) << SEGMENT_PO2)).keccak_max_po2(KECCAK_PO2)?.coprocessor_callback(requests.clone()).write(&witness)?;
        let env = builder.build()?;
        let session = parallel::client()?.execute(&env, Asset::Inline(ELF.into()), AssetRequest::Inline, |_, _| Ok(()))?;
        let expected = proof_core::replay(&witness)?;
        if session.exit_code != ExitCode::Halted(0) || session.journal.bytes != expected || session.segments.len() > MAX_SEGMENTS
            || session.receipt_claim.as_ref().ok_or("missing guest claim")?.digest() != conditional_claim(&expected, &requests.0.borrow())?.digest() {
            return Err("native/guest execution statement or Keccak obligation mismatch".into());
        }
        println!("Guest execution: {} segments, {} user cycles, {} Keccak batches", session.segments.len(), session.cycles(), requests.0.borrow().len()); return Ok(());
    }
    if !(4..=5).contains(&args.len()) { return Err("usage: prover image | prover execute <witness.json> | prover prepare <witness.json> <checkpoint-directory> | prover <witness.json> <receipt.bin> <journal.json> [checkpoint-directory]".into()); }
    let checkpoint = args.get(4).map(PathBuf::from).unwrap_or_else(|| Path::new(&args[2]).with_extension("checkpoint"));
    let (receipt, segments, cycles) = prove_checkpointed(&read_bounded(Path::new(&args[1]), MAX_WITNESS_BYTES)?, &checkpoint)?;
    let encoded = bincode::serialize(&receipt)?;
    if encoded.len() > MAX_RECEIPT_BYTES { return Err("complete receipt exceeds verifier byte limit".into()); }
    atomic_write(Path::new(&args[2]), &encoded)?; atomic_write(Path::new(&args[3]), &receipt.journal.bytes)?;
    println!("Verified real succinct ZK-STARK receipt; {segments} segments, {cycles} user cycles, {} bytes", encoded.len());
    Ok(())
}
