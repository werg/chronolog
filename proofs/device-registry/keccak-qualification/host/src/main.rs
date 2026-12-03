use chronolog_device_registry_keccak_methods::CHRONOLOG_DEVICE_REGISTRY_KECCAK_GUEST_ELF;
use chronolog_device_registry_keccak_vectors::Vector;
use risc0_zkvm::{default_executor, CoprocessorCallback, ExecutorEnv, ExitCode, ProveKeccakRequest};
use std::{cell::RefCell, rc::Rc};

const KECCAK_CONTROL_ROOT: &str = "abd93866a6878528f29ffc6ea6d9e428cc9ad020a540dd11f1d45e5e9bb6db71";

#[derive(Clone, Default)]
struct Requests(Rc<RefCell<Vec<serde_json::Value>>>);

impl CoprocessorCallback for Requests {
    fn prove_keccak(&mut self, request: ProveKeccakRequest) -> anyhow::Result<()> {
        anyhow::ensure!((14..=18).contains(&request.po2), "unexpected Keccak segment size");
        anyhow::ensure!(!request.input.is_empty(), "empty Keccak work request");
        anyhow::ensure!(request.control_root.to_string() == KECCAK_CONTROL_ROOT, "unexpected Keccak circuit");
        self.0.borrow_mut().push(serde_json::json!({
            "po2": request.po2,
            "permutations": request.input.len(),
            "claimDigest": request.claim_digest.to_string(),
            "controlRoot": request.control_root.to_string(),
        }));
        // Execution qualification records the obligations but produces no proof.
        Ok(())
    }
}

fn main() -> anyhow::Result<()> {
    let vectors: Vec<Vector> = serde_json::from_str(include_str!("../../vectors.json"))?;
    let checked = chronolog_device_registry_keccak_vectors::run(&vectors);
    anyhow::ensure!(checked == 144, "incomplete SHAKE vector set");
    let expected = u64::try_from(checked)?.to_le_bytes();
    let requests = Requests::default();
    let env = ExecutorEnv::builder()
        .segment_limit_po2(18)
        .coprocessor_callback(requests.clone())
        .write(&vectors)?
        .build()?;
    let session = default_executor().execute(env, CHRONOLOG_DEVICE_REGISTRY_KECCAK_GUEST_ELF)?;
    anyhow::ensure!(session.exit_code == ExitCode::Halted(0), "guest did not succeed");
    anyhow::ensure!(session.journal.bytes == expected, "native/guest SHAKE mismatch");
    let claim = session.receipt_claim.as_ref().ok_or_else(|| anyhow::anyhow!("missing claim"))?;
    let output = claim.output.as_value()?.as_ref().ok_or_else(|| anyhow::anyhow!("missing output"))?;
    anyhow::ensure!(!output.assumptions.is_empty(), "accelerated execution must carry unresolved proof obligations");
    anyhow::ensure!(!requests.0.borrow().is_empty(), "accelerated execution did not request Keccak proofs");
    println!("{}", serde_json::json!({
        "check": "native-and-guest-shake-parity",
        "comparisonsPerBackend": checked,
        "cycles": session.cycles(),
        "segments": session.segments.len(),
        "coprocessorRequests": *requests.0.borrow(),
        "unresolvedAssumptions": output.assumptions,
        "proofGenerated": false,
    }));
    Ok(())
}
