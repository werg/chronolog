//! The native transport is a thin line-framing adapter to the identical synchronous reactor.
use chronolog_consensus_cores::step::{MAX_STEP_BYTES, Profile, StepMachine};
use std::io::{self, BufRead, Read, Write};
fn run() -> Result<(), String> {
    let profile = match std::env::args().nth(1).as_deref() {
        Some("raft-cft") => Profile::RaftCft,
        Some("tendermint-bft") => Profile::TendermintBft,
        _ => return Err("profile must be raft-cft or tendermint-bft".into()),
    };
    let mut machine = StepMachine::new(profile);
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = Vec::new();
        (&mut input)
            .take(MAX_STEP_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?;
        if line.is_empty() {
            return Ok(());
        }
        if line.len() > MAX_STEP_BYTES || line.last() != Some(&b'\n') {
            return Err("step input framing/capacity".into());
        }
        let result = machine.step(serde_json::from_slice(&line).map_err(|e| e.to_string())?);
        let response = serde_json::to_vec(&result).map_err(|e| e.to_string())?;
        if response.len() > MAX_STEP_BYTES {
            return Err("step output capacity".into());
        }
        output
            .write_all(&response)
            .and_then(|_| output.write_all(b"\n"))
            .and_then(|_| output.flush())
            .map_err(|e| e.to_string())?;
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!("chronolog-consensus-step:{error}");
        std::process::exit(1);
    }
}
