//! Where a step of a job ends: once the job has used so much, whoever ran meanwhile.
use chronolog_wasi_proof_core::host::{Instance, Shared, Stop};
use chronolog_wasi_proof_core::memory::Mem;

/// A program of which only its fuel counter matters here: it counts what is left to it.
struct Counter(i64);

impl Instance for Counter {
    fn memory(&mut self) -> Mem<'_> {
        Mem::Here(&mut [])
    }
    fn fuel(&mut self) -> i64 {
        self.0
    }
    fn set_fuel(&mut self, value: i64) {
        self.0 = value;
    }
    fn stays(&mut self) -> bool {
        false
    }
    fn call_depth(&mut self) -> Result<u64, Stop> {
        Ok(0)
    }
}

/// A package with a limit of its own, as `python3` of Chronolog OS, counts down from that and not from the job's fuel.
/// Its step ended at the first place where it could stop, and at every one after.
#[test]
fn a_program_with_a_budget_of_its_own_runs_the_whole_of_a_step() {
    let mut sh = Shared::default();
    sh.set_limit(1_000_000_000);
    // Its first process has the turn, as when the job's loop runs it
    let _ = sh.next();
    let budget = sh.within(None, Some(2_000_000));
    sh.run_for(budget);
    let mut program = Counter(2_000_000);
    sh.quantum_floor = Some(sh.remaining() as i64 - 100_000);
    sh.begin_turn(&mut program);

    program.0 -= 99_999;
    assert!(!sh.turn_over(1, &mut program));
    assert!(!sh.slice_stopped);

    program.0 -= 1;
    assert!(sh.turn_over(1, &mut program));
    assert!(sh.slice_stopped);
}
