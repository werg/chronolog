//! A process is cut where the runtime cuts it, and at no other place: what others see then depends on it.
use chronolog_wasi_proof_core::host::{Instance, Stop, Turn};
use chronolog_wasm_compiler::exec::{ExecCounters, HostDispatch, LiveInstance};
use chronolog_wasm_compiler::{compile_module, TargetArch};
use std::rc::Rc;

/// Counts rounds in a loop, and then calls in calls of itself. Its parts cost 11 and 20 each.
const COUNTS: &str = r#"(module (memory (export "memory") 1)
  (func $calls (param i32)
    (i32.store (i32.const 4) (i32.add (i32.load (i32.const 4)) (i32.const 1)))
    (if (local.get 0) (then (call $calls (i32.sub (local.get 0) (i32.const 1))) (call $calls (i32.sub (local.get 0) (i32.const 1))))))
  (func (export "_start") (local $n i32)
    (local.set $n (i32.const 1000))
    (loop $on
      (i32.store (i32.const 0) (i32.add (i32.load (i32.const 0)) (i32.const 1)))
      (br_if $on (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (call $calls (i32.const 6))))"#;
const FUEL: i64 = 1_000_000;

/// Stops at each place at which it is asked.
#[derive(Default)]
struct Stops {
    asked: usize,
}

impl HostDispatch for Stops {
    fn call(&mut self, _: &mut dyn Instance, _: &str, _: &str, _: &[u64]) -> Result<u32, Stop> {
        unreachable!("it calls nothing")
    }
    fn turn_over(&mut self, _: &mut dyn Instance) -> bool {
        self.asked += 1;
        true
    }
}

fn live() -> LiveInstance {
    let program = compile_module(&wat::parse_str(COUNTS).unwrap(), 65_536, true, TargetArch::PortableIr).unwrap();
    let mut live = LiveInstance::instantiate(Rc::new(program)).unwrap();
    live.set_fuel(FUEL);
    live
}

/// The fuel it has used, and how far its two counts are.
fn seen(live: &mut LiveInstance) -> (i64, u32, u32) {
    let word = |at: usize, of: &[u8]| u32::from_le_bytes(of[at..at + 4].try_into().unwrap());
    let (rounds, calls) = (word(0, live.memory()), word(4, live.memory()));
    (FUEL - live.fuel(), rounds, calls)
}

/// Where it is cut that has used `turn` or more.
fn cut(turn: i64) -> Option<(i64, u32, u32)> {
    let mut live = live();
    live.set_turn_end(FUEL - turn);
    let how = live.step(&mut Stops::default(), &mut ExecCounters::default());
    matches!(how, Ok(Some(Turn::After))).then(|| seen(&mut live))
}

#[test]
fn a_turn_ends_at_the_first_place_after_its_fuel() {
    let (used, rounds, calls) = cut(5_000).unwrap();
    assert!((5_000..5_011).contains(&used), "{used}");
    assert_eq!((rounds, calls), (((used - 2) / 11 - 1) as u32, 0));
    // As much as it used there makes no difference, one more is the next round, and one round less the one before
    assert_eq!(cut(used), Some((used, rounds, 0)));
    assert_eq!(cut(used + 1), Some((used + 11, rounds + 1, 0)));
    assert_eq!(cut(used - 11), Some((used - 11, rounds - 1, 0)));
    // A function that calls itself is a place too
    let (used, rounds, calls) = cut(11_500).unwrap();
    assert_eq!(rounds, 1_000);
    assert!(calls > 0 && cut(used + 1).unwrap().2 == calls + 1, "{calls}");
    assert_eq!(cut(FUEL), None);
}

#[test]
fn who_is_cut_everywhere_ends_as_one_that_never_is() {
    let mut whole = live();
    assert!(whole.step(&mut Stops::default(), &mut ExecCounters::default()).is_err());
    let (mut cut, mut host) = (live(), Stops::default());
    cut.set_turn_end(FUEL);
    while let Ok(how) = cut.step(&mut host, &mut ExecCounters::default()) {
        assert_eq!(how, Some(Turn::After));
    }
    assert_eq!(seen(&mut cut), seen(&mut whole));
    // `_start` at its entry, since it calls who may run long, 1,000 rounds and 127 calls
    assert_eq!(host.asked, 1_128);
}
