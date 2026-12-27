//! How a process run is stated (docs/RUN_STATEMENT.md): what each field depends on, and how a run takes other proofs.
use chronolog_run_statement::{args, environment, key, leaf, limits, Field, FIELDS, PROCESS_RULES};
use chronolog_wasi_proof_core::host::{Executable, Limits};
use chronolog_wasi_proof_core::json::Json;
use chronolog_wasi_proof_core::statement::{sha256, state, Invocation, ModuleIdentity, Outcome, RunResult, Stated, Stream, UNSTATED};

fn invocation(salt: u8) -> Invocation {
    Invocation {
        args: vec!["score".into()], stdin: b"720".to_vec(), time_ms: 5, intent_id: "0".repeat(64), max_fuel: 1000, max_memory_bytes: 65536,
        salt: [salt; 32], place: b"here".to_vec(), by: [6; 32], ..Default::default()
    }
}
fn written(text: &str) -> Stream { Stream { bytes: text.into(), root: None } }
fn result() -> RunResult {
    RunResult {
        outcome: Outcome::Exit(3), signal: None, stdout: written("yes"), stderr: Stream::default(), cwd: None, commands: vec![], writes: vec![], wasm_ops: 7, fuel_used: 77,
        reads: Json::Object(vec![("entries".into(), Json::Object(vec![])), ("pure".into(), Json::Bool(true))]),
    }
}
fn run(salt: u8, change: impl FnOnce(&mut Invocation, &mut RunResult)) -> Stated {
    let (mut inv, mut r) = (invocation(salt), result());
    change(&mut inv, &mut r);
    state(&inv.header().unwrap(), &ModuleIdentity { module: [5; 32] }, &r, &[])
}
fn differing(a: &Stated, b: &Stated) -> Vec<Field> { FIELDS.into_iter().filter(|f| a.leaves[*f as usize] != b.leaves[*f as usize]).collect() }

/// The salt changes the keys and nothing else: each field holds these bytes in a public run and in a hidden one.
#[test]
fn each_field_holds_what_the_form_says() {
    for salt in [0, 1] {
        let s = run(salt, |_, _| {});
        let environment = environment(5, &"0".repeat(64), &[]).unwrap();
        let expected: [&[u8]; 16] = [
            &[5; 32], PROCESS_RULES.as_bytes(), &args([&b"score"[..]]).unwrap(), b"720", &environment, b"", &limits(1000, 65536), b"here",
            &[0, 3, 0, 0, 0, 0], b"yes", b"", b"", b"", b"", &limits(77, 7), b"",
        ];
        for (field, bytes) in FIELDS.into_iter().zip(expected) {
            assert_eq!(s.leaves[field as usize], leaf(sha256, &key(sha256, &[salt; 32], field), field, bytes), "{field:?}");
        }
    }
}

#[test]
fn a_change_shows_in_its_own_field() {
    let s = run(1, |_, _| {});
    let changed = |change: fn(&mut Invocation, &mut RunResult)| differing(&s, &run(1, change));
    assert_eq!(changed(|i, _| i.stdin = b"721".to_vec()), [Field::Input]);
    assert_eq!(changed(|i, _| i.place = b"there".to_vec()), [Field::Place]);
    assert_eq!(changed(|i, _| i.queries_log = true), [Field::Grants]);
    assert_eq!(changed(|i, _| i.writes = vec!["db:a".into()]), [Field::Grants]);
    assert_eq!(changed(|_, r| r.stdout = written("no")), [Field::Stdout]);
    // The bytes stay in their field, and that the output has their reference is an effect
    assert_eq!(changed(|_, r| r.stdout.by_reference()), [Field::Effects]);
    assert_eq!(changed(|_, r| r.cwd = Some("/tmp".into())), [Field::Effects]);
    assert_eq!(changed(|_, r| r.fuel_used = 78), [Field::Fuel]);
    assert_eq!(changed(|_, r| r.wasm_ops = 8), [Field::Fuel]);
    assert_eq!(changed(|_, r| r.reads = Json::Object(vec![("pure".into(), Json::Bool(false))])), [Field::Reads]);
    // The exit code stays beside the signal, as in the output
    assert_eq!(changed(|_, r| (r.outcome, r.signal) = (Outcome::Exit(137), Some(9))), [Field::Outcome]);
    assert_eq!(differing(&s, &run(2, |_, _| {})), FIELDS);
    // A run that did not exit shows no streams, no effects, and not how far its instructions came
    assert_eq!(changed(|_, r| (r.outcome, r.cwd) = (Outcome::Trapped, Some("/tmp".into()))), [Field::Outcome, Field::Stdout, Field::Fuel]);
}

/// Programs of packages that a run doesn't have can't be started. RISC Zero, SP1 and the native prover don't get the same list of them, and still have to give one name.
#[test]
fn only_programs_that_can_be_started_are_granted() {
    let program = |package: &str| Executable { package: package.into(), bin: "a".into(), module: b"m".to_vec(), env: vec![], limits: Limits::default() };
    let s = run(0, |_, _| {});
    assert_eq!(differing(&s, &run(0, |i, _| i.executables = vec![program("root")])), []);
    let with = run(0, |i, _| i.packages = vec![("p".into(), "cas:p".into())]);
    assert_eq!(differing(&with, &run(0, |i, _| (i.packages, i.executables) = (vec![("p".into(), "cas:p".into())], vec![program("root")]))), []);
    assert_eq!(differing(&with, &run(0, |i, _| (i.packages, i.executables) = (vec![("p".into(), "cas:p".into())], vec![program("cas:p")]))), [Field::Grants]);
}

#[test]
fn a_run_that_no_program_can_get_is_not_stated() {
    let refused = |change: fn(&mut Invocation)| {
        let mut inv = invocation(0);
        change(&mut inv);
        assert_eq!(inv.header().err().as_deref(), Some(UNSTATED));
    };
    refused(|i| i.args.push("a\0b".into()));
    refused(|i| i.env = vec![("A=B".into(), "c".into())]);
    refused(|i| i.env = vec![("A".into(), "b\0".into())]);
    refused(|i| i.time_ms = -1);
}

#[test]
fn salt_place_and_image_reach_the_guest() {
    let inv = Invocation { max_fuel: 1, salt: [3; 32], place: b"a place".to_vec(), by: [6; 32], ..Default::default() };
    let (back, module) = Invocation::decode(&inv.encode(b"m")).unwrap();
    assert_eq!((back.salt, back.place.as_slice(), back.by, module.as_slice()), ([3; 32], b"a place".as_slice(), [6; 32], b"m".as_slice()));
    // The end is where the wire says, whatever follows
    let wire = Invocation { max_fuel: 1, processes: Some("posix-processes-v1".into()), ..Default::default() }.encode(b"m");
    let (first, _, rest) = Invocation::decode_first(&[wire.as_slice(), &[0, 1, 2]].concat()).map(|(i, m, r)| (i, m, r.to_vec())).unwrap();
    assert_eq!((first.processes.as_deref(), rest), (Some("posix-processes-v1"), vec![0, 1, 2]));
    assert!(Invocation::decode(&[wire.as_slice(), &[0]].concat()).is_none() && Invocation::decode(&wire[..wire.len() - 1]).is_none());
    // A hidden run without an image would show that it takes no proofs
    assert!(Invocation::decode(&Invocation { max_fuel: 1, salt: [3; 32], ..Default::default() }.encode(b"m")).is_none());
}

/// Runs a program that checks a proof whose receipt is `RECEIPT`, by the image `7…7` or by the reference image, and exits with 10 more than it was told.
#[cfg(feature = "reference")]
fn checks(by: [u8; 32], own_image: bool, receipt: &str, journal: &[u8]) -> Result<chronolog_wasi_proof_core::Finished, String> {
    let wat = format!(
        r#"(module (import "chronolog_proc" "zk_verify" (func $zk (param i32 i32 i32 i32 i32) (result i32))) (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1) (data (i32.const 1024) "{receipt}") (data (i32.const 2048) "{}") (data (i32.const 4096) "{}")
          (func (export "_start") (call $exit (i32.add (i32.const 10) (call $zk (i32.const 1024) (i32.const {}) (i32.const 2048) (i32.const {}) (i32.const {}))))))"#,
        journal.iter().map(|b| format!("\\{b:02x}")).collect::<String>(), "\\07".repeat(32), receipt.len(), journal.len(), if own_image { 4096 } else { 0 },
    );
    let proven = |receipt: &[u8], journal: &[u8], image: &[u8; 32]| receipt == b"RECEIPT!" && journal[0] == 1 && (*image == [7; 32] || *image == [6; 32]);
    let inv = Invocation {
        args: vec!["check".into()], intent_id: "0".repeat(64), max_fuel: 30_000_000, max_memory_bytes: 1 << 20, by,
        proven: Some(proven), ..Default::default()
    };
    chronolog_wasi_proof_core::reference::run(inv, &wat::parse_str(wat).unwrap())
}

/// A run takes a proof that holds, and says so in `given`. One that doesn't, or that a guest can't speak for, makes the run unprovable: it isn't told no.
#[cfg(feature = "reference")]
#[test]
fn a_run_checks_other_proofs() {
    const BY: [u8; 32] = [6; 32];
    // The name of a run, alone or with the image by which it took others itself
    let (name, with) = ([1; 32], |by: u8| [[1; 32], [by; 32]].concat());
    for (own_image, journal) in [(true, &name[..]), (false, &name), (true, &with(6)), (false, &with(6))] {
        let run = checks(BY, own_image, "RECEIPT!", journal).unwrap();
        assert!(run.output().contains("\"exitCode\":11"), "{journal:?}");
        assert_eq!(run.journal, [run.stated.names.run, BY].concat());
        let given = [if own_image { [7; 32] } else { BY }, sha256(&[journal])].concat();
        assert_eq!(run.stated.leaves[Field::Given as usize], leaf(sha256, &key(sha256, &[0; 32], Field::Given), Field::Given, &given));
    }
    let refused = |by, receipt: &str, journal: &[u8]| assert!(checks(by, true, receipt, journal).unwrap_err().contains("chronolog_proc.zk_verify"), "{receipt} {journal:?}");
    refused(BY, "RECEIPT?", &name);
    refused(BY, "RECEIPT!", &[2; 32]);
    // By another image, or of no kind that's known
    refused(BY, "RECEIPT!", &with(5));
    refused(BY, "RECEIPT!", &[1; 33]);
    // SP1's, and in a run whose journal names no image
    refused(BY, "CGZ1....", &name);
    refused([0; 32], "RECEIPT!", &name);
    // Bad arguments cost nothing and are told
    assert!(checks(BY, false, "CGZ1....", &name).unwrap().output().contains("\"exitCode\":8"));
    for by in [BY, [0; 32]] {
        assert!(checks(by, true, "", &name).unwrap().output().contains("\"exitCode\":8"));
    }
}

#[test]
fn a_slice_is_shown_as_one() {
    use chronolog_run_statement::{outcome, slice_outcome, End, SliceEnd};
    let shown = |bytes: &[u8]| chronolog_wasi_proof_core::view::view(Field::Outcome, bytes).map(|v| v.canonical_string());
    assert_eq!(shown(&outcome(End::Exit, 0, 0)).unwrap(), r#"{"code":0,"end":"exit","signal":0}"#);
    assert_eq!(shown(&slice_outcome(SliceEnd::Ended(End::Exit), 0, 0)).unwrap(), r#"{"code":0,"end":"exit","signal":0,"slice":true}"#);
    assert_eq!(shown(&slice_outcome(SliceEnd::Suspended, 0, 0)).unwrap(), r#"{"code":0,"end":"suspended","signal":0,"slice":true}"#);
    for no in [[7, 0, 0, 0, 0, 0], [0x88, 0, 0, 0, 0, 0]] {
        assert_eq!(shown(&no), None);
    }
}

#[test]
fn an_environment_is_shown_as_it_was_stated() {
    use chronolog_run_statement::environment;
    let shown = |bytes: &[u8]| chronolog_wasi_proof_core::view::view(Field::Environment, bytes).map(|v| v.canonical_string());
    assert_eq!(shown(&environment(7, "ab", &[]).unwrap()).unwrap(), r#"{"id":"ab","timeMs":7,"variables":{}}"#);
    assert_eq!(shown(&environment(7, "ab", &[("PWD", "/mnt"), ("A", "b=c")]).unwrap()).unwrap(), r#"{"id":"ab","timeMs":7,"variables":{"A":"b=c","PWD":"/mnt"}}"#);
    // No id, and a variable without a value
    assert_eq!(shown(&7u64.to_le_bytes()), None);
    assert_eq!(shown(b"\x07\0\0\0\0\0\0\0ab\0PWD\0"), None);
}
