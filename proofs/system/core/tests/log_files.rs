//! The log as files: `/src`, `/db`, `/www` and `/sys` show what the log answered and the content that its answers name, and nothing else.
use chronolog_wasi_proof_core::content::CasNode;
use chronolog_wasi_proof_core::json::Json;
use chronolog_wasi_proof_core::{reference, statement::Invocation};

mod common;
use common::{case, node, without};

const CASES: [&str; 7] = ["log-source", "log-source-branches", "log-site", "log-database", "log-topics", "log-in-the-root", "log-database-none"];

/// The run's name and what it printed.
fn run(name: &str, change: impl FnOnce(&mut Invocation)) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (mut inv, module) = case(name);
    change(&mut inv);
    let (inv, module) = Invocation::decode(&inv.encode(&module)).ok_or("no request")?;
    reference::run(inv, &module).map(|f| (f.journal, f.result.stdout.bytes))
}

#[test]
fn content_is_what_its_hash_says() {
    for name in CASES {
        let hashes: Vec<_> = case(name).0.drive.nodes.iter().map(|(hash, _)| *hash).collect();
        for hash in hashes {
            let forged = |change: fn(&mut CasNode)| {
                run(name, |inv| {
                    let mut other = node(inv, &hash);
                    change(&mut other);
                    inv.drive.nodes.insert(hash, other);
                })
                .expect_err(name)
            };
            assert!(forged(|n| n.bytes.push(b' ')).contains("WITNESS_FORGED"));
            assert!(forged(|n| n.links.push([7; 32])).contains("WITNESS_FORGED"));
            assert!(run(name, |inv| without(inv, &hash)).expect_err(name).contains("WITNESS_MISSING"));
        }
    }
}

#[test]
fn answers_are_all_there_and_in_the_name() {
    for name in CASES {
        let honest = run(name, |_| {}).unwrap();
        for n in 0..case(name).0.answers.len() {
            assert!(run(name, |inv| { inv.answers.remove(n); }).expect_err(name).contains("WITNESS_MISSING"));
            // Another answer is a run of another name, if it is a run
            for other in [Json::Object(vec![("error".into(), Json::Str("not_found".into()))]), Json::Object(vec![("value".into(), Json::Null)])] {
                let was = case(name).0.answers[n].1.canonical_string();
                if other.canonical_string() == was {
                    continue;
                }
                if let Ok(run) = run(name, |inv| inv.answers[n].1 = other) {
                    assert_ne!(run.0, honest.0, "{name}: answer {n}");
                }
            }
        }
    }
}

/// Who may not ask the log finds none of these folders, and the statement says which run it was.
#[test]
fn only_who_may_ask_sees_them() {
    let honest = run("log-topics", |_| {}).unwrap();
    let other = run("log-topics", |inv| inv.queries_log = false).unwrap();
    assert!(other.1.is_empty());
    assert_ne!(other.0, honest.0);
}

/// The runtime takes the fuel for a source directory while it reads it, the core after the call: where it ends in between there is no proof.
#[test]
fn the_end_of_the_fuel_in_a_source_directory_is_no_proof() {
    let (whole, module) = case("log-source");
    let with = |fuel: u64, left_out: Option<&[u8; 32]>| {
        let (mut inv, _) = case("log-source");
        inv.args = ["tool", "ls", "/src/src"].map(String::from).to_vec();
        inv.max_fuel = fuel;
        if let Some(hash) = left_out {
            without(&mut inv, hash);
        }
        reference::run(Invocation::decode(&inv.encode(&module)).unwrap().0, &module)
    };
    let used = with(whole.max_fuel, None).unwrap().result.fuel_used;
    let mut ends = 0;
    for (hash, _) in whole.drive.nodes.iter() {
        let asks = |fuel: u64| with(fuel, Some(hash)).is_err_and(|why| why.contains("WITNESS_MISSING"));
        if !asks(used) {
            continue;
        }
        // The least fuel with which the run comes to this node
        let (mut before, mut there) = (0, used);
        while there - before > 1 {
            let mid = (before + there) / 2;
            if asks(mid) { there = mid } else { before = mid }
        }
        for fuel in there.saturating_sub(4)..there + 4 {
            match with(fuel, None) {
                Ok(run) => assert!(run.output().contains("fuel_exhausted"), "{fuel}"),
                Err(why) => {
                    assert!(why.contains("the end of the fuel while /src is read"), "{why}");
                    ends += 1;
                }
            }
        }
    }
    assert!(ends > 0, "of {used}");
}
