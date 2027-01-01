//! The module's ops, called natively (docs/HOMOMORPHIC.md §15.2): `cargo test --features module`.
#![cfg(feature = "module")]

use chronolog_he::ceremony::{day_root, ek_from_seed, key_seed, label_seed, window_lid};
use chronolog_he::circuit::{Inputs, Job, JobHeader, JobOutput, Source};
use chronolog_he::codec::*;
use chronolog_he::hash::h;
use chronolog_he::wasm::call;
use chronolog_he::HeError;

const K: [u8; 32] = [7; 32];

fn ask(op: u32, fields: Vec<(&str, Val)>) -> Result<Vec<u8>, HeError> {
    call(op, &encode(&map(fields)))
}
/// The whole answer as a byte string.
fn bytes(b: &[u8]) -> Vec<u8> {
    decode(b).unwrap().bytes().unwrap().into_owned()
}
fn field(b: &[u8], key: &str) -> Vec<u8> {
    Fields::of(decode(b).unwrap()).unwrap().take(key).unwrap().bytes().unwrap().into_owned()
}

#[test]
fn a_persons_key_counts() {
    let pair = ask(1, vec![("set", "B12".into()), ("t", 65536u32.into()), ("seed", (&K).into())]).unwrap();
    let (sk, pk) = (field(&pair, "sk"), field(&pair, "pk"));
    let m = |c: i32| {
        let mut coeffs = vec![0u8; 4 * 4096];
        coeffs[..4].copy_from_slice(&c.to_le_bytes());
        encode(&map(vec![("v", 1u8.into()), ("set", "B12".into()), ("t", 65536u32.into()), ("coeffs", coeffs.into())]))
    };
    let ct = |c, seed: [u8; 32]| ask(2, vec![("pk", pk.clone().into()), ("m", m(c).into()), ("seed", (&seed).into())]).unwrap();
    let sum = ask(4, vec![("a", ct(5, [1; 32]).into()), ("b", ct(-7, [2; 32]).into())]).unwrap();
    let scaled = ask(7, vec![("a", sum.into()), ("k", (-3i32).into())]).unwrap();
    let open = |allowed: u128| {
        ask(3, vec![("sk", sk.clone().into()), ("ct", scaled.clone().into()), ("allowed", allowed.to_be_bytes().to_vec().into())])
    };
    let out = open(u128::MAX).unwrap();
    let values = Fields::of(decode(&out).unwrap()).unwrap().take("values").unwrap().array().unwrap();
    assert_eq!(values[0].clone().int(), Ok(6));
    assert!(values[1..].iter().all(|v| *v == 0u8.into()));
    assert_eq!(open(0), Err(HeError::Bound));
}

#[test]
fn a_window_from_parts_to_opening() {
    let (eid, domain) = ([1; 32], [2; 32]);
    let lid = window_lid(&eid, &domain, 600_000, 9, 3);
    let seeds: Vec<[u8; 32]> = (0..4).map(|r| label_seed(&[r; 32], &lid)).collect();
    let derived = ask(15, vec![("kind", "label".into()), ("seed", (&[0u8; 32]).into()), ("lid", (&lid).into())]).unwrap();
    assert_eq!(bytes(&derived), seeds[0]);
    let derived = ask(15, vec![("kind", "key".into()), ("seed", (&[0u8; 32]).into()), ("kid", (&lid).into())]).unwrap();
    assert_eq!(bytes(&derived), key_seed(&[0; 32], &lid));
    let parts: Vec<Val> = seeds.iter().map(|s| {
        let part = ask(18, vec![("lid", (&lid).into()), ("seed", s.into())]).unwrap();
        bytes(&part).into()
    }).collect();
    let pk = ask(19, vec![("lid", (&lid).into()), ("parts", parts.into())]).unwrap();
    let b = field(&pk, "b");
    assert_eq!(field(&pk, "pkid"), h("lk-pk", &[&lid[..], &b].concat()));
    let sealed = ask(20, vec![("lid", (&lid).into()), ("b", b.into()), ("m", (&K).into())]).unwrap();
    let cts = vec![field(&sealed, "ct").into(), vec![1u8, 2].into()];
    let keys = ask(21, vec![("lid", (&lid).into()), ("seeds", Val::Array(seeds.iter().map(|s| s.into()).collect())), ("cts", Val::Array(cts))]).unwrap();
    assert_eq!(decode(&keys).unwrap(), Val::Array(vec![field(&sealed, "K").into(), Val::Null]));
}

#[test]
fn a_day_has_a_root_and_a_label_goes_on() {
    let leaves = ask(32, vec![
        ("eid", (&K).into()), ("domain", (&K).into()), ("day", 9u8.into()), ("windowMs", 43_200_000u32.into()),
        ("seeds", ranked(&[(0, K), (2, [1; 32]), (3, [2; 32])])),
    ]).unwrap();
    let leaves = bytes(&leaves);
    assert_eq!(leaves.len(), 6 * 32);
    let way = ask(33, vec![("leaves", leaves.clone().into()), ("at", 5u8.into())]).unwrap();
    let all: Vec<[u8; 32]> = leaves.as_chunks::<32>().0.to_vec();
    assert_eq!(field(&way, "root"), day_root(&all));
    assert!(ask(33, vec![("leaves", leaves.into()), ("at", 6u8.into())]).is_err());

    let parts: Vec<Val> = vec![bytes(&ask(18, vec![("lid", (&K).into()), ("seed", (&K).into())]).unwrap()).into()];
    let next = ask(19, vec![("lid", (&K).into()), ("parts", Val::Array(parts))]).unwrap();
    let sealed = ask(35, vec![("seed", (&[1u8; 32]).into()), ("lid", (&[2u8; 32]).into()), ("next", (&K).into()), ("b", field(&next, "b").into())]).unwrap();
    let open = ask(36, vec![("lid", (&K).into()), ("seeds", Val::Array(vec![(&K).into()])), ("sealed", Val::Array(vec![bytes(&sealed).into(), vec![0u8].into()]))]).unwrap();
    assert_eq!(decode(&open).unwrap(), Val::Array(vec![(&label_seed(&[1; 32], &[2; 32])).into(), Val::Null]));
    // No window's key without the proofs
    assert_eq!(ask(34, vec![
        ("n", 4u8.into()), ("f", 1u8.into()), ("eid", (&K).into()), ("domain", (&K).into()), ("day", 9u8.into()), ("window", 0u8.into()),
        ("windowMs", 43_200_000u32.into()), ("parts", Val::Array(vec![])),
    ]), Err(HeError::Committee));
}

/// Rows that anybody may have written are no error of the call.
#[test]
fn a_row_that_is_no_contribution_is_left_out() {
    let shape = || map(vec![("set", "B12".into()), ("t", 65536u32.into()), ("s", 4u8.into()), ("kappa", 44u8.into())]);
    let parts: Vec<Val> = (0..4u8).map(|r| {
        bytes(&ask(16, vec![("shape", shape()), ("kid", (&K).into()), ("seed", (&[r; 32]).into())]).unwrap()).into()
    }).collect();
    let pk = ask(17, vec![("shape", shape()), ("kid", (&K).into()), ("parts", parts.into())]).unwrap();
    let job = Job {
        kid: K,
        inputs: Inputs::Prefix { prefix: vec![0x80], begins: None },
        circuit: vec![],
        outputs: vec![JobOutput { of: Source::Each, j: vec![0] }],
    };
    let eval = |rows: Vec<Val<'static>>| {
        let inputs = rows.into_iter().map(|row| map(vec![("row", row), ("content", vec![0u8; 0].into()), ("proved", Val::Null)])).collect();
        ask(28, vec![("ref", (&K).into()), ("job", job.encode().into()), ("shape", shape()), ("pk", pk.clone().into()), ("inputs", Val::Array(inputs))])
    };
    let out = eval(vec![Val::Null, vec![0xffu8].into()]).unwrap();
    let header = JobHeader::decode(&field(&out, "header")).unwrap();
    assert_eq!((header.inputs, header.included, header.outputs.len()), (2, 0, 2));
    assert_eq!(header.inputs_digest, h("inputs", &[0; 64]));
    assert!(eval(vec![1u8.into()]).is_err());
    assert_eq!(eval(vec![]), Err(HeError::Job));
}

#[test]
fn what_makes_no_sense_is_refused_and_never_panics() {
    let ek = ek_from_seed(&[1; 64]);
    let seal = |ek: Vec<u8>, seeds: Vec<Val>| {
        ask(12, vec![("eid", (&K).into()), ("from", 0u8.into()), ("to", 1u8.into()), ("ek", ek.into()), ("coins", (&K).into()), ("seeds", Val::Array(seeds))])
    };
    assert!(seal(ek.to_vec(), vec![(&K).into()]).is_ok());
    assert_eq!(seal(ek.to_vec(), vec![]), Err(HeError::Box));
    assert_eq!(seal(vec![0xff; 1184], vec![(&K).into()]), Err(HeError::Box));
    assert!(ask(15, vec![("kind", "win-top".into()), ("seed", (&K).into()), ("lid", (&K).into())]).is_err());
    let day = |window_ms: u32| {
        ask(32, vec![("eid", (&K).into()), ("domain", (&K).into()), ("day", 9u8.into()), ("windowMs", window_ms.into()), ("seeds", ranked(&[(0, K)]))])
    };
    assert!(day(0).is_err() && day(7).is_err() && day(1).is_err());
    for op in 0..40 {
        for input in [&[][..], &[0xa0], &[0x80], &[0xff; 50]] {
            assert!(call(op, input).is_err());
        }
    }
    // A field that nobody asked for
    assert!(ask(31, vec![("tag", "eid".into()), ("x", vec![1u8].into())]).is_ok());
    assert!(ask(31, vec![("tag", "eid".into()), ("x", vec![1u8].into()), ("y", Val::Null)]).is_err());
}

/// Matching through the module (§10.4): shape, query, answers, opening, and the answerer's row.
#[test]
fn matching_through_the_module() {
    use chronolog_he::matching::{MatchShape, MatchTally};
    let shape = MatchShape { t: 1 << 16, d: 4, blocks: 2, most: 7, query_most: 7 }.encode();
    let bounds = ask(37, vec![("shape", shape.clone().into())]).unwrap();
    assert_eq!(field(&bounds, "room").len(), 16);
    let pair = ask(1, vec![("set", "B12".into()), ("t", 65536u32.into()), ("seed", (&K).into())]).unwrap();
    let (sk, pk) = (field(&pair, "sk"), field(&pair, "pk"));
    let ints = |v: &[i32]| Val::Array(v.iter().map(|x| (*x).into()).collect());
    let query = ask(38, vec![("shape", shape.clone().into()), ("pk", pk.into()), ("q", ints(&[1, -2, 3, 7])), ("seed", (&[3u8; 32]).into())]).unwrap();
    let answers = ask(39, vec![
        ("shape", shape.clone().into()), ("query", query.clone().into()), ("items", ints(&[1, 1, 1, 1, 2, 0, -1, 7])),
        ("asked", Val::Array(vec![0u8.into(), 1u8.into()])), ("coins", (&[4u8; 32]).into()),
    ]).unwrap();
    let answers = decode(&answers).unwrap().array().unwrap();
    let open = |asked: Vec<Val<'static>>| ask(40, vec![
        ("shape", shape.clone().into()), ("sk", sk.clone().into()), ("answers", Val::Array(answers.clone())), ("asked", Val::Array(asked)),
    ]);
    let said = open(vec![0u8.into(), 1u8.into()]).unwrap();
    let opened = decode(&said).unwrap().array().unwrap();
    let scores: Vec<i64> = opened.into_iter().map(|o| Fields::of(o).unwrap().take("score").unwrap().int().unwrap()).collect();
    assert_eq!(scores, [9, 2 - 3 + 49]);
    assert_eq!(open(vec![1u8.into(), 0u8.into()]), Err(HeError::Job));
    // More than the cap
    let row = ask(41, vec![("tally", Val::Null), ("period", 3u8.into()), ("cap", 2u8.into()), ("count", 2u8.into())]).unwrap();
    assert_eq!(MatchTally::decode(&row).unwrap(), MatchTally { period: 3, used: 2 });
    assert_eq!(ask(41, vec![("tally", row.into()), ("period", 3u8.into()), ("cap", 2u8.into()), ("count", 1u8.into())]), Err(HeError::Budget));
    // A shape that is refused
    let mut bad = shape.clone();
    let last = bad.len() - 1;
    bad[last] = 0;
    assert!(ask(37, vec![("shape", bad.into())]).is_err());
}
