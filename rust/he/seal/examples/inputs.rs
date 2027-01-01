//! `inputs <dir>`: the runs that tools/measure-he-seal.ts proves. Of each, `<name>.in` is what `he-seal` reads, `<name>.out` what it has to say and `<name>.ct` the
//! ciphertext; `<set>.request` is the `KeyRequest` of its key and `<set>.pk` the key, of a committee of 7.
//!
//! All secrets here are made from names, so that the same runs can be proved again. **None of it is for use.**

use chronolog_he::bgv::{bgv_part, bgv_public, Plaintext, T16};
use chronolog_he::ceremony::key_seed;
use chronolog_he::codec::{Record, Scope};
use chronolog_he::committee::Committee;
use chronolog_he::hash::h;
use chronolog_he::params::Set;
use chronolog_he::pred::Predicate;
use chronolog_he::records::{KeyRequest, SealInput};
use chronolog_he::seal::{context, seal_statement};
use std::path::Path;

/// `d` in limbs of `bits` bits, the lowest first.
fn limbs(d: u32, limbs: u32, bits: u32) -> impl Iterator<Item = i32> {
    (0..limbs).map(move |i| ((d >> (i * bits)) & ((1 << bits) - 1)) as i32)
}

/// A predicate, and values that meet it.
type Case = (Predicate, Vec<i32>);

fn main() {
    let dir = std::env::args().nth(1).expect("inputs <dir>");
    let put = |name: String, bytes: &[u8]| std::fs::write(Path::new(&dir).join(name), bytes).expect("a folder that can be written to");
    std::fs::create_dir_all(&dir).expect("a folder");

    let vote = (Predicate::Choose { k: 8, w: 3, least: 0, most: 1 }, vec![0, 0, 3]);
    // The bid of §13.4: 255 levels of 3 limbs of 8 bits
    let bid: Case = (
        Predicate::Monotone { levels: 255, limbs: 3, bits: 8, most: 1_000_000, first: 100, step: 1, scale: 1, budget: 400_000_000 },
        (0..255).flat_map(|p| limbs(1_000_000 - 1_000 * p, 3, 8)).collect(),
    );
    let all = |n: u16| -> Case {
        (Predicate::Range { lo: -128, hi: 127, count: n }, (0..n as i32).map(|i| ((i * 37) & 255) - 128).collect())
    };
    let cases: [(&str, Set, Case); 4] =
        [("b12-vote", Set::B12, vote), ("b12-bid", Set::B12, bid), ("b12-range", Set::B12, all(4096)), ("b13-range", Set::B13, all(1024))];

    let committee = Committee::new(7, 2).unwrap();
    for set in [Set::B12, Set::B13] {
        let scope = Scope { domain: [1; 32], topic: "measure".into(), program: [2; 32] };
        let request = KeyRequest { eid: [3; 32], set, scope, nonce: [4; 32], dmax: 16, jobs: 1, life: 86_400_000, min_contributions: 1 };
        let (kid, shape) = (request.kid(), request.shape(committee.subsets()).unwrap());
        let parts: Vec<_> = (0..committee.subsets())
            .map(|rank| bgv_part(&shape, &kid, &key_seed(&h("measured seed", &rank.to_le_bytes()), &kid)).unwrap())
            .collect();
        let pk = bgv_public(&shape, &kid, &parts).unwrap();
        put(format!("{}.request", set.name()), &request.encode());
        put(format!("{}.pk", set.name()), &pk.encode());
        for (name, _, (pred, m)) in cases.iter().filter(|c| c.1 == set) {
            let input = SealInput {
                pk: pk.encode(),
                m: Plaintext::new(set, T16, m).unwrap().encode(),
                seed: h("measured coins", name.as_bytes()),
                pred: pred.encode(),
                ctx: context(&[5; 32], &[6; 32], &h("measured contributor", name.as_bytes())),
            }
            .encode();
            let (said, ct) = seal_statement(&input).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            put(format!("{name}.in"), &input);
            put(format!("{name}.out"), &said);
            put(format!("{name}.ct"), &ct.encode());
            println!("{name}");
        }
    }
}
