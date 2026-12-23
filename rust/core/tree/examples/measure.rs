//! What the tree costs on this machine: `cargo run --release --features std --example measure [entries] [rounds]`. The same work as packages/state-tree/measure.

use chronolog_tree::*;
use std::time::Instant;

fn name(i: u64) -> Vec<u8> {
    [&[0x67][..], format!("k{i:06}").as_bytes()].concat()
}
fn number(n: u64) -> Vec<u8> {
    let mut out = vec![0x1a];
    out.extend((1_000_000 + n as u32).to_be_bytes());
    out
}
/// `{ n: number, to: "shop" }`
fn row(n: u64) -> Vec<u8> {
    [&[0xa2, 0x61, b'n'][..], &number(n), &[0x62, b't', b'o', 0x64, b's', b'h', b'o', b'p']].concat()
}

fn time<T>(what: &str, repeat: u32, mut run: impl FnMut() -> T) -> T {
    let start = Instant::now();
    for _ in 1..repeat {
        std::hint::black_box(run());
    }
    let last = run();
    println!("{what}\t{:.6}", start.elapsed().as_secs_f64() * 1000.0 / repeat as f64);
    last
}

fn main() {
    let arg = |i: usize, default: u64| std::env::args().nth(i).map_or(default, |a| a.parse().unwrap());
    let (entries, rounds) = (arg(1, 100_000), arg(2, 1));
    let state = [vec![0xa1, 0x64, b'r', b'o', b'w', b's', 0xba], (entries as u32).to_be_bytes().to_vec(), (0..entries).flat_map(|i| [name(i), row(i)].concat()).collect()].concat();
    let path = |i: u64| vec![layout::text("rows"), layout::text(&format!("k{i:06}")), layout::text("n")];
    for round in 0..rounds {
        let mut store = Store::new();
        let tree = time("build", 1, || store.build(&state, None).unwrap());
        if round == 0 {
            println!("nodes\t{}", store.nodes());
        }
        let mut witness = Vec::new();
        for (count, repeat) in [(1, 2000), (100, 50), (10_000, 1), (5000, 4)] {
            let paths: Vec<_> = (0..count).map(|i| path(i * 7919 % entries)).collect();
            let values: Vec<_> = (0..count).map(|i| number(i + 7)).collect();
            let edits: Vec<Edit> = paths.iter().zip(&values).map(|(path, v)| Edit { path, what: What::Value(v) }).collect();
            let next = time(&format!("change {count}"), repeat, || {
                let next = store.edit(tree, &edits, None).unwrap();
                store.release(next);
                next
            });
            if count == 5000 {
                store.start_recording();
                let next = store.edit(tree, &edits, None).unwrap();
                witness = store.recorded(tree, true).unwrap();
                let (root, after) = (store.digest(tree), store.digest(next));
                let limits = Limits { bytes: 1 << 24, nodes: 1 << 20 };
                if round == 0 {
                    println!("witness bytes\t{}", witness.len());
                }
                time("witness: open", 10, || Store::new().open_witness(&root, &witness, limits).unwrap());
                time("witness: open and change", 10, || {
                    let mut judge = Store::new();
                    let part = judge.open_witness(&root, &witness, limits).unwrap();
                    let end = judge.edit(part, &edits, None).unwrap();
                    assert_eq!(judge.digest(end), after);
                });
            }
            std::hint::black_box(next);
        }
        std::hint::black_box(witness);
        let root = store.digest(tree);
        let proof = store.prove(tree, &path(77), true).unwrap();
        if round == 0 {
            println!("proof bytes\t{}", proof.len());
        }
        let mut reader = Store::new();
        time("check a path", 2000, || {
            let part = reader.open_witness(&root, &proof, Limits { bytes: 1 << 20, nodes: 1 << 16 }).unwrap();
            assert!(matches!(reader.get(part, &path(77)).unwrap(), Answer::Value(..)));
            reader.release(part);
        });
        // A private state that has had many keys: every place in it was written with one of them, and the newest is tried first or last
        let some = 10_000.min(entries);
        let state = [vec![0xa1, 0x64, b'r', b'o', b'w', b's', 0xb9], (some as u16).to_be_bytes().to_vec(), (0..some).flat_map(|i| [name(i), row(i)].concat()).collect()].concat();
        for had in [1usize, 2, 10, 100] {
            let keys: Vec<Key> = (0..had).map(|k| Key::root(&[k as u8; 32])).collect();
            let mut store = Store::new();
            let mut tree = store.build(&state, Some(&keys[0])).unwrap();
            for k in 1..had {
                let paths: Vec<_> = (0..some).skip(k).step_by(had).map(|i| path(i)[..2].to_vec()).collect();
                let rows: Vec<_> = (0..some).skip(k).step_by(had).map(row).collect();
                let edits: Vec<Edit> = paths.iter().zip(&rows).map(|(path, v)| Edit { path, what: What::Value(v) }).collect();
                let next = store.edit(tree, &edits, Some(Keys::State(&StateKeys::new(&keys[..=k]).unwrap()))).unwrap();
                store.release(tree);
                tree = next;
            }
            let all = StateKeys::new(&keys).unwrap();
            for (count, repeat) in [(1, 500), (100, 20)] {
                let paths: Vec<_> = (0..count).map(|i| path(i * 7919 % some)).collect();
                let values: Vec<_> = (0..count).map(|i| number(i + 7)).collect();
                let edits: Vec<Edit> = paths.iter().zip(&values).map(|(path, v)| Edit { path, what: What::Value(v) }).collect();
                time(&format!("private, {had} keys: change {count}"), repeat, || {
                    let next = store.edit(tree, &edits, Some(Keys::State(&all))).unwrap();
                    store.release(next);
                });
            }
        }
        // The ledger's accounts: records in a list
        let account = |i: u64| { let mut r = [7u8; 64]; r[..8].copy_from_slice(&i.to_le_bytes()); r };
        let mut list = time("accounts: build 1000000", 1, || DenseList::new((0..1_000_000).map(|i| record(&account(i))).collect()));
        for (count, repeat) in [(1, 2000), (100, 100), (10_000, 5)] {
            time(&format!("accounts: change {count}"), repeat, || {
                let changes: Vec<_> = (0..count).map(|i| (i * 7919 % 1_000_000, record(&account(i + 9)))).collect();
                list.update_many(&changes).unwrap()
            });
        }
    }
}
