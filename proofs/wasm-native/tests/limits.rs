//! What the error of a proof comes to for every size that a verifier takes: no step gives a forger more than 2^-100, and what is larger is refused.

use chronolog_wasm_native::{
    drawn::TARGET,
    machine::chips,
    sizes::{CLASSES, Kind, Sizes, of_class},
    stated,
    system::Soundness,
};

fn with(sizes: &[Option<usize>]) -> Vec<(chronolog_wasm_native::chip::Chip, usize)> {
    let all = chips().into_iter().zip(sizes);
    all.filter_map(|(c, n)| Some((c, (*n)?))).collect()
}

#[test]
fn every_class_is_sound_and_what_is_beyond_is_refused() {
    println!("kind class shards | queries code bus | worst sum");
    for kind in [Kind::Known, Kind::Hidden, Kind::Translation] {
        for class in CLASSES {
            let mut most = 0;
            for shards in [1usize, 2, 4, 20, 64, 1 << 10, 1 << 16] {
                let s = Soundness::before(&with(&of_class(kind, class, shards)), shards, 1);
                if s.holds().is_ok() {
                    most = shards;
                    assert!(s.worst() <= TARGET + 1e-9);
                }
                if [1, 20].contains(&shards) {
                    println!(
                        "{kind:?} {class} {shards} | {:.1} {:.1} {:.1} | {:.1} {:.1}",
                        s.queries,
                        s.code,
                        s.bus,
                        s.worst(),
                        s.sum()
                    );
                }
            }
            println!("{kind:?} {class}: at most {most} of these shards");
            assert!(most >= 1, "a class without a proof");
        }
    }
    // What `stated` is asked for beyond: the largest tables, many shards, and the class above the last
    let program = stated::hidden();
    for (sizes, shards) in [
        (Sizes::Each(vec![Some(30); chips().len()]), 1),
        (Sizes::Class(*CLASSES.end()), 1 << 16),
        (Sizes::Class(*CLASSES.end() + 1), 1),
    ] {
        let proof = stated::Proof {
            run: [0; 32],
            program: Some([0; 32]),
            shards: stated::Shards {
                sizes,
                proofs: vec![vec![0; 64]; shards],
            },
        };
        let refused = stated::verify_hidden(&[0; 32], &proof).unwrap_err();
        println!("{refused}");
    }
}
