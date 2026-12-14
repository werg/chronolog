//! The pinned verifying keys match freshly derived setups (a sample: every accepted parameter
//! set at batch sizes 1 and 2) and cover every size up to MAX_N.
use chronolog_mldsa_air::prover::{Params, Setup};
use chronolog_mldsa_air::vk::{commitment, MAX_N};

#[test]
fn pinned_keys_match_fresh_setups() {
    for p in Params::ALL {
        for n in 1..=MAX_N {
            assert!(commitment(p.id, n).is_some(), "{} n={n} not pinned", p.name);
        }
        for n in [1, 2] {
            assert_eq!(commitment(p.id, n).unwrap(), Setup::verifier(n, *p).commitment_bytes(), "{} n={n}", p.name);
        }
    }
}
