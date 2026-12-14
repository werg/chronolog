//! The prover's thread budget.
//!
//! A zk prove on a shared machine has been seen to take more than 10 times its usual CPU time,
//! with every worker at 100% for minutes. The cause is in p3-fri 0.8.0: `HidingFriPcs::get_quotient_ldes`
//! held its salt RNG's `spin::Mutex` across rayon-parallel DFTs while p3-batch-stark ran it for every
//! instance at once. The vendored copy (`vendor/p3-fri`) releases the lock first.
//!
//! Oversubscription still costs: rayon takes one worker per core whatever else the machine runs,
//! and idle workers spin between fine-grained jobs while the thread on the critical path waits for
//! a core.
//! [`run`] therefore proves on a dedicated pool sized to the cores that are free when it starts.
//! The size comes from `MLDSA_THREADS`, else `RAYON_NUM_THREADS`, else the core count minus the
//! other runnable threads (`/proc/loadavg`), and is at least 2.

/// The number of prover threads [`run`] uses now.
pub fn prover_threads() -> usize {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    for var in ["MLDSA_THREADS", "RAYON_NUM_THREADS"] {
        if let Some(n) = std::env::var(var).ok().and_then(|v| v.parse::<usize>().ok()).filter(|&n| n > 0) {
            return n;
        }
    }
    free_cores(cores, std::fs::read_to_string("/proc/loadavg").ok().as_deref())
}

/// `cores` less the runnable threads other than this one, from a `/proc/loadavg` line
/// ("0.50 0.40 0.30 3/812 12345", fourth field running/total), at least 2 and at most `cores`.
pub fn free_cores(cores: usize, loadavg: Option<&str>) -> usize {
    let running = loadavg
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|f| f.split('/').next())
        .and_then(|r| r.parse::<usize>().ok())
        .unwrap_or(1);
    cores.saturating_sub(running.saturating_sub(1)).clamp(2.min(cores), cores)
}

/// Runs `f` (a prove) on a pool of [`prover_threads`] workers.
#[cfg(feature = "parallel")]
pub fn run<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    match rayon::ThreadPoolBuilder::new().num_threads(prover_threads()).build() {
        Ok(pool) => pool.install(f),
        Err(_) => f(),
    }
}

/// Without the `parallel` feature everything runs on the calling thread.
#[cfg(not(feature = "parallel"))]
pub fn run<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    f()
}

#[cfg(test)]
mod tests {
    use super::free_cores;

    #[test]
    fn free_cores_subtracts_other_runnable_threads() {
        assert_eq!(free_cores(16, Some("0.1 0.1 0.1 1/900 7")), 16);
        assert_eq!(free_cores(16, Some("30.0 31.0 32.0 9/900 7")), 8);
        assert_eq!(free_cores(16, Some("40.0 40.0 40.0 40/900 7")), 2);
        assert_eq!(free_cores(1, Some("4.0 4.0 4.0 4/900 7")), 1);
        assert_eq!(free_cores(16, None), 16);
        assert_eq!(free_cores(16, Some("garbage")), 16);
    }
}
