# Complete coverage and runtime qualification

The required **verify** status combines four serial coverage assignments, the build and public-package checks, and all three full uninstrumented suites: fast-js, portable Ubuntu, and portable macOS. A successful coverage merge alone cannot qualify responsiveness. A missing, failed, cancelled, or skipped prerequisite fails verify.

## Scheduling and aggregation

Vitest discovers the current test-file inventory. The shared planner assigns every discovered file exactly once across four runners using deterministic longest-processing-time scheduling. Each runner executes its assignment serially. Historical costs only choose assignments; they never change a test deadline, sample size, assertion, or coverage threshold. A newly discovered file gets a positive fallback cost and is included automatically.

The committed cost inventory records the complete successful 5aaf coverage run and both partial 402 runs, with log digests. The initial 402 run showed a median 2.084-fold increase across comparable files; that factor conservatively scales the complete baseline where newer observations are unavailable. The 264-file inventory at introduction balances to approximately 20.87 estimated minutes per runner. These are scheduling estimates, not measured durations for the new pipeline. The per-job limit remains 60 minutes.

Each child runs native Vitest blob and JSON reporters. Only partial shards use zero coverage thresholds: an individual subset cannot represent the repository's full coverage. Each receipt binds the clean tracked commit/tree, checkout root, lockfile, configuration and planner digests, complete discovered inventory, exact assignment, runtime/tool versions, workflow run and attempt, actual child exit/signal, and report hashes.

The aggregator rejects missing, extra or duplicate shards, wrong identities, omitted/new files, failed or unfinished tests/suites, unexpected skips, empty coverage, unhandled blob errors, report disagreement, tampering, or a nonzero process exit even if the JSON reporter claims success. It reads the native Flatted format with Vitest's own dependency and copies only validated original blob bytes into an empty merge directory. Native Vitest then merges the maps and enforces the original repository thresholds:

| Metric | Required percentage |
| --- | ---: |
| Statements | 70 |
| Branches | 70 |
| Functions | 75 |
| Lines | 70 |

The original coverage exclusions are unchanged. The native two-blob integration regression checks both directions: individually successful shards whose combined real coverage is below these thresholds must fail; the same complete fixture with the missing function covered must pass. It also checks that a caller's environment flag cannot opt out of ordinary timing qualification.

The eight currently unsupported qualified device-registry proof-observation cases have an exact file/full-name skip allowlist. Their unsupported-profile rejection test still runs. This skip accounting is separate from the instrumentation-sensitive timing classification below. Every other skipped, pending, todo, or incomplete case fails coverage qualification, including the independent OpenSSL differential test on the pinned Node version.

Artifacts must all come from the same workflow attempt. Retrying only one coverage job after other shards succeeded does not permit mixing old artifacts into a new attempt: rerun the complete workflow to obtain a coherent set. The native format is pinned to Vitest and coverage-v8 3.2.7; an upgrade requires requalifying the blob/report contract.

## Instrumented harness profile

V8 precise coverage records call counts and changes JavaScript execution costs. On source 402, the original single coverage job hit its 60-minute deadline twice. The first attempt recorded five timing-related failures; the unchanged-source retry passed three of those cases but repeated two and reached two later harness deadlines. All three full uninstrumented suites passed on that same source.

The affected workloads were retained. Finite allowances apply only to the named harness deadlines when Vitest's **resolved configuration** actually enables the V8 provider. Global setup provides that classification to the tests; a generic environment flag cannot select it. Ordinary execution retains the original deadlines.

| Named case or hook | Ordinary limit | V8 coverage limit | Evidence used |
| --- | ---: | ---: | --- |
| HTTP multipage catch-up | 30 s | 60 s | Completed in 25.662 s on retry; first attempt was censored at 30 s. |
| Fact-pack history listing/migration | 30 s | 60 s | Completed in 22.977 s; first attempt was censored at 30 s. |
| Warm-open history listing | 30 s | 90 s | Same-source instrumented probe completed its unchanged read-count assertions in 54.940 s. |
| 500-member PQ removal/admission | 600 s | 900 s | Completed in 560.605 s; the first attempt was censored at 600 s. |
| 2,100-op paged checkpoint coverage | 180 s | 420 s | Instrumented body completed in 267.224 s. A brief duplicate-process overlap makes this a conservative completion observation, not an uncontended benchmark. |
| Long-lived 3,000-write snapshot export | 600 s | 900 s | Hosted body completed in 491.314 s; multiplying by the observed adverse-run ratio of about 1.365 projects roughly 671 s. The projected number is not a measured run. |
| Snapshot-coverage cleanup | 10 s | 30 s | Measured close/cleanup took 12.733 s. |
| Snapshot-export cleanup | 10 s | 30 s | Measured cleanup took 14.395 s, almost entirely one importer close. |

The separate 1,500-write late-op/GC/import/replay body completed in 375.101 s and retains its 600-second limit. Operation counts, sample sizes, read/size bounds, convergence checks, state equality, and cleanup operations remain unchanged everywhere.

The rich reducer-worker scenario also runs completely under coverage. Its query/write/network progress and state assertions remain in place. Only the observed profiler-sensitive **maxGap < 200 ms** assertion is qualified by the mandatory uninstrumented full-suite jobs; its numeric limit is unchanged. Coverage receipts explicitly state that coverage does not qualify this timing assertion. No entire functional scenario is newly skipped.

Evidence: [successful prior coverage](https://github.com/werg/chronolog/actions/runs/47090207426/job/144196835636), [first 402 attempt](https://github.com/werg/chronolog/actions/runs/47116766066/job/144289721579), and [unchanged-source retry](https://github.com/werg/chronolog/actions/runs/47116766066/job/144332924587). The exact finite profile is in tools/coverage-profile.json; scheduling data are in tools/coverage-costs.json.
