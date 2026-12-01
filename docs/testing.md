# Testing

What runs, what each layer proves, and what this project deliberately does not
run on every pull request.

## Layers

| Layer | Command | Notes |
|---|---|---|
| Unit + integration | `cargo nextest run --all-features` | ~840 tests (2026-12-01). A few proving tests take ~40 s each |
| Doc tests | `cargo test --doc --all-features` | `cargo nextest` does not run these, hence the separate step |
| Live network | `ALEO_REST_URL=… cargo test -- --ignored` | 19 `#[ignore]` tests. Without the env var they print `skipping` and return `ok`, so the nightly `slow-tests.yml` job owns them |
| Coverage | `cargo llvm-cov --all-features --fail-under-lines 87` | Line coverage only |

## What line coverage does not prove

Line coverage proves a line executed. It does not prove the assertion after it
would catch a wrong answer. This crate has been bitten by exactly that gap: REST
response shapes drifted while the mocks stayed green, more than once. The 87 %
floor exists to catch untested paths, not to certify that the tests are sharp.

## Mutation testing (manual, not in CI)

`just mutants <path>` runs [cargo-mutants] against one file or module. It is a
microscope for "are these tests actually checking anything", not a gate.

Measured on 2026-11-29 against this repository:

- `cargo mutants --list` finds **2197 mutants** across `src/`
- The default mode copies the tree to a temporary directory, so every mutant
  rebuilds the whole snarkVM dependency graph. Ten minutes in, not one mutant had
  finished. Unusable here.
- `--in-place` reuses `target/` instead. A 40-mutant batch over five small
  modules took **18 minutes**: 12 caught, 28 unviable, **0 missed**, 0 timeout.
- Extrapolating the full tree: about **16 hours**. That is why there is no CI
  job for this.

What that run showed:

- **0 missed** — no compilable mutant escaped the suite. The tests are not the
  "assert it did not error" kind the tool is designed to expose.
- **28 of 40 unviable** — most mutations do not compile. That is the type system
  doing the filtering before any test runs, and it is the cheapest defence the
  project has.

The `-- --lib` suffix restricts the run to unit tests. Without it the integration
suite dominates the wall time: `tests/execution_no_prove.rs` alone contains a
test that takes about 42 s.

Reach for this when you have just written tests for a module and want to know
whether they bite, or before releasing a change to a core module. Do not add it
to `just gate`: the runtime makes it a per-release tool, not a per-commit one.

## Assertion mix

A crude but useful signal, counted on 2026-11-29:

| Form | Count |
|---|---:|
| `assert_eq!` | 1129 |
| `assert_ne!` | 61 |
| `assert!(…)` | 870 |
| `is_ok()` / `is_err()` only | 183 (13.9 % of assertions) |

A suite that mostly asserts on values is harder to satisfy with a wrong
implementation than one that mostly asserts "it returned Ok".

[cargo-mutants]: https://mutants.rs/
