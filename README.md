# Aleo Rust SDK

[![Crates.io](https://img.shields.io/crates/v/aleo-rust-sdk?color=orange)](https://crates.io/crates/aleo-rust-sdk)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue)](LICENSE)
[![CI](https://github.com/qiaopengjun5162/aleo-rust-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/qiaopengjun5162/aleo-rust-sdk/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs.rs-aleo--rust--sdk-blue)](https://docs.rs/aleo-rust-sdk/latest/aleo_rust_sdk/)
[![Rust](https://img.shields.io/badge/rustc-1.96+-orange?logo=rust)](https://www.rust-lang.org/)

[English](README.md) | [中文](README.zh-CN.md)

**The Rust SDK for [Aleo](https://aleo.org)** — accounts, private transfers, and zero-knowledge proofs, with no Node.js in the loop.

> **Why this SDK?** The official [ProvableHQ/aleo-rust](https://github.com/ProvableHQ/aleo-rust) has been **archived** and is no longer maintained. This SDK declares snarkVM 4.12.0 and targets the current Aleo testnet endpoints.

> **Upgrading from 0.11?** Three API signatures changed in 0.12 (five staking
> planners, record scanners, and `CreditsFunction`). See
> [`docs/upgrading-0.12.md`](docs/upgrading-0.12.md) for the exact edits.

---

## Table of Contents

- [One crate](#one-crate)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Error handling](#error-handling)
- [Module Map](#module-map)
- [Features](#features)
- [Architecture](#architecture)
- [Coming from `@provablehq/sdk`](#coming-from-provablehqsdk)
- [Examples](#examples)
- [Roadmap](#roadmap)
- [CLI Tools](#cli-tools)
- [Related Projects](#related-projects)
- [Development](#development)
- [Pre-commit Quality Gates](#pre-commit-quality-gates)
- [Contributing](#contributing)
- [License](#license)

## One crate

Everything on this page ships as **one crate, `aleo-rust-sdk`**: no companion
crate to add, nothing to enable, no Node.js sidecar to run. The command-line
tool [`aleo-cli`](https://github.com/qiaopengjun5162/aleo-cli) is a separate
crate that consumes this one.

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
aleo-rust-sdk = "0.12"
tokio = { version = "1", features = ["full"] }
anyhow = "1"
```

That is the whole dependency list. `anyhow` is here because every fallible API
returns `anyhow::Result` and the snippets use `?` in `main`; see
[Error handling](#error-handling). The snippets below also use snarkVM types
(`Value`, `ProgramID`, `TestnetV0`, `ViewKey`) — import them through
`aleo_rust_sdk::snarkvm`, **not** through a second `snarkvm` entry of your own.
The crate re-exports the exact snarkVM it was built against, so there is only
one copy in the build and the types always match; a hand-added `snarkvm` at a
different version gives you two incompatible `Value` types and an error message
naming neither.

**Requirements:**
- Rust **1.96+** (snarkVM 4.12.0's MSRV)
- snarkVM **4.12.0 or newer in 4.x** — the dependency is a Cargo caret requirement, so a fresh project may resolve a newer 4.x; the nightly `fresh-resolve` job tests that path
- For proving: ~16 GB RAM recommended

> ⚠️ **Testnet only.** Proving, record decryption and verification are typed to
> `TestnetV0`. `AleoNetworkOptions::new("mainnet")` derives mainnet service URLs,
> but that does **not** make this crate a mainnet client. Do not use it to hold
> or move mainnet funds. See [Roadmap](#roadmap).

## Quick Start

### Query testnet (no account needed)

```rust,no_run
use aleo_rust_sdk::AleoClient;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let client = AleoClient::new("https://api.explorer.provable.com/v2/testnet")?;

    let height = client.get_block_height().await?;
    let root = client.get_state_root().await?;
    println!("Block height: {height}");
    println!("State root:   {root}");

    Ok(())
}
```

### Generate an account and fetch balance

```rust,no_run
use aleo_rust_sdk::snarkvm::prelude::TestRng;
use aleo_rust_sdk::{AleoClient, AleoAccount};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut rng = TestRng::default();
    let mut client = AleoClient::new("https://api.explorer.provable.com/v2/testnet")?;

    // Create a random account
    let account = AleoAccount::new_random(&mut rng)?;
    println!("Address: {}", account.address_str());

    // Set the account on the client
    client.set_account_from_private_key_str(&account.private_key_str())?;

    // Query testnet
    let height = client.get_block_height().await?;
    println!("Block height: {height}");

    // Fetch balance (None if account has no credits)
    let balance = client.get_balance().await?;
    match balance {
        Some(b) => println!("Balance: {b} microcredits"),
        None => println!("No credits found (new account)"),
    }

    Ok(())
}
```

### Public transfer (simple string inputs)

```rust,no_run
use aleo_rust_sdk::AleoClient;
use aleo_rust_sdk::snarkvm::console::program::ProgramID;
use std::str::FromStr;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut client = AleoClient::new("https://api.explorer.provable.com/v2/testnet")?;
    client.set_account_from_private_key_str("APrivateKey1...")?;

    let tx_id = client.execute_and_broadcast(
        &client.require_account()?.private_key,
        &ProgramID::from_str("credits.aleo")?,
        "transfer_public",
        vec!["aleo1recipient...", "1000000u64"],
        0,       // priority fee
    ).await?;

    println!("Transaction: {tx_id}");
    println!("🔗 https://testnet.aleo.info/tx/{tx_id}");
    Ok(())
}
```

### Private transfer (with record decryption)

For private transfers, you must provide **decrypted record values** rather than raw `&str` arguments. Use `execute_and_broadcast_with_values` (v0.5.0+) to pass pre-parsed `Vec<Value>`:

```rust,no_run
use aleo_rust_sdk::AleoClient;
use aleo_rust_sdk::record_ciphertext::RecordCiphertext;
use aleo_rust_sdk::snarkvm::{
    console::program::{ProgramID, Value},
    prelude::{FromStr, TestnetV0, ViewKey},
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut client = AleoClient::new("https://api.explorer.provable.com/v2/testnet")?;
    client.set_account_from_private_key_str("APrivateKey1...")?;

    // Load records (from file, scan, or cached)
    let ciphertext = RecordCiphertext::<TestnetV0>::from_string("record1qyq...")?;
    let view_key = ViewKey::<TestnetV0>::from_str("AViewKey1...")?;

    // Decrypt the record
    let record = ciphertext.decrypt(&view_key)?;

    // Build the input values
    // credits.aleo transfer_private(record, address, u64) -> (record)
    let values = vec![
        Value::Record(record),
        Value::from_str("aleo1recipient...")?,
        Value::from_str("1000000u64")?,
    ];

    let tx_id = client.execute_and_broadcast_with_values(
        &client.require_account()?.private_key,
        &ProgramID::from_str("credits.aleo")?,
        "transfer_private",
        values,
        0,       // priority fee
    ).await?;

    println!("Private transfer: {tx_id}");
    Ok(())
}
```

> These snippets are compiled on every CI run — not mirrored, compiled. The crate
> pulls this file in with `#[cfg(doctest)] #[doc = include_str!("../README.md")]`
> (see `ReadmeDoctests` in `src/lib.rs`), so `cargo test --doc` builds every
> ```` ```rust ```` block right here. `no_run` on each block means CI checks that it
> compiles, not that the network answers; behaviour lives in
> `tests/live_contract.rs`, which is `#[ignore]`d because it spends fees.

The CLI tool handles this automatically — see the `aleo-cli transfer --mode private` command below.

## Error handling

Every fallible public function returns `anyhow::Result<T>`. That keeps the
source chain intact and makes CLI-style code (`main() -> anyhow::Result<()>`)
short, but it also means **there is no error enum to match on**. Decide your
policy at your own boundary:

```rust,no_run
use aleo_rust_sdk::AleoClient;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let client = AleoClient::new("https://api.explorer.provable.com/v2/testnet")?;

    match client.get_block_height().await {
        Ok(height) => println!("{height}"),
        Err(err) => eprintln!("chain query failed: {err:#}"),
    }
    Ok(())
}
```

What this implies in practice:

- **Do not match on error strings** to drive control flow. Message wording is
  not a stable API — confirmation-polling diagnostics changed within 0.12.x
  when the failure distinction was added.
- **Network errors are not typed.** A transaction that is still pending (404),
  an unreachable endpoint, and a response whose body cannot be read all arrive
  as `Err`. Confirmation polling separates "endpoint could not be reached"
  from "body could not be read" in its message; if your logic must branch on
  that, convert once into your own error type at the call site.
- **`Ok(None)` is not an error.** `get_balance()` returns `Ok(None)` when the
  account has no `credits.aleo/account` entry. Reserve `Err` for real failures.
  `None` comes from exactly two responses — `404`, and `200` with a bare
  `null` — and nothing else. A `403` (missing key at the edge, a WAF), a `429`
  (rate limiting) or a `5xx` is a **failed read** and surfaces as `Err`, so a
  rejected request can never be mistaken for an empty mapping. That distinction
  is a contract you can build on: if you get `None`, the chain really had no
  entry.
- **Panics are for violated invariants.** Fallible public functions that can
  panic document it under `# Panics` in rustdoc.

If your application needs structured errors, convert at the boundary once
rather than inspecting strings throughout:

```rust,no_run
use aleo_rust_sdk::AleoClient;
use std::fmt;

#[derive(Debug)]
struct AppError(String);

// `?` needs this: `anyhow::Error: From<E>` requires `E: std::error::Error`.
impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AppError {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let client = AleoClient::new("https://api.explorer.provable.com/v2/testnet")?;

    // Convert once, here. Below this line you match on `AppError`, not strings.
    let height = client
        .get_block_height()
        .await
        .map_err(|err| AppError(format!("{err:#}")))?;
    println!("{height}");
    Ok(())
}
```

## Module Map

| Group | Modules | What it covers |
|-------|---------|----------------|
| **Keys & accounts** | `account`, `address`, `private_key`, `view_key`, `compute_key`, `graph_key`, `signature`, `keypair`, `ciphertext`, `private_key_ciphertext`, `keys` | The key chain, JS-compatible `ciphertext1…` encrypted keys, value signing, per-record view keys |
| **Records** | `record`, `record_plaintext`, `record_ciphertext`, `encryption` | Discovery, decryption, ownership, commitments and serial numbers, coin selection |
| **Programs** | `program`, `program_parity`, `metadata` | Loading and parsing, JS `Program` introspection, the static parameter-URL catalogue |
| **Transactions** | `transaction`, `transition`, `authorization`, `execution`, `execution_request`, `execution_response`, `proving_key`, `verifying_key`, `proving_request`, `offline_query`, `credits` | Authorize → execute → prove → package, fee folding, height-aware verification, `credits.aleo` value ops |
| **Crypto primitives** | `field`, `group`, `scalar`, `boolean`, `plaintext`, `integer_types`, `hash_functions` | JS parity for the arithmetic types, the nine default hash domains, checked-halt vs lossy casts |
| **Network** | `network`, `options`, `client`, `hosted`, `delegated`, `scanner` | REST + JSON-RPC transport, live Merkle paths, one-name network options, TEE proving/scanning |
| **Domain extras** | `circle`, `sealance`, `utility_functions`, `version` | USDCx hook data, freeze-list exclusion proofs, the three module-level helpers, crate version constant |

The rustdoc front page has the full one-line description of all 46 modules.

## Features

| Category | Feature |
|----------|---------|
| **🔑 Account Management** | Generate, import, and derive Aleo accounts (PrivateKey, ViewKey, ComputeKey, Address). Full key derivation chain. |
| **📦 Program Loading** | Fetch programs from the network via REST API, parse `.aleo` source files, inspect function/mapping definitions. |
| **⚡ Local Execution** | Authorize and execute Aleo program transitions locally **without broadcasting** — ideal for dry-runs and testing. |
| **🔐 Proof Generation** | Generate zero-knowledge proofs (Varuna V2) for local execution. Fee proving with V0 fee keys for testnet. |
| **🛡️ Delegated Proving** (v0.10.0+) | Hand proving to Provable's TEE prover (DPS). The authorization travels in a libsodium sealed box and comes back as a broadcast-ready transaction — 15–60s of local CPU becomes one network round-trip. |
| **🔍 Record Scanning** (v0.10.0+) | Register a view key with Provable's record scanner (RSS) so the TEE indexes it once, then query owned records by `uuid` instead of walking `records/all`. Returned ciphertexts are still decrypted locally, so a forged response cannot invent a spendable record. |
| **🌐 Network Queries** | Block height, latest block, block by height **or** hash, block ranges, per-block transactions, transaction lookup, committee and mempool, program source and mapping values, state root (latest **and** by height), and the reverse lookup from a state root back to its height. |
| **🔗 Live State Paths** (v0.5.0+) | `ProvableQuery` fetches real Merkle paths from Provable API v2 (`api.provable.com/v2/testnet/statePath/{commitment}`) and caches the root each path was built against, so the proof and the root it verifies against cannot disagree. A commitment that is not on chain is answered with **502** and no not-found code — read that as "no such path", not "try again". |
| **📋 Record Management** | Fetch, decrypt, and filter private `credits.aleo` records by owner. Scan record ciphertexts across block ranges. |
| **🚀 Transaction Broadcasting** | Submit serialized transactions and wait for inclusion. Confirmation is polled on `/transaction/confirmed/{id}` — 404 while pending, 200 + `status` once mined — so a broadcast that the node accepted into its mempool is never reported as final. |
| **🏗️ High-level Client** | `AleoClient` orchestrates the full lifecycle: account → program → execute → prove → broadcast. |

## Architecture

```text
┌─────────────────────────────────────────────────────┐
│                    AleoClient                        │
│   (high-level orchestrator — account, program,       │
│    execute, prove, broadcast in one place)           │
├──────────┬──────────┬──────────┬──────────────────────┤
│  account │  program │ execution│      network         │
│  │        │         │          │                     │
│  │        │         │          │  AleoHttpClient      │
│ PK → VK  │ parse    │ auth     │  ├─ REST (v2)       │
│ CK → ADDR│ inspect  │ execute  │  ├─ JSON-RPC        │
│  │        │ from_net │ prove    │  ├─ ProvableQuery   │
│  ▼        │  ▼       │  ▼      │       ▼            │
├──────────┴──────────┴──────────┴──────────────────────┤
│  record                                                │
│  AleoRecord · RecordScanner · RecordManager · CoinSel  │
├────────────────────────────────────────────────────────┤
│              snarkVM 4.12+ (Process<TestnetV0>)        │
│          reqwest (async HTTP) — tokio runtime         │
└──────────────────────────────────────────────────────┘
```

**v0.5.0+ new:** `ProvableQuery` (in the network layer) replaces the dummy `FixedStateRootQuery`. It fetches live Merkle state paths from `api.provable.com/v2/testnet/statePath/{commitment}` using `ureq` (sync HTTP), caches the `global_state_root()` from the response, and returns it in `current_state_root()` — ensuring the state root used for verification matches the root the Merkle path was built against.

**Why two HTTP stacks:** this crate uses `reqwest` 0.12 for async transport and `ureq` 2 for the synchronous `statePath` call. snarkVM 4.13 itself pulls `reqwest` 0.13 and `ureq` 3, so a build contains two HTTP/TLS stacks and two sets of proxy semantics. This is a known cost, left in place deliberately: moving the direct `reqwest` to 0.13 changes three public signatures (`AleoHttpClient::with_http`, `AleoNetworkOptions::with_http_client`, `AuthProvider::new`) and breaks downstream callers including `aleo-cli`. That upgrade is planned as a breaking change, not a patch.

## Coming from `@provablehq/sdk`

This crate ports the **32 pages of the `@provablehq/sdk` WASM API Reference**
(#51–#79). The full mapping — every category, every entry point, the six traps
and the known gaps — is in [`docs/js-rust-guide.md`](docs/js-rust-guide.md).
The short version:

### Don't look for the same function name

The first question during the port was always *"does snarkVM already have this
type?"*, not *"what is this method called in Rust?"*.

| Upstream wasm shape | Rust approach |
|---|---|
| Thin wrapper over a native type (most pages) | Thin shell forwarding to snarkVM (`Address`, `ViewKey`, `Field`, `Signature`, …) |
| Bundle or untagged enum **owned by wasm** | A new generic container, because snarkVM has no equivalent (`ExecutionResponse`, `KeyPair`, `OfflineQuery`, `ProvingRequest`) |
| Convenience methods bolted onto a native type | Reuse the native type; do not build a parallel class (`U8..I128`, the nine hash domains) |

A `get*` name does **not** mean read-only: `KeyPair` gives the key up on first
read, exactly as `Option::take()` implies.

### Category map

| JS capability | Rust entry point |
|---|---|
| `new Account()`, import/export | `AleoAccount::{new_random, from_private_key_str, from_seed}` |
| `RecordPlaintext` members, commitments | `RecordPlaintext::{owner, get_member, microcredits, commitment, serial_number_string, to_fields, …}` |
| `Program.getFunctions` / `getMappings` / `getImports` | `program_parity::{get_functions, get_function_inputs, get_mappings, get_struct_members, get_imports, …}` |
| `Transaction` parsing, fee folding | `Transaction::{from_string, id, transaction_type, fee_amount, owned_records, summary, …}` |
| `hashBHP256` / `hashPedersen64` / `hashPoseidon2` … | `hash_functions::{bhp256, bhp512, bhp768, bhp1024, pedersen64, pedersen128, poseidon2, poseidon4, poseidon8}` |
| `getOrInitConsensusVersionTestHeights`, `verifyFunctionExecution` | `utility_functions::{consensus_version_test_heights, verify_function_execution}` |

### Six traps worth knowing before the first compile

| # | Symptom | Fix |
|---|---|---|
| 1 | Encryption helper signatures don't line up | snarkVM 4.12 uses **rand 0.10**; inject the RNG instead of using an `OsRng` from a `rand = 0.8` project |
| 2 | `Field::inverse()` "wrong" | The name means different things either side. **Rust**: snarkVM's `Field::inverse()` is really `1/x` (`2 * 2.inverse() == 1`, `0.inverse()` errors). **JS**: `f.inverse()` *negates*, so this crate mirrors it with `field::negate(&f)` and never calls the snarkVM method. `Group` has no `inverse()` in Rust at all — JS `g.inverse()` is `-g`. Scalar multiplication is `group * scalar`; `scalar_multiply` does not exist |
| 3 | `i128` / `u128` JSON changed | They serialize as **strings** |
| 4 | BHP `hashToGroup` missing | BHP has no `HashToGroup`; use `HashUncompressed::hash_uncompressed` |
| 5 | Cross-width casts look wrong | "checked" ops `E::halt` (panic); widening does **not** sign-extend (`-1i8` → `255i32`) |
| 6 | `Program::from_str` fails | `import` lines must precede the program declaration; keep explicit literal suffixes |

The same six rows live in [`docs/js-rust-guide.md`](docs/js-rust-guide.md), and
the test-pinned detail lives in the module docs (`src/field.rs`, `src/group.rs`,
`src/hash_functions.rs`, `src/integer_types.rs`). Change all of them together —
row 2 used to say the opposite in two of the three places.

## Examples

| Example | Source | Description |
|---------|--------|-------------|
| `testnet_query` | [examples/testnet_query.rs](examples/testnet_query.rs) | Query testnet: block height, state root, program info (no key needed) |
| `testnet_transfer` | [examples/testnet_transfer.rs](examples/testnet_transfer.rs) | Full pipeline: authorize → execute → prove → broadcast credits transfer |
| `simple_execute` | [examples/simple_execute.rs](examples/simple_execute.rs) | Minimal workflow: load program, execute locally (dry-run) |
| `sdk_v2_broadcast_test` | [examples/sdk_v2_broadcast_test.rs](examples/sdk_v2_broadcast_test.rs) | Exercise the v2 REST surface and broadcast path against testnet (requires `PRIVATE_KEY`; broadcasts a real 1-microcredit self-transfer) |

Two of these broadcast a real transaction, so the account behind `PRIVATE_KEY`
must already hold testnet credits. If it holds none, that is not a bug in the
SDK: get free ones from the [official Aleo testnet
faucet](https://faucet.aleo.org/) by pasting in the address you want funded.
Nothing else on this page costs anything.

Run an example:

```bash
# Query testnet state (no private key required)
cargo run --example testnet_query

# Full transfer (requires PRIVATE_KEY env var)
export PRIVATE_KEY="APrivateKey1..."
cargo run --example testnet_transfer

# Local dry-run execution
cargo run --example simple_execute

# Real broadcast on testnet — requires PRIVATE_KEY and a funded account.
# This sends an actual 1-microcredit self-transfer and spends testnet fees.
export PRIVATE_KEY="APrivateKey1..."
cargo run --example sdk_v2_broadcast_test
```

## Roadmap

Planned features (in order of priority):

- [ ] **WASM support** — compile SDK for browser/Node.js via `wasm-pack`
- [ ] **Transaction history** — fetch and decode historical transactions
- [x] **Program deployment helper** — streamline program ID and edition handling
- [ ] **Mainnet support** — add mainnet configuration alongside testnet
- [x] **Record merging** — join multiple small records into a single larger record
- [ ] **Batch transfers** — send multiple transfers in one transaction
- [ ] **Type-safe program bindings** — generate Rust structs from Aleo program mappings

## CLI Tools

The [`aleo-cli`](https://github.com/qiaopengjun5162/aleo-cli) command-line tool is built on top of this SDK:

```bash
# Install
cargo install aleo-cli

# Query testnet status
aleo-cli query

# Check account balance
aleo-cli balance aleo1cu0xk4tt99pgxglpqltzk3tmpgh7qftjwukxcmewzpy0fkqghvgsxu0g03

# Generate a new Aleo account
aleo-cli generate

# Send a public transfer
aleo-cli transfer aleo1ss6e8... 1000000 --mode public

# Send a private transfer (v0.4.0+)
aleo-cli transfer aleo1ss6e8... 30000 --mode private

# Deploy a program
aleo-cli deploy /path/to/program.aleo program_name

# Execute and broadcast
aleo-cli exec credits.aleo transfer_public aleo1ss6e8... 1000u64

# Verify a transaction on-chain
aleo-cli verify at136grnr...

# Deep ZK proof verification
aleo-cli verify at136grnr... --deep
```

## Related Projects

| Project | Description |
|---------|-------------|
| [ProvableHQ/snarkVM](https://github.com/ProvableHQ/snarkVM) | Zero-knowledge VM for the Aleo blockchain (this SDK's core dependency) |
| [ProvableHQ/snarkOS](https://github.com/ProvableHQ/snarkOS) | Decentralized OS for ZK applications — Aleo node software |
| [ProvableHQ/sdk](https://github.com/ProvableHQ/sdk) | Official JavaScript/TypeScript SDK for Aleo (NPM: `@provablehq/sdk`) |
| [Provable API v2 docs](https://docs.explorer.provable.com/docs/api/v2/intro) | REST API reference — block queries, state paths, transaction data |
| [qiaopengjun5162/aleo-cli](https://github.com/qiaopengjun5162/aleo-cli) | Aleo CLI tool built on this SDK |
| [AleoNet/workshop](https://github.com/AleoNet/workshop) | Starter guide to building ZK applications on Aleo |
| [Aleo developer docs](https://developer.aleo.org/) | Official Aleo developer documentation |

## Development

The `just` recipes are the intended entry point, and `just` is not installed by
default. Neither are four of the tools `just gate` calls. Install them once:

```bash
cargo install just cargo-nextest typos-cli taplo-cli cargo-deny cargo-llvm-cov
# `typos-cli` and `taplo-cli` install commands named `typos` and `taplo`.
```

`cargo-nextest` is the only optional one — `just test` falls back to `cargo
test` without it. The rest are what `just gate` invokes by name.

```bash
git clone https://github.com/qiaopengjun5162/aleo-rust-sdk.git
cd aleo-rust-sdk

# Build
just build            # cargo build --all-features
just build-release    # release build

# Test (nextest if installed, plain cargo test otherwise)
just test             # cargo nextest run --all-features || cargo test --all-features

# Lint
just check            # cargo check --all-features
just clippy           # cargo clippy --all-targets --all-features -- -D warnings
just format           # cargo fmt --all -- --check

# Dependency and licence audit
just audit            # cargo deny check

# Generate docs (docs-open also opens a browser)
just docs             # cargo doc --no-deps --all-features

# Coverage report
just coverage         # cargo llvm-cov --all-features --lcov --output-path lcov.info

# Quick local pass — NOT the CI gate
just all              # format + check + clippy + test
```

> 🔴 **`just all` can be green while CI is red.** It predates most of the
> workflow: it does not run `taplo`, `typos`, `cargo deny`, rustdoc with
> `-D warnings`, doc-tests, or the coverage floor. Use it for a fast loop, never
> as permission to push.

To reproduce the CI gate before pushing — same steps, same order:

```bash
just gate       # fmt, taplo, typos, clippy, deny, rustdoc, test, doc-test
just gate-cov   # the above plus llvm-cov at the 87% line floor (slow, >10 min)
```

> 🔴 `cargo check`, `cargo clippy` without `--tests`, and `cargo doc` do **not**
> compile `#[cfg(test)]` modules — run `cargo test` separately after editing
> tests. `cargo nextest` does not run doc-tests either, which is why `gate`
> calls `cargo test --doc` as its own step.

## Pre-commit Quality Gates

This project uses [pre-commit](https://pre-commit.com) to enforce code quality on every commit:

```bash
# Install hooks (one-time after clone)
pre-commit install --hook-type pre-commit --hook-type commit-msg

# Or run all checks manually
pre-commit run --all-files
```

`.pre-commit-config.yaml` defines **11 hooks**, and they do not all run at the same
moment — three of them fire on `pre-push`/`commit-msg`, not `pre-commit`:

| Stage | Hook | What it checks |
|-------|------|---------------|
| commit-msg | conventional-pre-commit | Commit message follows Conventional Commits |
| pre-commit | trailing-whitespace | No trailing whitespace |
| pre-commit | end-of-file-fixer | Files end with a newline |
| pre-commit | check-added-large-files | No file over 500 KB is committed |
| pre-commit | check-merge-conflict | No unresolved merge markers |
| pre-commit | check-yaml | YAML syntax validity |
| pre-commit | check-toml | TOML syntax validity (this file included) |
| pre-commit | cargo fmt | `cargo fmt --all -- --check` |
| pre-commit | cargo clippy | `cargo clippy --all-targets --all-features -- -D warnings` |
| pre-commit | cargo check | `cargo check --all-features` |
| pre-push | cargo test | `cargo test` — the slow one, so it waits until push |

`pre-commit run --all-files` runs the `pre-commit` stage only. That is 9 of the
11 — it will not check your commit message, and it will not run the tests. Run
`cargo test` yourself, or let the push hook do it.

**`language: system`** note: All local hooks use `language: system` (not `language: rust`), which means they run tools from your system PATH. This ensures the hooks actually execute instead of silently skipping.

> **History:** v0.4.1 and earlier had `language: rust` in `.pre-commit-config.yaml`, which caused all hooks to silently skip (pre-commit tried to install them as crates.io packages). This was fixed in v0.5.0 by switching to `language: system` and running `pre-commit install`.

### Beyond the gates

Two layers sit outside `just gate` on purpose:

- **Mutation testing** — `just mutants <path>` runs [cargo-mutants](https://mutants.rs/)
  against one file or module with `--in-place` (reuses `target/`; the default mode
  rebuilds snarkVM per mutant and is unusable here). Measured 2026-11-29: 40
  mutants over five small modules took 18 minutes and found **0 missed**; the
  whole tree is 2197 mutants (~16 h), so it stays out of CI.
- **Live network contracts** — the 19 `#[ignore]` tests run in the nightly
  `slow-tests.yml` job, where `ALEO_REST_URL` is set.

The numbers behind both, and why line coverage alone is not treated as evidence,
are in [`docs/testing.md`](docs/testing.md).

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on reporting bugs, suggesting features, and submitting code changes.

**Before submitting a PR:**
1. Reproduce the gate locally with `just gate` (not `just all` — see
   [Development](#development))
2. Write a [conventional commit](https://www.conventionalcommits.org/) message.
   That *is* the changelog work: `CHANGELOG.md` is generated by release-please
   from commit subjects, so editing it by hand gets overwritten on the next
   release and can conflict with the release PR. The pre-commit hook rejects a
   message that does not parse.
3. Let CI pass (GitHub Actions)

## License

Licensed under either [MIT License](LICENSE) or [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) at your option.

---

<p align="center">
  <b>Aleo Rust SDK</b> — Built for the Aleo ecosystem. 🚀
</p>
