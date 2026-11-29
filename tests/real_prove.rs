// This integration test is synchronous (no tokio runtime) and writes a single
// proof fixture to disk; blocking std::fs calls cannot stall an async worker.
#![allow(clippy::disallowed_methods)]

use aleo_rust_sdk::{
    AleoClient, ExecutionEngine, FixedStateRootQuery, consensus_version_to_varuna,
};
use snarkvm::prelude::{Address, ComputeKey};
use snarkvm::prelude::{FromStr as _, Network, PrivateKey, Program, ProgramID, TestRng, TestnetV0};

/// Real Varuna V2 proof for hello.aleo (u32 addition).
/// Covers the full prove_and_package pipeline: trace.prepare → prove_execution →
/// authorize_fee_public → execute_fee → prove_fee → verify → Transaction::from_execution.
///
/// Marked `#[ignore]` because Varuna proving takes ~15-30s.
#[test]
#[ignore = "slow: Varuna proving takes 15-30s"]
fn test_real_varuna_prove_hello() {
    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();

    // ── Program ──────────────────────────────────────────────────────
    let hello_src = "program hello.aleo;\nfunction hello:\n    input r0 as u32.public;\n    input r1 as u32.private;\n    add r0 r1 into r2;\n    output r2 as u32.private;\n";
    let program = Program::<TestnetV0>::from_str(hello_src).unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("hello.aleo").unwrap();

    // ── Engine ───────────────────────────────────────────────────────
    let engine = ExecutionEngine::new().unwrap();
    engine.add_program(&program).unwrap();

    // ── Authorize + execute locally ──────────────────────────────────
    let (_response, trace) = engine
        .authorize_and_execute(&pk, &program_id, "hello", vec!["1u32", "2u32"], &mut rng)
        .unwrap();

    // ── Query ────────────────────────────────────────────────────────
    let state_root = <TestnetV0 as Network>::StateRoot::from_str(
        "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s",
    )
    .unwrap();
    let query = FixedStateRootQuery {
        state_root,
        block_height: 42,
    };

    // ── Prove + package ──────────────────────────────────────────────
    use snarkvm::prelude::ConsensusVersion;
    let consensus_version = ConsensusVersion::V20;
    let varuna_version = consensus_version_to_varuna(consensus_version);
    let tx = engine
        .prove_and_package(
            trace,
            &pk,
            &program_id,
            "hello",
            0,
            consensus_version,
            varuna_version,
            &query,
            &mut rng,
        )
        .unwrap();

    // ── Verify ───────────────────────────────────────────────────────
    let tx_json = serde_json::to_string(&tx).unwrap();
    println!("Transaction ID: {:?}", tx.id());
    println!("Transaction JSON length: {}", tx_json.len());
    assert!(tx_json.len() > 100);
}

/// Full end-to-end: real Varuna proof + mock broadcast.
/// Covers client.rs lines 158, 171, 172, 174 (the `execute_and_broadcast` tail).
#[tokio::test]
#[ignore = "slow: Varuna proving takes 60s"]
async fn test_execute_and_broadcast_real_prove() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    let mock_server = MockServer::start().await;
    let base_url = mock_server.uri();
    let rpc_url = format!("{}/jsonrpc", base_url);

    // Mock program fetch: hello.aleo
    let hello_src = "program hello.aleo;\nfunction hello:\n    input r0 as u32.public;\n    input r1 as u32.private;\n    add r0 r1 into r2;\n    output r2 as u32.private;\n";
    Mock::given(method("GET"))
        .and(path("/program/hello.aleo"))
        .respond_with(ResponseTemplate::new(200).set_body_string(hello_src))
        .mount(&mock_server)
        .await;

    // Mock state_root + block_height
    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                "\"sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s\"",
            ),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("42"))
        .mount(&mock_server)
        .await;
    // fetch_state_root() pairs H with root@H (PR #80): after reading H=42 above
    // it requests /stateRoot/42, not /stateRoot/latest. An unmatched wiremock
    // path answers 404, which makes execute_and_broadcast().unwrap() panic.
    Mock::given(method("GET"))
        .and(path("/stateRoot/42"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                "\"sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s\"",
            ),
        )
        .mount(&mock_server)
        .await;

    // Mock broadcast endpoint: returns a tx ID
    Mock::given(method("POST"))
        .and(path("/transaction/broadcast"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("\"at1mocktxid1234567890123456789012345678901234567890\""),
        )
        .mount(&mock_server)
        .await;

    let mut client = AleoClient::new_with_rpc(&base_url, &rpc_url).unwrap();
    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let _ = client.set_account_from_private_key_str(&pk.to_string());

    let program_id = ProgramID::<TestnetV0>::from_str("hello.aleo").unwrap();

    let tx_id = client
        .execute_and_broadcast(&pk, &program_id, "hello", vec!["1u32", "2u32"], 0)
        .await
        .unwrap();

    println!("Broadcasted tx_id: {}", tx_id);
    assert!(
        tx_id.contains("at1mocktxid"),
        "tx_id should contain at1mocktxid, got: {}",
        tx_id
    );
}

/// Cover client.rs line 158 (`?` after authorize_and_execute) by making
/// the authorize step fail with a non-existent function name.
#[tokio::test]
#[ignore = "slow: Varuna proving takes 60s"]
async fn test_execute_and_broadcast_authorize_fails() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    let mock_server = MockServer::start().await;
    let base_url = mock_server.uri();
    let rpc_url = format!("{}/jsonrpc", base_url);

    let hello_src = "program hello.aleo;\nfunction hello:\n    input r0 as u32.public;\n    input r1 as u32.private;\n    add r0 r1 into r2;\n    output r2 as u32.private;\n";
    Mock::given(method("GET"))
        .and(path("/program/hello.aleo"))
        .respond_with(ResponseTemplate::new(200).set_body_string(hello_src))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                "\"sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s\"",
            ),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("42"))
        .mount(&mock_server)
        .await;

    let mut client = AleoClient::new_with_rpc(&base_url, &rpc_url).unwrap();
    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let _ = client.set_account_from_private_key_str(&pk.to_string());

    let program_id = ProgramID::<TestnetV0>::from_str("hello.aleo").unwrap();

    // Non-existent function → authorize_and_execute fails → hits line 158 `?`
    let result = client
        .execute_and_broadcast(&pk, &program_id, "nonexistent_fn", vec!["1u32"], 0)
        .await;

    assert!(result.is_err(), "Expected error from nonexistent function");
}

/// Cover execution.rs:166 — multiple transitions from the SAME program.
/// `credits.aleo::transfer_public` produces 2 transitions (sender + recipient),
/// both with program_id = credits.aleo. The 2nd hits `contains_key == true`, skipping
/// the `get_stack` body and going directly to the closing brace on line 166.
#[test]
#[ignore = "slow: Varuna proving takes ~60s"]
fn test_prove_multiple_same_program_transitions() {
    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let pk_addr = Address::try_from(&ComputeKey::try_from(&pk).unwrap()).unwrap();

    let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();

    let engine = ExecutionEngine::new().unwrap();

    let (_response, trace) = engine
        .authorize_and_execute(
            &pk,
            &program_id,
            "transfer_public",
            vec![&pk_addr.to_string(), "1000000u64"],
            &mut rng,
        )
        .unwrap();

    let state_root = <TestnetV0 as Network>::StateRoot::from_str(
        "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s",
    )
    .unwrap();
    let query = FixedStateRootQuery {
        state_root,
        block_height: 42,
    };

    use snarkvm::prelude::ConsensusVersion;
    let consensus_version = ConsensusVersion::V20;
    let varuna_version = consensus_version_to_varuna(consensus_version);
    let tx = engine
        .prove_and_package(
            trace,
            &pk,
            &program_id,
            "transfer_public",
            0,
            consensus_version,
            varuna_version,
            &query,
            &mut rng,
        )
        .unwrap();

    let tx_json = serde_json::to_string(&tx).unwrap();
    println!("Transfer TX ID: {:?}", tx.id());
    println!("JSON length: {}", tx_json.len());
    assert!(tx_json.len() > 100);
}

// ── Fixture generator for the offline `verify_execution` test ──────────────
//
// The `verify_execution` tests in `client_async_test.rs` must run in CI, i.e.
// without proving and without the network. They therefore consume a real
// Varuna-proved transaction captured once and committed under `tests/fixtures/`.
//
// Regenerate with:
//   cargo test --test real_prove -- --ignored regenerate_verify_fixture --nocapture
//
// `credits.aleo::transfer_public` is used on purpose: it produces **two**
// transitions on the same program, and its verifying keys ship with
// `Process::load()`, so the verifier needs no circuit synthesis.
#[test]
#[ignore = "slow: regenerates tests/fixtures/credits_execute_tx.json (~60s)"]
fn regenerate_verify_fixture() {
    const FIXTURE_HEIGHT: u32 = 20_962_824;

    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let pk_addr = Address::try_from(&ComputeKey::try_from(&pk).unwrap()).unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();

    let engine = ExecutionEngine::new().unwrap();
    let (_response, trace) = engine
        .authorize_and_execute(
            &pk,
            &program_id,
            "transfer_public",
            vec![&pk_addr.to_string(), "1000000u64"],
            &mut rng,
        )
        .unwrap();

    let state_root = <TestnetV0 as Network>::StateRoot::from_str(
        "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s",
    )
    .unwrap();
    let query = FixedStateRootQuery {
        state_root,
        block_height: FIXTURE_HEIGHT,
    };

    // Derive the consensus version from the height exactly as the SDK does at
    // verification time — a hardcoded V20 would silently stop matching the
    // height once the chain moves on.
    let consensus_version = <TestnetV0 as Network>::CONSENSUS_VERSION(FIXTURE_HEIGHT).unwrap();
    let varuna_version = consensus_version_to_varuna(consensus_version);

    let tx = engine
        .prove_and_package(
            trace,
            &pk,
            &program_id,
            "transfer_public",
            0,
            consensus_version,
            varuna_version,
            &query,
            &mut rng,
        )
        .unwrap();

    let envelope = serde_json::json!({
        "block_height": FIXTURE_HEIGHT,
        "consensus_version": format!("{consensus_version:?}"),
        "transaction_id": tx.id().to_string(),
        "transaction": serde_json::to_value(&tx).unwrap(),
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/credits_execute_tx.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&envelope).unwrap()).unwrap();
    println!(
        "wrote {} ({} bytes)",
        path.display(),
        std::fs::metadata(&path).unwrap().len()
    );
}

// ── credits.aleo value operations: circuit-level checks ─────────────────────
//
// The plan layer (`aleo_rust_sdk::credits`) is unit-tested for shape; these
// tests feed its outputs into the real circuits. A wrong input order or a
// record literal snarkVM cannot read fails at `authorize`, not at broadcast.
//
// They stop at authorize+execute: `trace.prepare` needs a Merkle state path
// for every spent record's commitment, and no such path exists for a record
// minted offline (the live `statePath` endpoint answers 502 for commitments
// that are not on chain). Full proving for record-consuming calls therefore
// needs real on-chain records — a network test, not a unit one.

/// A plaintext record owned by `owner`, holding `microcredits`.
///
/// The nonce must be `g^randomizer` or the record is malformed for snarkVM.
fn owned_plaintext_record(
    owner: Address<TestnetV0>,
    microcredits: u64,
    rng: &mut TestRng,
) -> String {
    use indexmap::IndexMap;
    use snarkvm::console::program::{Entry, Identifier, Literal, Plaintext, Record};
    use snarkvm::prelude::{Owner, Scalar, U8};
    use snarkvm::utilities::rand::Uniform;

    let randomizer = Scalar::rand(rng);
    let nonce = TestnetV0::g_scalar_multiply(&randomizer);
    let record_owner = Owner::Private(Plaintext::from(Literal::Address(owner)));
    let mut data = IndexMap::new();
    data.insert(
        Identifier::from_str("microcredits").unwrap(),
        Entry::Private(Plaintext::from_str(&format!("{microcredits}u64")).unwrap()),
    );
    Record::<TestnetV0, Plaintext<TestnetV0>>::from_plaintext(record_owner, data, nonce, U8::new(0))
        .unwrap()
        .to_string()
}

#[test]
#[ignore = "slow: credits circuit synthesis takes ~20s"]
fn credits_transfer_private_authorized_from_planned_inputs() {
    use aleo_rust_sdk::credits::{TransferKind, plan_transfer};

    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let sender = Address::try_from(&ComputeKey::try_from(&pk).unwrap()).unwrap();
    let recipient_pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let recipient = Address::try_from(&ComputeKey::try_from(&recipient_pk).unwrap()).unwrap();

    let record = owned_plaintext_record(sender, 5_000_000, &mut rng);
    let call = plan_transfer(
        TransferKind::Private,
        2_000_000,
        &recipient.to_string(),
        Some(&record),
    )
    .unwrap();
    assert_eq!(call.function, "transfer_private");

    let engine = ExecutionEngine::new().unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();
    let inputs: Vec<&str> = call.inputs.iter().map(String::as_str).collect();
    let (response, _trace) = engine
        .authorize_and_execute(&pk, &program_id, call.function, inputs, &mut rng)
        .unwrap();
    // transfer_private outputs two records: change to the sender, the amount
    // to the recipient.
    assert_eq!(response.outputs().len(), 2);
}

#[test]
#[ignore = "slow: credits circuit synthesis takes ~20s"]
fn credits_join_authorized_from_planned_inputs() {
    use aleo_rust_sdk::credits::plan_join;

    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let owner = Address::try_from(&ComputeKey::try_from(&pk).unwrap()).unwrap();

    let one = owned_plaintext_record(owner, 1_000_000, &mut rng);
    let two = owned_plaintext_record(owner, 2_000_000, &mut rng);
    let call = plan_join(&one, &two).unwrap();
    assert_eq!(call.function, "join");

    let engine = ExecutionEngine::new().unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();
    let inputs: Vec<&str> = call.inputs.iter().map(String::as_str).collect();
    let (response, _trace) = engine
        .authorize_and_execute(&pk, &program_id, call.function, inputs, &mut rng)
        .unwrap();
    // join outputs one record carrying the sum.
    assert_eq!(response.outputs().len(), 1);
}

#[test]
#[ignore = "slow: credits circuit synthesis takes ~20s"]
fn credits_split_authorized_from_planned_inputs() {
    use aleo_rust_sdk::credits::plan_split;

    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let owner = Address::try_from(&ComputeKey::try_from(&pk).unwrap()).unwrap();

    let record = owned_plaintext_record(owner, 3_000_000, &mut rng);
    let call = plan_split(1_000_000, &record).unwrap();
    assert_eq!(call.function, "split");

    let engine = ExecutionEngine::new().unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();
    let inputs: Vec<&str> = call.inputs.iter().map(String::as_str).collect();
    let (response, _trace) = engine
        .authorize_and_execute(&pk, &program_id, call.function, inputs, &mut rng)
        .unwrap();
    // split outputs the carved record and the remainder.
    assert_eq!(response.outputs().len(), 2);
}

/// Every staking plan against the real `credits.aleo` circuits.
///
/// Each planned call is authorized and executed with a fresh keypair; the
/// circuits parse the planned input strings exactly as they will on chain,
/// which is what this checks (the state-dependent finalize runs at inclusion,
/// not here). All five are async functions whose single output is the
/// finalize future. The address constraints are the program's own:
/// `bond_public` is delegator-only (validator ≠ caller) and `bond_validator`
/// self-bonds (withdrawal ≠ signer).
#[test]
#[ignore = "slow: five credits circuits, synthesis dominates at ~20s each"]
fn credits_staking_authorized_from_planned_inputs() {
    use aleo_rust_sdk::credits::{
        plan_bond_public, plan_bond_validator, plan_claim_unbond_public, plan_set_validator_state,
        plan_unbond_public,
    };

    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let staker = Address::try_from(&ComputeKey::try_from(&pk).unwrap()).unwrap().to_string();
    let other_pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
    let other = Address::try_from(&ComputeKey::try_from(&other_pk).unwrap())
        .unwrap()
        .to_string();

    let ten_million_credits = 10_000_000_000_000u64;
    let calls = [
        // Delegator path: bond_public asserts caller != validator.
        plan_bond_public(&other, &staker, ten_million_credits),
        // Validator path: bond_validator asserts signer != withdrawal.
        plan_bond_validator(&other, ten_million_credits, 25),
        plan_unbond_public(&staker, 1_000_000),
        plan_claim_unbond_public(&staker),
        plan_set_validator_state(true),
    ];

    let engine = ExecutionEngine::new().unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();
    for call in &calls {
        let inputs: Vec<&str> = call.inputs.iter().map(String::as_str).collect();
        let (response, _trace) = engine
            .authorize_and_execute(&pk, &program_id, call.function, inputs, &mut rng)
            .unwrap_or_else(|e| panic!("{} failed: {e:#}", call.function));
        assert_eq!(response.outputs().len(), 1, "{}", call.function);
    }
}

/// The fee-less packaging path (`Transaction::from_execution(execution, None)`),
/// exercised on `hello.aleo` because it proves offline without state paths.
///
/// The protocol allows a `None` fee only for `credits.aleo/split`, so a
/// fee-less hello.aleo transaction would be rejected on broadcast — but the
/// local prove → verify → package code path is identical, which is what this
/// covers. (Split itself cannot be proven offline; see the note above.)
///
/// Not `#[ignore]`d: it proves like `test_build_deployment_transaction_local`,
/// which is also in the fast suite, and the fee-less path has no other
/// coverage — `#[ignore]` would leave it unmeasured by `cargo llvm-cov`.
#[test]
fn test_prove_and_package_feeless_hello() {
    let mut rng = TestRng::default();
    let pk: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();

    let hello_src = "program hello.aleo;\nfunction hello:\n    input r0 as u32.public;\n    input r1 as u32.private;\n    add r0 r1 into r2;\n    output r2 as u32.private;\n";
    let program = Program::<TestnetV0>::from_str(hello_src).unwrap();
    let program_id = ProgramID::<TestnetV0>::from_str("hello.aleo").unwrap();

    let engine = ExecutionEngine::new().unwrap();
    engine.add_program(&program).unwrap();

    let (_response, trace) = engine
        .authorize_and_execute(&pk, &program_id, "hello", vec!["1u32", "2u32"], &mut rng)
        .unwrap();

    let state_root = <TestnetV0 as Network>::StateRoot::from_str(
        "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s",
    )
    .unwrap();
    let query = FixedStateRootQuery {
        state_root,
        block_height: 42,
    };

    use snarkvm::prelude::ConsensusVersion;
    let consensus_version = ConsensusVersion::V20;
    let varuna_version = consensus_version_to_varuna(consensus_version);
    let tx = engine
        .prove_and_package_feeless(
            trace,
            &program_id,
            "hello",
            consensus_version,
            varuna_version,
            &query,
            &mut rng,
        )
        .unwrap();

    // A fee-less execution packages with no fee attached.
    assert!(matches!(
        tx,
        snarkvm::ledger::block::Transaction::Execute(_, _, _, None)
    ));
}
