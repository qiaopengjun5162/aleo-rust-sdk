//! Compile-time guard for the entry points `docs/js-rust-guide.md` promises.
//!
//! The guide is a mapping table: every right-hand column entry is a claim that
//! "this path exists and is public". Nobody re-reads a 240-line table when a
//! method is renamed, so a rename silently turns the guide into instructions
//! that do not compile. `cargo doc` does not help — it never opens the guide.
//!
//! Each `use` below is one row of that table. If a path moves or stops being
//! public, this file stops compiling and the failure names the row. Nothing is
//! called: the import alone is the assertion, which keeps the test free of
//! fixtures, RNGs and network.
//!
//! Writing this file found four wrong claims, all fixed in the guide:
//!
//! * `sealance::generate_exclusion_proof` is a method on
//!   [`SealanceMerkleTree`], not a module function.
//! * `Transaction`, `Metadata`, `RecordCiphertext` and `PROVABLE_REST_BASE`
//!   are **not** at the crate root, so a row that just names the type sends the
//!   reader to an import that fails.
//! * `AleoAccount` and `AleoProgram` take no network parameter; `Transaction`,
//!   `RecordPlaintext` and `RecordCiphertext` do.
//! * the crate-root `RecordPlaintext` is `account`'s type alias (plain snarkVM
//!   `Record`), **not** the newtype with `microcredits()` — the two share a name
//!   and only one has the methods the guide lists.

#![allow(unused_imports, dead_code)]

use aleo_rust_sdk::address::{from_program_id, to_plaintext, verify};
use aleo_rust_sdk::circle::generate_hook_data;
use aleo_rust_sdk::encryption::{
    decrypt_owned_records, decrypt_record_with_rvk, decrypt_sender, decrypt_transition_with_tvk,
};
use aleo_rust_sdk::field::negate as field_negate;
use aleo_rust_sdk::hash_functions::{
    bhp256, bhp512, bhp768, bhp1024, pedersen64, pedersen128, poseidon2, poseidon4, poseidon8,
};
use aleo_rust_sdk::integer_types::{
    cast_lossy, to_boolean_lossy, to_plaintext as int_to_plaintext,
};
use aleo_rust_sdk::metadata::Metadata;
use aleo_rust_sdk::options::PROVABLE_REST_BASE;
use aleo_rust_sdk::plaintext::{
    plaintext_type, to_bytes_raw_be, to_bytes_raw_le, to_json_value as plaintext_to_json_value,
};
use aleo_rust_sdk::private_key::{decrypt_private_key, encrypt_private_key, new_encrypted};
use aleo_rust_sdk::record_ciphertext::RecordCiphertext;
use aleo_rust_sdk::record_plaintext::RecordPlaintext;
use aleo_rust_sdk::scalar::negate as scalar_negate;
use aleo_rust_sdk::scanner::RecordScanService;
use aleo_rust_sdk::sealance::SealanceMerkleTree;
use aleo_rust_sdk::snarkvm::prelude::{TestRng, TestnetV0};
use aleo_rust_sdk::transaction::Transaction;
use aleo_rust_sdk::utility_functions::{
    consensus_version_test_heights, init_thread_pool, verify_function_execution,
};
use aleo_rust_sdk::view_key::{decrypt, from_private_key, to_address, to_field, to_scalar};
use aleo_rust_sdk::{AleoAccount, AleoClient, AleoNetworkOptions, AleoProgram, ApiAuth};

/// §2 the account/key rows: associated functions and methods the guide names.
#[test]
fn doc_guide_account_methods_exist() {
    // `Accounts and keys` row 1 and `Sign / verify message bytes`.
    // `AleoAccount` is not generic — its network is fixed to testnet.
    let _ = AleoAccount::new_random;
    let _ = AleoAccount::from_private_key_str;
    let _ = AleoAccount::from_seed;
    let _ = AleoAccount::address_str;
    let _ = AleoAccount::private_key_str;
    let _ = AleoAccount::view_key_str;
    // `sign` takes `&mut R: Rng + CryptoRng`, so the function item needs its
    // generic pinned; the guide's claim is only that the method exists.
    let _: fn(
        &AleoAccount,
        &[u8],
        &mut TestRng,
    ) -> anyhow::Result<aleo_rust_sdk::snarkvm::prelude::Signature<TestnetV0>> = AleoAccount::sign;
    let _ = AleoAccount::verify;

    // `Record / transition view keys`.
    let _ = AleoAccount::generate_record_view_key;
    let _ = AleoAccount::generate_transition_view_key;
    let _ = AleoAccount::decrypt_record;

    let _ = AleoAccount::owns_record_ciphertext;
}

/// §2 the record rows. These live in `record_plaintext` / `record_ciphertext`,
/// not on the crate-root alias of the same name.
#[test]
fn doc_guide_record_methods_exist() {
    let _ = RecordPlaintext::<TestnetV0>::owner;
    let _ = RecordPlaintext::<TestnetV0>::get_member;
    let _ = RecordPlaintext::<TestnetV0>::microcredits;
    let _ = RecordPlaintext::<TestnetV0>::nonce;
    let _ = RecordPlaintext::<TestnetV0>::commitment;
    let _ = RecordPlaintext::<TestnetV0>::tag;
    let _ = RecordPlaintext::<TestnetV0>::serial_number_string;
    let _ = RecordPlaintext::<TestnetV0>::record_view_key;
    let _ = RecordPlaintext::<TestnetV0>::decrypt_sender;
    let _ = RecordPlaintext::<TestnetV0>::gamma;
    let _ = RecordPlaintext::<TestnetV0>::to_js_object;
    let _ = RecordPlaintext::<TestnetV0>::from_string;
    let _ = RecordPlaintext::<TestnetV0>::to_bytes_le;
    let _ = RecordPlaintext::<TestnetV0>::from_bytes_le;
    let _ = RecordPlaintext::<TestnetV0>::to_bits_le;
    let _ = RecordPlaintext::<TestnetV0>::to_fields;

    let _ = RecordCiphertext::<TestnetV0>::decrypt;
    let _ = RecordCiphertext::<TestnetV0>::is_owner;
    let _ = RecordCiphertext::<TestnetV0>::tag;
    let _ = RecordCiphertext::<TestnetV0>::nonce;
    let _ = RecordCiphertext::<TestnetV0>::decrypt_with_record_view_key;
    let _ = RecordCiphertext::<TestnetV0>::record_view_key;
}

/// §2 the program and transaction rows.
#[test]
fn doc_guide_program_and_transaction_methods_exist() {
    // `AleoProgram` is not generic either.
    let _ = AleoProgram::from_source;
    let _ = AleoProgram::from_local_file;
    let _ = AleoProgram::credits;
    let _ = AleoProgram::id;
    let _ = AleoProgram::address;
    let _ = AleoProgram::inner;
    let _ = AleoProgram::into_inner;

    let _ = Transaction::<TestnetV0>::from_string;
    let _ = Transaction::<TestnetV0>::from_bytes_le;
    let _ = Transaction::<TestnetV0>::to_bytes_le;
    let _ = Transaction::<TestnetV0>::id;
    let _ = Transaction::<TestnetV0>::transaction_type;
    let _ = Transaction::<TestnetV0>::transitions;
    let _ = Transaction::<TestnetV0>::execution;
    let _ = Transaction::<TestnetV0>::deployed_program;
    let _ = Transaction::<TestnetV0>::is_deploy;
    let _ = Transaction::<TestnetV0>::is_execute;
    let _ = Transaction::<TestnetV0>::is_fee;
    let _ = Transaction::<TestnetV0>::fee_amount;
    let _ = Transaction::<TestnetV0>::base_fee_amount;
    let _ = Transaction::<TestnetV0>::priority_fee_amount;
    let _ = Transaction::<TestnetV0>::find_record;
    let _ = Transaction::<TestnetV0>::contains_serial_number;
    let _ = Transaction::<TestnetV0>::contains_commitment;
    let _ = Transaction::<TestnetV0>::owned_records;
    let _ = Transaction::<TestnetV0>::records;
    let _ = Transaction::<TestnetV0>::summary;

    // `Metadata` row: associated functions on the type in `metadata.rs`.
    let _ = Metadata::base_url;
    let _ = Metadata::transfer_public;
    let _ = Metadata::fee_public;
    let _ = Metadata::bond_public;
    let _ = Metadata::to_json_value;
}

/// §6's two named primitives: `circle` really does expose a free function, and
/// `sealance`'s exclusion proof is a method on `SealanceMerkleTree`.
#[test]
fn doc_guide_boundary_primitives_exist() {
    let _ = generate_hook_data::<TestnetV0>;
    let _ = SealanceMerkleTree::generate_exclusion_proof::<TestnetV0>;
}

/// §4 the configuration row: the builder chain the guide shows has to exist.
#[test]
fn doc_guide_options_chain_exists() {
    let options = AleoNetworkOptions::testnet().with_auth(ApiAuth::None);
    let _ = options.rest_url();
    assert!(
        PROVABLE_REST_BASE.contains("provable.com"),
        "constant drifted: {PROVABLE_REST_BASE}"
    );
}

/// §3 the `AleoClient` entry points the examples call.
#[test]
fn doc_guide_client_entry_points_exist() {
    let _ = AleoClient::new;
    let _ = AleoClient::set_account_from_private_key_str;
    let _ = AleoClient::get_block_height;
    let _ = AleoClient::get_state_root;
    let _ = AleoClient::get_balance;
    let _ = AleoClient::require_account;
    let _ = AleoClient::execute_and_broadcast;
}

/// `decrypt_records` takes `impl IntoIterator<Item = &str>`, which cannot be
/// asserted as a function item without pinning a lifetime the method keeps
/// generic. Calling it is cheaper than fighting that: an unparsable ciphertext
/// has to come back as an error, which proves the signature accepts a batch and
/// that a bad input does not panic.
#[test]
fn doc_guide_batch_decrypt_accepts_an_iterator() {
    let account = AleoAccount::new_random(&mut TestRng::default())
        .expect("a random account needs no entropy source beyond TestRng");
    let result = account.decrypt_records(["not-a-record-ciphertext"]);
    assert!(
        result.is_err(),
        "an unparsable ciphertext is an error, not an empty Vec"
    );
}

/// §2's `Program` row. The type is this crate's own newtype wrapping snarkVM's
/// `Program` — the guide used to call these "inherent methods on snarkVM's
/// `Program`", which sends the reader to `snarkvm::prelude::Program`, where
/// none of them exist.
#[test]
fn doc_guide_program_parity_methods_exist() {
    use aleo_rust_sdk::program_parity::Program;

    let _ = Program::<TestnetV0>::get_credits_program;

    let _ = Program::<TestnetV0>::get_functions;
    let _ = Program::<TestnetV0>::get_function_inputs;
    let _ = Program::<TestnetV0>::get_mappings;
    let _ = Program::<TestnetV0>::get_record_members;
    let _ = Program::<TestnetV0>::get_struct_members;
    let _ = Program::<TestnetV0>::get_imports;
    let _ = Program::<TestnetV0>::has_function;
    let _ = Program::<TestnetV0>::is_equal;
}

/// `docs/upgrading-0.12.md` promises three breaking changes, each of which is a
/// type fact. A wrong return type there is the one kind of documentation error a
/// user hits immediately: the guide's own example (`delete the unwrap`) stops
/// compiling, and the guide they trusted is the reason.
#[test]
fn upgrading_guide_return_types_match() {
    use aleo_rust_sdk::credits::{
        CreditsCall, TransferKind, plan_bond_public, plan_bond_validator, plan_claim_unbond_public,
        plan_join, plan_set_validator_state, plan_split, plan_transfer, plan_unbond_public,
    };
    use aleo_rust_sdk::record::{RecordManager, ScanOutcome};

    // §1 — these five no longer return `Result`, so `?` and `unwrap()` are both
    // compile errors now. Exactly the edit the guide tells readers to make.
    let _: fn(&str, &str, u64) -> CreditsCall = plan_bond_public;
    let _: fn(&str, u64, u8) -> CreditsCall = plan_bond_validator;
    let _: fn(&str, u64) -> CreditsCall = plan_unbond_public;
    let _: fn(&str) -> CreditsCall = plan_claim_unbond_public;
    let _: fn(bool) -> CreditsCall = plan_set_validator_state;

    // §1 — these three still fail on a malformed record, so the guide says to
    // leave them alone. If any of them ever loses its `Result`, the guide's
    // "leave those alone" becomes a `?` the reader cannot delete.
    let _: fn(TransferKind, u64, &str, Option<&str>) -> anyhow::Result<CreditsCall> = plan_transfer;
    let _: fn(&str, &str) -> anyhow::Result<CreditsCall> = plan_join;
    let _: fn(u64, &str) -> anyhow::Result<CreditsCall> = plan_split;

    // §2 — the truncation flag is why `ScanOutcome` exists at all.
    let _: fn(ScanOutcome) -> Vec<aleo_rust_sdk::record::AleoRecord> = ScanOutcome::into_records;
    let _ = RecordManager::last_scan_truncated;
}

/// The two constants `docs/upgrading-0.12.md` calls new.
///
/// Both checks are `const {}` because they compare literal constants: a zero
/// ceiling would make the truncation flag meaningless and a zero concurrency
/// limit would stall the block-range fetcher, and neither is worth waiting for
/// a test run to discover. Clippy's `assertions_on_constants` asks for exactly
/// this form.
#[test]
fn upgrading_guide_constants_exist() {
    const { assert!(aleo_rust_sdk::record::MAX_SCAN_PAGES > 0) };
    const { assert!(aleo_rust_sdk::network::MAX_CONCURRENT_BLOCK_REQUESTS > 0) };
}
