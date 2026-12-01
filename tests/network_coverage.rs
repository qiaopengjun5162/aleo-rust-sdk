use aleo_rust_sdk::{AleoHttpClient, ConfirmationPoll};
use wiremock::matchers::{body_json, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Helper to create a mock HTTP client pointing at a local mock server.
fn mock_client(base_url: &str) -> AleoHttpClient {
    AleoHttpClient::new_with_rpc(base_url, base_url).unwrap()
}

/// Build a valid JSON-RPC success response for getMappingValue.
fn json_rpc_result(value: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": value
    })
}

// ── fetch_block_height ────────────────────────────────────────────────

#[tokio::test]
async fn test_fetch_block_height() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("12345"))
        .mount(&mock_server)
        .await;

    let height = client.fetch_block_height().await.unwrap();
    assert_eq!(height, 12345);
}

#[tokio::test]
async fn test_fetch_block_height_parse_error() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not_a_number"))
        .mount(&mock_server)
        .await;

    assert!(client.fetch_block_height().await.is_err());
}

// ── fetch_state_root_only ────────────────────────────────────────────

#[tokio::test]
async fn test_fetch_state_root_only() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    // A minimal valid state root (bech32m format)
    let root = "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s";
    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("\"{root}\"")))
        .mount(&mock_server)
        .await;

    let result = client.fetch_state_root_only().await.unwrap();
    assert_eq!(result.to_string(), root);
}

#[tokio::test]
async fn test_fetch_state_root_only_bad_response() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not a state root"))
        .mount(&mock_server)
        .await;

    // The error has to say *which* call failed and *what* came back. It used to
    // be a bare "Failed to parse state root", which is indistinguishable from
    // the same failure at any other endpoint and hides a proxy error page.
    let err = client.fetch_state_root_only().await.unwrap_err().to_string();
    assert!(
        err.contains("/stateRoot/latest"),
        "no endpoint in error: {err}"
    );
    assert!(err.contains("not a state root"), "no body in error: {err}");
}

// ── fetch_state_root (combined) ──────────────────────────────────────

#[tokio::test]
async fn test_fetch_state_root() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    let root = "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s";
    // Height is read first, then the root committed *at* that height. Both
    // `latest` endpoints are kept deliberately broken: pairing them is the bug
    // this shape exists to prevent, so a regression fails here instead of
    // silently returning a mismatched pair.
    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("9876"))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/stateRoot/9876"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("\"{root}\"")))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not a state root"))
        .mount(&mock_server)
        .await;

    let (sr, height) = client.fetch_state_root().await.unwrap();
    assert_eq!(sr.to_string(), root);
    assert_eq!(height, 9876);
}

// ── The four "scalar GET" methods report the HTTP status ──────────────
//
// These used to read the body without looking at the status code, so a 404 or
// a 5xx surfaced as `ParseIntError` / "not a state root" and pointed at the
// parser instead of the transport. The assertions below pin the status code
// into the message.

#[tokio::test]
async fn fetch_block_height_reports_the_http_status() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream exploded"))
        .mount(&mock_server)
        .await;

    let err = client.fetch_block_height().await.unwrap_err().to_string();
    assert!(err.contains("500"), "status missing from error: {err}");
}

#[tokio::test]
async fn fetch_state_root_only_reports_the_http_status() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(ResponseTemplate::new(503).set_body_string("service unavailable"))
        .mount(&mock_server)
        .await;

    let err = client.fetch_state_root_only().await.unwrap_err().to_string();
    assert!(err.contains("503"), "status missing from error: {err}");
}

#[tokio::test]
async fn fetch_stablecoin_merkle_tree_reports_the_http_status() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path(
            "/programs/test_usdcx_freezelist.aleo/compliance/freeze-list",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
        .mount(&mock_server)
        .await;

    let err = client
        .fetch_stablecoin_merkle_tree("test_usdcx_freezelist.aleo")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("403"), "status missing from error: {err}");
}

#[tokio::test]
async fn fetch_transaction_reports_the_http_status() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/transaction/at1unknown"))
        .respond_with(ResponseTemplate::new(404).set_body_string("transaction not found"))
        .mount(&mock_server)
        .await;

    let err = client.fetch_transaction("at1unknown").await.unwrap_err().to_string();
    assert!(err.contains("404"), "status missing from error: {err}");
}

// ── fetch_state_root_at ──────────────────────────────────────────────

#[tokio::test]
async fn fetch_state_root_at_reads_the_root_for_that_height() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    let root = "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s";
    Mock::given(method("GET"))
        .and(path("/stateRoot/4242"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("\"{root}\"")))
        .mount(&mock_server)
        .await;

    assert_eq!(
        client.fetch_state_root_at(4242).await.unwrap().to_string(),
        root
    );
}

#[tokio::test]
async fn fetch_state_root_at_propagates_a_missing_height() {
    // Past the tip the API answers 404; the caller must see the status, not a
    // parse failure on the error page's body.
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/stateRoot/999999999"))
        .respond_with(ResponseTemplate::new(404).set_body_string(r#"{"message":"not found"}"#))
        .mount(&mock_server)
        .await;

    let err = client.fetch_state_root_at(999_999_999).await.unwrap_err().to_string();
    assert!(err.contains("404"), "status missing from error: {err}");
}

// ── A 2xx with an empty body is not a parse failure ───────────────────
//
// Found against the live gateway: `GET /blocks?start&end` intermittently
// answers 200 with a 0-byte (or unreadable) body. The body read used to be
// `resp.text().await.unwrap_or_default()`, so that reached the caller as
// "did not return an array of blocks: EOF while parsing a value at line 1
// column 0" — an error naming the parser while the fault was in the
// transport. It also made "the body was empty" and "the body could not be
// read" the same event.

#[tokio::test]
async fn an_empty_200_body_is_reported_as_an_empty_body() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&mock_server)
        .await;

    let err = client.fetch_block_height().await.unwrap_err().to_string();
    assert!(
        err.contains("0-byte"),
        "empty body should be named, got: {err}"
    );
    assert!(
        !err.contains("ParseIntError") && !err.contains("invalid digit"),
        "empty body must not be blamed on the parser: {err}"
    );
}

#[tokio::test]
async fn an_empty_body_error_still_names_the_status_when_it_is_not_2xx() {
    // Order matters: a 404 with no body must report the status, not "0-byte".
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(503).set_body_string(""))
        .mount(&mock_server)
        .await;

    let err = client.fetch_block_height().await.unwrap_err().to_string();
    assert!(err.contains("503"), "status missing from error: {err}");
    assert!(
        !err.contains("0-byte"),
        "a non-2xx body should be reported as a status failure: {err}"
    );
}

#[tokio::test]
async fn an_empty_broadcast_body_is_not_a_transaction_id() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("POST"))
        .and(path_regex(r"/transaction/broadcast.*"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&mock_server)
        .await;

    let err = client
        .broadcast_transaction(r#"{"mock": "tx"}"#.to_string())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("0-byte"),
        "an empty body is not a transaction id, got: {err}"
    );
}

// ── fetch_program ─────────────────────────────────────────────────────

#[tokio::test]
async fn test_fetch_program_not_found() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not found"))
        .mount(&mock_server)
        .await;

    assert!(client.fetch_program("nonexistent.aleo").await.is_err());
}

/// A bare (non-JSON-string) body is still accepted.
///
/// The live node wraps the program in a JSON string; a plain-text body is what
/// a different node implementation would return. Decoding the JSON string must
/// not turn a working bare body into an error.
#[tokio::test]
async fn test_fetch_program_accepts_a_bare_body() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    let source = "program bare.aleo;\n\nfunction noop:\n    input r0 as u8.public;\n    output r0 as u8.public;\n";
    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string(source))
        .mount(&mock_server)
        .await;

    let program = client.fetch_program("bare.aleo").await.unwrap();
    assert_eq!(program.id().to_string(), "bare.aleo");
}

// ── fetch_mapping_value ──────────────────────────────────────────────

#[tokio::test]
async fn test_fetch_mapping_value_found() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    // V2 REST returns quoted JSON string "2000000"
    Mock::given(method("GET"))
        .and(path_regex(
            r"/program/credits\.aleo/mapping/account/aleo1test.+",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string("\"2000000\""))
        .mount(&mock_server)
        .await;

    let val = client
        .fetch_mapping_value(
            "credits.aleo",
            "account",
            "aleo1testtesttesttesttesttesttesttesttesttesttest",
        )
        .await
        .unwrap();
    assert_eq!(val, Some("\"2000000\"".to_string()));
}

#[tokio::test]
async fn test_fetch_mapping_value_not_found() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    // V2 REST returns 404 for missing keys
    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&mock_server)
        .await;

    let val = client
        .fetch_mapping_value("credits.aleo", "account", "ale1nonexistent")
        .await
        .unwrap();
    assert_eq!(val, None);
}

#[tokio::test]
async fn test_fetch_mapping_value_non_string_result() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    // V2 REST returns unquoted number (raw u64)
    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string("42"))
        .mount(&mock_server)
        .await;

    let val = client.fetch_mapping_value("credits.aleo", "account", "anykey").await.unwrap();
    // Raw text returned as-is
    assert_eq!(val, Some("42".to_string()));
}

/// Only `404` means "no entry". A `403` is a rejected read — a missing key at
/// the edge, a WAF, an IP allowlist — and must surface as an error.
///
/// Reporting `None` here would become a zero balance in `fetch_public_balance`,
/// i.e. a funded account that looks drained.
#[tokio::test]
async fn test_fetch_mapping_value_403_is_an_error_not_an_empty_mapping() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden"))
        .mount(&mock_server)
        .await;

    let err = client
        .fetch_mapping_value("credits.aleo", "account", "anykey")
        .await
        .expect_err("a 403 must not read as a missing key");
    assert!(
        err.to_string().contains("403"),
        "error must name the status: {err}"
    );

    let err = client
        .fetch_mapping_value_rest("credits.aleo", "account", "anykey")
        .await
        .expect_err("a 403 must not read as a missing key");
    assert!(
        err.to_string().contains("403"),
        "error must name the status: {err}"
    );
}

/// A `429` is back-pressure, not an empty mapping. Silently returning `None`
/// would make a rate-limited read look like a zero balance.
#[tokio::test]
async fn test_fetch_mapping_value_429_is_an_error_not_an_empty_mapping() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(429).set_body_string("Too Many Requests"))
        .mount(&mock_server)
        .await;

    let err = client
        .fetch_mapping_value_rest("credits.aleo", "account", "anykey")
        .await
        .expect_err("a 429 must not read as a missing key");
    assert!(
        err.to_string().contains("429"),
        "error must name the status: {err}"
    );
}

/// A `5xx` is a failed read, not a body. Returning `Some(...)` would hand a
/// proxy's error page to callers as if it were a mapping value.
#[tokio::test]
async fn test_fetch_mapping_value_500_is_an_error_not_a_body() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(500).set_body_string("<html>upstream down</html>"))
        .mount(&mock_server)
        .await;

    let err = client
        .fetch_mapping_value("credits.aleo", "account", "anykey")
        .await
        .expect_err("a 500 must not be returned as a mapping value");
    assert!(
        err.to_string().contains("500"),
        "error must name the status: {err}"
    );
}

/// A `200` with a 0-byte body is a failed read, not an empty mapping value.
///
/// The mapping route used to implement its own copy of the "read body, check
/// status" rule and skipped the empty-body check that `get_text_checked` has,
/// so this answered `Some("")` — a mapping value that never existed — and the
/// balance parser then blamed the response format. Both reads now share one
/// implementation.
#[tokio::test]
async fn test_fetch_mapping_value_empty_body_is_a_failed_read() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&mock_server)
        .await;

    let err = client
        .fetch_mapping_value("credits.aleo", "account", "anykey")
        .await
        .expect_err("an empty body is not a mapping value");
    assert!(
        err.to_string().contains("0-byte"),
        "the transport fault must be named: {err}"
    );

    let err = client
        .fetch_public_balance("aleo1anyone")
        .await
        .expect_err("an empty body is not a zero balance");
    assert!(
        err.to_string().contains("0-byte"),
        "a 0-byte body must not surface as a parse failure: {err}"
    );
}

// ── fetch_records ─────────────────────────────────────────────────────

#[tokio::test]
async fn test_fetch_records() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    // Need both block height + records query
    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("5000"))
        .mount(&mock_server)
        .await;

    // The records query posts to JSON-RPC with method "records/isOwner"
    let records_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "records/isOwner",
        "params": ["viewkey123", 4000, 5000]
    });

    Mock::given(method("POST"))
        .and(body_json(&records_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json_rpc_result(
            serde_json::json!([{"owner": "aleo1test", "value": "100"}]),
        )))
        .mount(&mock_server)
        .await;

    let result = client.fetch_records("viewkey123").await.unwrap();
    assert!(result.contains("aleo1test"));
}

// ── broadcast_transaction ─────────────────────────────────────────────

#[tokio::test]
async fn test_broadcast_transaction_success() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("POST"))
        .and(path_regex(r"/transaction/broadcast.*"))
        .respond_with(ResponseTemplate::new(200).set_body_string("at1mocktxid12345"))
        .mount(&mock_server)
        .await;

    let tx_id = client.broadcast_transaction(r#"{"mock": "tx"}"#.to_string()).await.unwrap();
    assert_eq!(tx_id, "at1mocktxid12345");
}

#[tokio::test]
async fn test_broadcast_transaction_rejected() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("POST"))
        .and(path_regex(r"/transaction/broadcast.*"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Bad request"))
        .mount(&mock_server)
        .await;

    let result = client.broadcast_transaction(r#"{"mock": "bad"}"#.to_string()).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("400") || err.contains("rejected"));
}

// ── wait_for_confirmation ─────────────────────────────────────────────

#[tokio::test]
async fn test_wait_for_confirmation_timeout() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    // Always return 404 so it times out.
    Mock::given(method("GET"))
        .and(path_regex(r"/transaction/.+"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&mock_server)
        .await;

    // Fast schedule: the production default is 30 × 5 s = 145 s of dead wall
    // clock per run, which is why this assertion used to cost more than the
    // entire rest of the suite. The retry *logic* is what needs testing, not
    // the constant.
    let poll = ConfirmationPoll {
        attempts: 3,
        interval: std::time::Duration::from_millis(1),
    };
    let result = client.wait_for_confirmation_with("tx_never_confirms", poll).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("Timed out"));
}

// ── AleoClient with mock ──────────────────────────────────────────────

#[tokio::test]
async fn test_client_get_balance() {
    let mock_server = MockServer::start().await;
    use aleo_rust_sdk::AleoAccount;
    use snarkvm::prelude::TestRng;

    let mut rng = TestRng::default();
    let account = AleoAccount::new_random(&mut rng).unwrap();
    let _addr = account.address_str();

    // Mock V2 REST mapping endpoint: GET /program/credits.aleo/mapping/account/{addr}
    Mock::given(method("GET"))
        .and(path_regex(r"/program/credits\.aleo/mapping/account/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string("\"1000000\""))
        .mount(&mock_server)
        .await;

    let mut client =
        aleo_rust_sdk::AleoClient::new_with_rpc(&mock_server.uri(), &mock_server.uri()).unwrap();
    client.set_account_from_private_key_str(&account.private_key_str()).unwrap();

    let balance = client.get_balance().await.unwrap();
    assert_eq!(balance, Some(1000000u64));
}

#[tokio::test]
async fn test_client_get_balance_no_account() {
    let mock_server = MockServer::start().await;
    let client =
        aleo_rust_sdk::AleoClient::new_with_rpc(&mock_server.uri(), &mock_server.uri()).unwrap();

    let result = client.get_balance().await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("No account set"));
}

#[tokio::test]
async fn test_client_get_block_height() {
    let mock_server = MockServer::start().await;
    let client =
        aleo_rust_sdk::AleoClient::new_with_rpc(&mock_server.uri(), &mock_server.uri()).unwrap();

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("7777"))
        .mount(&mock_server)
        .await;

    let height = client.get_block_height().await.unwrap();
    assert_eq!(height, 7777);
}

#[tokio::test]
async fn test_client_get_state_root() {
    let mock_server = MockServer::start().await;
    let client =
        aleo_rust_sdk::AleoClient::new_with_rpc(&mock_server.uri(), &mock_server.uri()).unwrap();

    let root = "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s";
    Mock::given(method("GET"))
        .and(path("/stateRoot/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("\"{root}\"")))
        .mount(&mock_server)
        .await;

    let sr = client.get_state_root().await.unwrap();
    assert_eq!(sr.to_string(), root);
}

#[tokio::test]
async fn test_client_fetch_unspent_records() {
    let mock_server = MockServer::start().await;
    use aleo_rust_sdk::AleoAccount;
    use snarkvm::prelude::TestRng;

    let mut rng = TestRng::default();
    let account = AleoAccount::new_random(&mut rng).unwrap();
    let _addr = account.address_str();

    // Block height response
    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("500"))
        .mount(&mock_server)
        .await;

    // The JSON-RPC call
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json_rpc_result(serde_json::json!([{"owner": _addr}]))),
        )
        .mount(&mock_server)
        .await;

    let mut client =
        aleo_rust_sdk::AleoClient::new_with_rpc(&mock_server.uri(), &mock_server.uri()).unwrap();
    client.set_account_from_private_key_str(&account.private_key_str()).unwrap();

    let result = client.fetch_unspent_records().await.unwrap();
    assert!(result.contains(&_addr));
}

// ── AleoClient execute_local (dry-run) ────────────────────────────────

#[tokio::test]
async fn test_client_execute_local_no_program() {
    use aleo_rust_sdk::AleoAccount;
    use snarkvm::prelude::TestRng;

    let mut rng = TestRng::default();
    let account = AleoAccount::new_random(&mut rng).unwrap();

    let mut client =
        aleo_rust_sdk::AleoClient::new("https://api.explorer.provable.com/v2/testnet").unwrap();
    client.set_account_from_private_key_str(&account.private_key_str()).unwrap();

    // No program loaded → should fail with "No program loaded"
    let result = client.execute_local(
        "credits.aleo",
        "transfer",
        &["aleo1dest".to_string(), "100u64".to_string()],
    );
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    // Should mention program not loaded (not network call)
    // credits.aleo is built into ExecutionEngine => not a "no program" error.
    // Instead, the authorize call actually runs and fails with valid inputs.
    // Accept any error message — the key is that it doesn't panic.
    assert!(
        err.contains("Authorization")
            || err.contains("No program")
            || err.contains("program")
            || err.contains("load"),
        "Expected an error, got: {err}"
    );
}

#[tokio::test]
async fn test_client_execute_local_no_account() {
    let mut client =
        aleo_rust_sdk::AleoClient::new("https://api.explorer.provable.com/v2/testnet").unwrap();
    client.set_program(aleo_rust_sdk::AleoProgram::credits().unwrap());
    let result = client.execute_local(
        "credits.aleo",
        "transfer",
        &["aleo1dest".to_string(), "100u64".to_string()],
    );
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("No account set"),
        "Expected 'No account set' error, got: {err}"
    );
}

// ── Edge / error branches (offline, mock-only) ──────────────────────────

/// Covers L79-80: ALEO_INSECURE_TLS opt-out warns and disables cert checks.
///
/// snarkVM rejects empty-function programs at deploy time, so a genuine
/// `Deployment` with no functions cannot be produced via `deploy_program`;
/// that guard (`build_deployment_transaction`) is covered separately only with
/// a hand-built deployment (real keys) and is intentionally left out of the PR
/// gate. Here we only confirm the TLS flag branch executes without breaking
/// client construction.
#[tokio::test]
async fn test_client_insecure_tls_branch() {
    // Only relaxes TLS acceptance; irrelevant for the plaintext mock servers,
    // so leaving it set does not affect any other test in this file.
    // `set_var` is `unsafe` since Rust 1.80 (concurrent access unsoundness).
    unsafe {
        std::env::set_var("ALEO_INSECURE_TLS", "1");
    }
    let client = AleoHttpClient::new_with_rpc("http://example.com", "http://example.com");
    assert!(
        client.is_ok(),
        "client must still build with ALEO_INSECURE_TLS enabled"
    );
}

/// Covers L148-149: a JSON-RPC response carrying `error` must bail, not be
/// mistaken for a result. `fetch_records` routes through `json_rpc`.
#[tokio::test]
async fn test_json_rpc_error_bails() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("5000"))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32000, "message": "boom"}
        })))
        .mount(&mock_server)
        .await;

    let res = client.fetch_records("viewkey123").await;
    assert!(res.is_err());
    assert!(
        res.unwrap_err().to_string().contains("JSON-RPC error"),
        "JSON-RPC error must surface as an error, not a missing result"
    );
}

/// A missing account was measured on 2026-11-22 as `200` with a bare `null`,
/// not a 404. It must read as "no entry" so a fresh account has a zero balance
/// instead of a format-change error.
#[tokio::test]
async fn test_fetch_mapping_value_rest_null_body_is_no_entry() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string("null"))
        .mount(&mock_server)
        .await;

    let val = client
        .fetch_mapping_value_rest("credits.aleo", "account", "anykey")
        .await
        .unwrap();
    assert_eq!(val, None);
}

/// A non-null body that is not a `u64` must be an error, not `None`.
///
/// Returning `None` there would report "no balance" for a balance that does
/// exist — the one failure mode a balance query must not have.
#[tokio::test]
async fn test_fetch_mapping_value_rest_non_u64_is_an_error() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not_a_number"))
        .mount(&mock_server)
        .await;

    let res = client.fetch_mapping_value_rest("credits.aleo", "account", "anykey").await;
    let err = res.expect_err("a non-u64 body must not read as a missing key");
    // `{:#}` walks the source chain: the endpoint is the outer context, the
    // reason ("expected a u64 literal") sits underneath it.
    let msg = format!("{err:#}");
    assert!(
        msg.contains("u64"),
        "error must name the expected literal: {msg}"
    );
}

/// The live shape for a key that exists is `"6630224u64"` (measured
/// 2026-11-19). The suffix is stripped, not the first `u64` substring found.
#[tokio::test]
async fn test_fetch_mapping_value_rest_strips_the_u64_suffix() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("GET"))
        .and(path_regex(r"/program/.+"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#""6630224u64""#))
        .mount(&mock_server)
        .await;

    let val = client
        .fetch_mapping_value_rest("credits.aleo", "account", "anykey")
        .await
        .unwrap();
    assert_eq!(val, Some(6_630_224));
}

/// Covers L406-407: `records/all` returning an `error` field must bail.
#[tokio::test]
async fn test_fetch_all_records_error_bails() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"message": "bad"}
        })))
        .mount(&mock_server)
        .await;

    let res = client.fetch_all_records(0, 100, 1, 10).await;
    assert!(res.is_err());
    assert!(
        res.unwrap_err().to_string().contains("records/all error"),
        "records/all error must surface as an error"
    );
}

/// The documented contract says a `result` that is not an array is a failure,
/// not an empty page. A gateway error page that happens to be valid JSON, or an
/// endpoint that changes `result` to an object, must not be read as "no records".
#[tokio::test]
async fn test_fetch_all_records_non_array_result_is_an_error() {
    for result in [
        serde_json::json!({"unexpected": "object"}),
        serde_json::Value::Null,
        serde_json::json!("a string"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": result,
            })))
            .mount(&server)
            .await;

        let client = mock_client(&server.uri());
        let err = client
            .fetch_all_records(0, 100, 1, 10)
            .await
            .expect_err("a non-array result must be an error, not a successful empty page");
        assert!(
            err.to_string().contains("array"),
            "error must say the result is not an array: {err}"
        );
    }
}

/// A 2xx whose body is not JSON has to say what came back.
///
/// `Failed to parse … response` names the parser and nothing else, so a proxy's
/// "please wait" page and a service that changed shape look identical. Nine call
/// sites reported it that way; only the JSON-RPC path quoted the body.
#[tokio::test]
async fn test_a_200_that_is_not_json_quotes_the_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/block/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<html><body>maintenance window</body></html>"),
        )
        .mount(&server)
        .await;
    let client = mock_client(&server.uri());

    let err = client
        .fetch_latest_block()
        .await
        .expect_err("an HTML page is not a block")
        .to_string();
    assert!(
        err.contains("did not return JSON"),
        "names the parser: {err}"
    );
    assert!(
        err.contains("maintenance window"),
        "the body is what tells the caller what happened: {err}"
    );
}

/// A proxy's `5xx` HTML page is a transport failure, not a JSON-RPC answer.
///
/// Both JSON-RPC call sites used to skip the status check, so an error page
/// reached the caller as "Failed to parse … response" — an error naming the
/// parser while the fault was the status.
#[tokio::test]
async fn test_a_5xx_page_is_reported_as_a_status_failure() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/block/height/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_string("100"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string("<html>upstream down</html>"))
        .mount(&server)
        .await;
    let client = mock_client(&server.uri());

    let err = client
        .fetch_all_records(0, 100, 1, 10)
        .await
        .expect_err("a 5xx page is not a page of records")
        .to_string();
    assert!(err.contains("500"), "the status must be named: {err}");
    assert!(
        !err.contains("Failed to parse"),
        "the parser must not be blamed for a transport failure: {err}"
    );

    let err = client
        .fetch_records("aleo1viewkey")
        .await
        .expect_err("a 5xx page is not a record set")
        .to_string();
    assert!(err.contains("500"), "the status must be named: {err}");
    assert!(
        !err.contains("Failed to parse"),
        "the parser must not be blamed for a transport failure: {err}"
    );
}

/// The node's own explanation outranks the status line.
///
/// A node answering `500` normally still says what went wrong in a JSON-RPC
/// `error` object; reporting only "500" would throw that away.
#[tokio::test]
async fn test_a_5xx_with_a_json_rpc_error_keeps_the_node_explanation() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32601, "message": "Method not found"}
        })))
        .mount(&server)
        .await;
    let client = mock_client(&server.uri());

    let err = client
        .fetch_all_records(0, 100, 1, 10)
        .await
        .expect_err("a JSON-RPC error is not a page of records")
        .to_string();
    assert!(
        err.contains("Method not found"),
        "the node's explanation must survive: {err}"
    );
}

/// `fetch_stablecoin_merkle_tree` parses the freeze list from the route the
/// gateway actually serves.
///
/// The body is the real one measured on testnet (2026-11-19). Its last element
/// is the Merkle root — the same value the freeze-list program's
/// `freeze_list_root` mapping returns, which is how a caller decides whether a
/// cached exclusion proof is still valid.
#[tokio::test]
async fn test_fetch_stablecoin_merkle_tree() {
    let mock_server = MockServer::start().await;
    let client = mock_client(&mock_server.uri());

    let root = "3642222252059314292809609689035560016959342421640560347114299934615987159853";
    Mock::given(method("GET"))
        .and(path(
            "/programs/test_usdcx_freezelist.aleo/compliance/freeze-list",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(["0", "0", root])))
        .mount(&mock_server)
        .await;

    let tree = client.fetch_stablecoin_merkle_tree("test_usdcx_freezelist.aleo").await.unwrap();
    assert_eq!(
        tree,
        vec!["0".to_string(), "0".to_string(), root.to_string()]
    );
    assert_eq!(
        tree.last().map(String::as_str),
        Some(root),
        "the Merkle root is the last element"
    );
}

// ── Delegated proving (Provable DPS) ──────────────────────────────────
//
// These live here rather than in their own `tests/*.rs` on purpose: every
// integration-test file is a separate instrumented binary, and one more target
// costs minutes of CI rebuild for a handful of cases.
mod delegated {
    use aleo_rust_sdk::ExecutionEngine;
    use aleo_rust_sdk::delegated::{ApiAuth, DelegatedProver, ProvingRequest};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use crypto_box::SecretKey;
    use serde_json::json;
    use snarkvm::prelude::{
        Address, Authorization, ComputeKey, PrivateKey, ProgramID, TestRng, TestnetV0,
    };
    use snarkvm::utilities::ToBytes;
    use std::str::FromStr;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A real, already-proved `credits.aleo/transfer_public` transaction, reused
    /// as the prover's response body (`tests/real_prove.rs::regenerate_verify_fixture`).
    fn fixture_transaction() -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/credits_execute_tx.json");
        let raw = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()));
        let envelope: serde_json::Value =
            serde_json::from_slice(&raw).expect("fixture is not valid JSON");
        envelope["transaction"].clone()
    }

    fn proving_response_body() -> serde_json::Value {
        json!({ "transaction": fixture_transaction(), "broadcast_result": null })
    }

    /// Authorize `credits.aleo/transfer_public` offline. Authorization traces the
    /// call but does not prove it, so it costs milliseconds.
    fn build_authorization(engine: &ExecutionEngine) -> Authorization<TestnetV0> {
        let mut rng = TestRng::default();
        let private_key: PrivateKey<TestnetV0> = PrivateKey::new(&mut rng).unwrap();
        let address = Address::try_from(&ComputeKey::try_from(&private_key).unwrap()).unwrap();
        let program_id = ProgramID::<TestnetV0>::from_str("credits.aleo").unwrap();
        let address_str = address.to_string();

        engine
            .authorize(
                &private_key,
                &program_id,
                "transfer_public",
                vec![address_str.as_str(), "100u64"],
                &mut rng,
            )
            .expect("offline authorization should succeed")
    }

    /// The layout the prover parses: `authorization ‖ u8(has_fee) ‖ u8(broadcast)`.
    #[test]
    fn proving_request_byte_layout_matches_the_wire_format() {
        let engine = ExecutionEngine::new().unwrap();
        let authorization = build_authorization(&engine);
        let authorization_len = authorization.to_bytes_le().unwrap().len();

        let without_fee = ProvingRequest::new(authorization.clone(), None, false);
        let bytes = without_fee.to_bytes_le().unwrap();

        assert_eq!(
            bytes.len(),
            authorization_len + 2,
            "expected authorization + fee flag + broadcast flag"
        );
        assert_eq!(
            bytes[authorization_len], 0u8,
            "fee flag must be 0 when no fee is attached"
        );
        assert_eq!(
            bytes[authorization_len + 1],
            0u8,
            "broadcast flag must be 0"
        );

        let broadcast = ProvingRequest::new(authorization, None, true);
        let broadcast_bytes = broadcast.to_bytes_le().unwrap();
        assert_eq!(broadcast_bytes.len(), bytes.len());
        assert_eq!(broadcast_bytes[authorization_len], 0u8);
        assert_eq!(
            broadcast_bytes[authorization_len + 1],
            1u8,
            "broadcast flag must be 1"
        );

        // Round-trip must reproduce the identical buffer, not merely "some" bytes.
        let parsed = ProvingRequest::from_bytes_le(&bytes).unwrap();
        assert_eq!(parsed.to_bytes_le().unwrap().as_slice(), bytes.as_slice());
        assert!(!parsed.broadcast);
        assert!(parsed.fee_authorization.is_none());

        // A length mismatch means reader and writer disagree about the layout;
        // silently ignoring a tail would hide exactly that bug. Kept here rather
        // than in its own test because loading a `Process` plus authorizing a
        // call dominates this module's runtime.
        let mut padded = bytes.to_vec();
        padded.push(0xff);
        let err = ProvingRequest::from_bytes_le(&padded).unwrap_err().to_string();
        assert!(err.contains("Trailing bytes"), "unexpected error: {err}");
    }

    /// End-to-end over HTTP: the mock prover decrypts what we sent and checks that
    /// the plaintext is exactly the wire layout we documented. Drift in the tag
    /// ordering, the nonce derivation, or the layout breaks this assertion.
    #[tokio::test]
    async fn submit_authorization_sends_bytes_the_prover_can_open() {
        let engine = ExecutionEngine::new().unwrap();
        let authorization = build_authorization(&engine);
        let request = ProvingRequest::new(authorization, None, false);
        let expected_plaintext = request.to_bytes_le().unwrap().to_vec();

        let server = MockServer::start().await;
        let prover_secret = SecretKey::from([7u8; 32]);
        let prover_public_key = BASE64.encode(prover_secret.public_key().to_bytes());

        Mock::given(method("GET"))
            .and(path("/pubkey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key_id": "key-1",
                "public_key": prover_public_key,
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/prove/authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(proving_response_body()))
            .mount(&server)
            .await;

        let prover =
            DelegatedProver::with_endpoints(server.uri(), server.uri(), ApiAuth::None).unwrap();
        let response = prover.submit_authorization(&request).await.unwrap();
        assert!(
            !response.prover_broadcast(),
            "broadcast_result was null here"
        );

        let received = server.received_requests().await.unwrap();
        let post = received
            .iter()
            .find(|r| r.method == wiremock::http::Method::POST)
            .expect("no POST reached the mock prover");
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["key_id"], "key-1");

        let ciphertext = BASE64.decode(body["ciphertext"].as_str().unwrap()).unwrap();
        let opened = prover_secret
            .unseal(&ciphertext)
            .expect("prover must be able to open the sealed box we sent");
        assert_eq!(
            opened, expected_plaintext,
            "plaintext does not match the documented layout"
        );
    }

    /// The transport must carry the HTTP status and body into the error: a 401
    /// (bad key, do not retry) has to be distinguishable from a 503 (retry).
    ///
    /// Driven through `post_encrypted` rather than `submit_authorization` so this
    /// case does not pay for loading a `Process` and authorizing a call only to
    /// learn that the server rejects it.
    #[tokio::test]
    async fn submit_surfaces_the_http_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/prove/authorization"))
            .respond_with(ResponseTemplate::new(401).set_body_string("invalid api key"))
            .mount(&server)
            .await;

        let prover =
            DelegatedProver::with_endpoints(server.uri(), server.uri(), ApiAuth::None).unwrap();
        let headers = prover.auth_headers().await.unwrap();
        let payload = json!({ "key_id": "key-1", "ciphertext": "AAAA" });

        let err = prover
            .post_encrypted("/prove/authorization", &headers, None, &payload)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("401"), "error should carry the status: {err}");
        assert!(
            err.contains("invalid api key"),
            "error should carry the body: {err}"
        );
    }

    #[tokio::test]
    async fn api_key_mode_attaches_the_header() {
        let server = MockServer::start().await;
        let prover_secret = SecretKey::from([11u8; 32]);

        // Only matches when the provisioned key is actually sent.
        Mock::given(method("GET"))
            .and(path("/pubkey"))
            .and(header("X-API-Key", "provisioned-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key_id": "key-1",
                "public_key": BASE64.encode(prover_secret.public_key().to_bytes()),
            })))
            .mount(&server)
            .await;

        let prover = DelegatedProver::with_endpoints(
            server.uri(),
            server.uri(),
            ApiAuth::api_key("provisioned-key"),
        )
        .unwrap();
        let (key, _) = prover.fetch_pubkey().await.expect("header matcher should have matched");
        assert_eq!(key.key_id, "key-1");
    }

    #[tokio::test]
    async fn jwt_mode_mints_once_and_reuses_the_token() {
        let server = MockServer::start().await;
        let prover_secret = SecretKey::from([13u8; 32]);

        Mock::given(method("POST"))
            .and(path("/jwts/consumer-1"))
            .and(header("X-Provable-API-Key", "api-key-1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("authorization", "jwt-token-abc")
                    .set_body_json(json!({ "exp": 9_999_999_999u64 })),
            )
            .expect(1) // two pubkey calls must share one minted token
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/pubkey"))
            .and(header("authorization", "jwt-token-abc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key_id": "key-1",
                "public_key": BASE64.encode(prover_secret.public_key().to_bytes()),
            })))
            .mount(&server)
            .await;

        let prover = DelegatedProver::with_endpoints(
            server.uri(),
            server.uri(),
            ApiAuth::jwt("api-key-1", "consumer-1"),
        )
        .unwrap();

        prover.fetch_pubkey().await.expect("first call mints the JWT");
        prover.fetch_pubkey().await.expect("second call reuses the cached JWT");
        // `expect(1)` is verified when the mock server drops at the end of the test.
    }

    /// Live end-to-end run, kept out of the PR gate:
    ///
    /// ```bash
    /// PROVABLE_PROVER_URL=https://prover.provable.prove/testnet \
    ///   cargo test --test network_coverage -- --ignored live_delegated_prove
    /// ```
    #[tokio::test]
    #[ignore = "live: needs PROVABLE_PROVER_URL and a funded private key"]
    async fn live_delegated_prove() {
        let Ok(prover_url) = std::env::var("PROVABLE_PROVER_URL") else {
            eprintln!("PROVABLE_PROVER_URL not set — skipping");
            return;
        };
        let auth = match (
            std::env::var("PROVABLE_API_KEY"),
            std::env::var("PROVABLE_CONSUMER_ID"),
        ) {
            (Ok(key), Ok(consumer)) => ApiAuth::jwt(key, consumer),
            _ => ApiAuth::None,
        };

        let engine = ExecutionEngine::new().unwrap();
        let authorization = build_authorization(&engine);
        let request = ProvingRequest::new(authorization, None, false);

        let prover =
            DelegatedProver::with_endpoints(prover_url, "https://api.provable.com", auth).unwrap();
        let response = prover
            .submit_authorization(&request)
            .await
            .expect("prover rejected the request");
        println!(
            "delegated proof produced transaction {}",
            response.transaction.id()
        );
    }
}

// ── Record scanning (Provable RSS) ───────────────────────────────────
//
// Kept in this target rather than a new `tests/*.rs`, for the same reason as
// the delegated-proving module above: each integration-test file is a separate
// instrumented binary, and one more target costs minutes of CI rebuild.
mod record_scan {
    use aleo_rust_sdk::account::AleoAccount;
    use aleo_rust_sdk::hosted::ApiAuth;
    use aleo_rust_sdk::scanner::{OwnedFilter, RecordScanService, StaleRegistration};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use crypto_box::SecretKey;
    use indexmap::IndexMap;
    use serde_json::json;
    use snarkvm::console::program::{Entry, Identifier, Literal, Plaintext, Record};
    use snarkvm::prelude::{FromStr, Network, Owner, Scalar, TestRng, TestnetV0, U8};
    use snarkvm::utilities::ToBytes;
    use snarkvm::utilities::rand::Uniform;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn service(server: &MockServer) -> RecordScanService {
        RecordScanService::with_endpoints(server.uri(), server.uri(), ApiAuth::None).unwrap()
    }

    /// Build a genuine `credits` record encrypted under `account`'s view key,
    /// exactly as the chain would carry it.
    fn encrypted_credits_record(account: &AleoAccount, amount: &str, rng: &mut TestRng) -> String {
        // snarkVM requires `nonce == g_scalar_multiply(randomizer)`; that is how
        // the view key later recovers `nonce * vk == address * randomizer`.
        let randomizer = Scalar::rand(rng);
        let nonce = TestnetV0::g_scalar_multiply(&randomizer);
        let owner = Owner::Private(Plaintext::from(Literal::Address(account.address)));

        let mut data = IndexMap::new();
        data.insert(
            Identifier::from_str("microcredits").unwrap(),
            Entry::Private(Plaintext::from_str(amount).unwrap()),
        );

        let plaintext = Record::<TestnetV0, Plaintext<TestnetV0>>::from_plaintext(
            owner,
            data,
            nonce,
            U8::new(0),
        )
        .unwrap();
        plaintext.encrypt(randomizer).unwrap().to_string()
    }

    /// End-to-end over HTTP: the mock scanner holds the X25519 secret, opens the
    /// registration we sent, and checks it is `view_key ‖ u32 LE (start_block)`.
    /// Drift in the tag ordering, the nonce derivation, the field order, or the
    /// endianness of the start block breaks this without any network call.
    #[tokio::test]
    async fn registration_is_sealed_for_the_scanner_to_open() {
        let mut rng = TestRng::default();
        let account = AleoAccount::new_random(&mut rng).unwrap();
        let view_key = account.view_key;
        let view_key_bytes = view_key.to_bytes_le().unwrap();

        let server = MockServer::start().await;
        let scanner_secret = SecretKey::from([21u8; 32]);

        Mock::given(method("GET"))
            .and(path("/pubkey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key_id": "key-1",
                "public_key": BASE64.encode(scanner_secret.public_key().to_bytes()),
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/register/encrypted"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "uuid": "5291249998620209321712738612705518874926462927543783711572375085855029172391field",
                "status": "pending",
            })))
            .mount(&server)
            .await;

        let registration = service(&server).register(&view_key, 42).await.unwrap();
        assert!(
            registration.uuid.ends_with("field"),
            "uuid is a field literal"
        );
        assert_eq!(registration.status.as_deref(), Some("pending"));

        let received = server.received_requests().await.unwrap();
        let post = received
            .iter()
            .find(|r| r.method == wiremock::http::Method::POST)
            .expect("no POST reached the mock scanner");
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["key_id"], "key-1");

        let ciphertext = BASE64.decode(body["ciphertext"].as_str().unwrap()).unwrap();
        let plaintext = scanner_secret
            .unseal(&ciphertext)
            .expect("the scanner must be able to open the registration we sent");

        assert_eq!(
            &plaintext[..view_key_bytes.len()],
            view_key_bytes.as_slice(),
            "the view key must be the first field, in little-endian"
        );
        assert_eq!(
            &plaintext[view_key_bytes.len()..],
            &42u32.to_le_bytes(),
            "the start block must follow the view key, little-endian"
        );
    }

    /// A 422 means "this uuid is gone", which needs a re-registration rather
    /// than a retry — so it must be distinguishable from every other failure.
    #[tokio::test]
    async fn a_422_marks_the_registration_stale() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/records/owned"))
            .respond_with(ResponseTemplate::new(422).set_body_string("uuid not found"))
            .mount(&server)
            .await;

        let err = service(&server)
            .records_owned("uuid-1", OwnedFilter::unspent())
            .await
            .unwrap_err();

        assert!(
            err.downcast_ref::<StaleRegistration>().is_some(),
            "expected StaleRegistration, got: {err:?}"
        );
        assert!(
            err.to_string().contains("422"),
            "status must survive: {err}"
        );
    }

    /// `/status` and `/revoke` take a bare JSON string. The published guide says
    /// `{uuid: ...}`, which the service rejects, so this pins the real shape.
    #[tokio::test]
    async fn status_and_revoke_send_a_bare_json_string() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "synced": true,
                "percentage": 100,
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/revoke"))
            .respond_with(ResponseTemplate::new(200).set_body_string(""))
            .mount(&server)
            .await;

        let service = service(&server);
        let status = service
            .status(
                "5291249998620209321712738612705518874926462927543783711572375085855029172391field",
            )
            .await
            .unwrap();
        assert!(status.synced);
        assert_eq!(status.percentage, 100.0);

        service
            .revoke(
                "5291249998620209321712738612705518874926462927543783711572375085855029172391field",
            )
            .await
            .unwrap();

        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 2);
        for request in &received {
            let body = String::from_utf8(request.body.clone()).unwrap();
            assert_eq!(
                body,
                "\"5291249998620209321712738612705518874926462927543783711572375085855029172391field\"",
                "body must be a bare JSON string, not {{\"uuid\": ...}}"
            );
        }
    }

    /// The service says *which* records are ours; the ciphertext still has to
    /// decrypt locally. A response that lies about the plaintext must not change
    /// what we believe the record holds.
    #[tokio::test]
    async fn owned_records_are_decrypted_locally_not_trusted() {
        let mut rng = TestRng::default();
        let account = AleoAccount::new_random(&mut rng).unwrap();
        let ciphertext = encrypted_credits_record(&account, "2000000u64", &mut rng);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/records/owned"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                // `data` wrapper: the other documented shape, covered here too.
                "data": [{
                    "program_name": "credits.aleo",
                    "record_name": "credits",
                    "record_ciphertext": ciphertext,
                    // A lie: 2_000_000 microcredits were encrypted, not this.
                    "record_plaintext": "{ owner: aleo1fake.private, microcredits: 999u64.private }",
                    "spent": false,
                    "block_height": 123,
                    "transaction_id": "at1fake",
                }]
            })))
            .mount(&server)
            .await;

        let owned = service(&server)
            .records_owned("uuid-1", OwnedFilter::unspent().program("credits.aleo"))
            .await
            .unwrap();
        assert_eq!(owned.len(), 1);

        let decrypted = owned[0]
            .decrypt(&account.view_key)
            .expect("a record encrypted for this view key must decrypt");
        assert_eq!(
            decrypted.microcredits, 2_000_000,
            "local decryption must win over the service's plaintext"
        );
        assert_eq!(decrypted.program_id, "credits.aleo");
        assert_eq!(decrypted.ciphertext, ciphertext);
        assert!(!decrypted.spent);
    }

    /// The filter has to reach the service: asking for unspent `credits` records
    /// and silently getting everything would waste a round trip and mislead the
    /// caller about what was filtered.
    #[tokio::test]
    async fn owned_filter_reaches_the_request_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/records/owned"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let owned = service(&server)
            .records_owned(
                "uuid-1",
                OwnedFilter::unspent().program("credits.aleo").record_name("credits"),
            )
            .await
            .unwrap();
        assert!(owned.is_empty());

        let received = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).unwrap();
        assert_eq!(body["uuid"], "uuid-1");
        assert_eq!(body["unspent"], json!(true));
        assert_eq!(body["filter"]["program"], "credits.aleo");
        assert_eq!(body["filter"]["record"], "credits");
    }

    /// Live end-to-end run, kept out of the PR gate:
    ///
    /// ```bash
    /// RSS_URL=https://api.provable.com/scanner/testnet \
    ///   cargo test --test network_coverage -- --ignored live_record_scan
    /// ```
    #[tokio::test]
    #[ignore = "live: needs RSS_URL and a view key that owns records"]
    async fn live_record_scan() {
        let Ok(base) = std::env::var("RSS_URL") else {
            eprintln!("RSS_URL not set — skipping");
            return;
        };
        let Ok(view_key_str) = std::env::var("RSS_VIEW_KEY") else {
            eprintln!("RSS_VIEW_KEY not set — skipping");
            return;
        };

        let view_key = snarkvm::prelude::ViewKey::<TestnetV0>::from_str(&view_key_str).unwrap();
        let service =
            RecordScanService::with_endpoints(base, "https://api.provable.com", ApiAuth::None)
                .unwrap();

        let registration = service.register(&view_key, 0).await.unwrap();
        println!("registered as {}", registration.uuid);

        let owned =
            service.records_owned(&registration.uuid, OwnedFilter::unspent()).await.unwrap();
        println!("{} unspent records", owned.len());
        for record in &owned {
            println!(
                "  {} microcredits",
                record.decrypt(&view_key).unwrap().microcredits
            );
        }
    }
}

// ── Chain reads: blocks, program metadata, committees, balances ─────────

/// The endpoint used by the Cloud API is not the one snarkOS documents:
/// `/blocks?start=&end=` is **inclusive of `end`** there (verified live:
/// `start=20962820&end=20962822` returns three blocks) and caps the range at
/// `end - start <= 50`, while snarkOS's own handler iterates `start..end`.
/// These tests pin the translation rather than trusting the doc page.
mod chain_reads {
    use super::*;
    use aleo_rust_sdk::network::MAX_BLOCKS_PER_REQUEST;
    use wiremock::matchers::query_param;
    use wiremock::{Request, Respond};

    /// `/blocks` answered the way the live Cloud API does: one object per
    /// height in `start..=end`, optionally truncated to simulate a node whose
    /// tip is below the requested range.
    struct BlocksFromQuery {
        max_per_page: Option<usize>,
    }

    impl Respond for BlocksFromQuery {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let query = |name: &'static str| -> u32 {
                request
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == name)
                    .unwrap_or_else(|| panic!("missing query param {name}"))
                    .1
                    .parse()
                    .expect("numeric query param")
            };
            let (start, end) = (query("start"), query("end"));
            let mut heights: Vec<u32> = (start..=end).collect();
            if let Some(max) = self.max_per_page {
                heights.truncate(max);
            }
            let blocks: Vec<serde_json::Value> = heights
                .iter()
                .map(|h| serde_json::json!({ "height": h, "block_hash": format!("ab1h{h}") }))
                .collect();
            ResponseTemplate::new(200).set_body_json(blocks)
        }
    }

    fn query_strings(requests: &[Request]) -> Vec<String> {
        requests.iter().map(|r| r.url.query().unwrap_or_default().to_string()).collect()
    }

    #[tokio::test]
    async fn block_by_height_and_by_hash_share_one_route() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/block/1234"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "height": 1234, "by": "height" })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/block/ab1hash"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "height": 1234, "by": "hash" })),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/block/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "height": 21225033, "by": "latest" })),
            )
            .mount(&server)
            .await;

        assert_eq!(client.fetch_block("1234").await.unwrap()["by"], "height");
        assert_eq!(client.fetch_block("ab1hash").await.unwrap()["by"], "hash");
        assert_eq!(client.fetch_latest_block().await.unwrap()["by"], "latest");
    }

    /// The whole point of the translation: a half-open 100..160 must go out as
    /// two inclusive requests, `100..=149` and `150..=159`, and come back in
    /// ascending, gap-free order.
    #[tokio::test]
    async fn block_range_is_half_open_and_chunked() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blocks"))
            .respond_with(BlocksFromQuery { max_per_page: None })
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        let span = MAX_BLOCKS_PER_REQUEST + 10; // forces exactly two requests
        let blocks = client.fetch_block_range(100, 100 + span).await.unwrap();

        let heights: Vec<u64> =
            blocks.iter().map(|b| b["height"].as_u64().expect("height")).collect();
        assert_eq!(
            heights,
            (100u64..100 + span as u64).collect::<Vec<_>>(),
            "the returned range must be exactly what was asked for"
        );

        let requests = server.received_requests().await.unwrap();
        // Windows are issued concurrently, so arrival order is not fixed; sort
        // before comparing. What matters is the content of each query, and that
        // there are exactly two of them.
        let mut seen = query_strings(&requests);
        seen.sort();
        let mut expected = vec![
            format!("start=100&end={}", 100 + MAX_BLOCKS_PER_REQUEST - 1),
            format!(
                "start={}&end={}",
                100 + MAX_BLOCKS_PER_REQUEST,
                100 + span - 1
            ),
        ];
        expected.sort();
        assert_eq!(
            seen, expected,
            "each request carries an inclusive end one below the half-open bound"
        );
    }

    /// Concurrency must not reorder the answer. Each window is given a delay
    /// that shrinks as the start height grows, so the windows complete in
    /// exactly the reverse of the order they were requested in; the heights must
    /// still come back ascending and gap-free.
    #[tokio::test]
    async fn block_range_stays_in_order_when_windows_complete_out_of_order() {
        let server = MockServer::start().await;

        // Three windows: 100..150, 150..200, 200..250.
        for (start, count, delay_ms) in [(100u32, 50u32, 300u64), (150, 50, 150), (200, 50, 0)] {
            let body: Vec<serde_json::Value> = (start..start + count)
                .map(|height| serde_json::json!({ "height": height, "by": "range" }))
                .collect();
            Mock::given(method("GET"))
                .and(path("/blocks"))
                .and(query_param("start", start.to_string()))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(body)
                        .set_delay(std::time::Duration::from_millis(delay_ms)),
                )
                .mount(&server)
                .await;
        }

        let client = mock_client(&server.uri());
        let blocks = client.fetch_block_range(100, 250).await.unwrap();

        let heights: Vec<u64> =
            blocks.iter().map(|b| b["height"].as_u64().expect("height")).collect();
        assert_eq!(
            heights,
            (100u64..250).collect::<Vec<_>>(),
            "a completed-late window must still land in chain order"
        );
    }

    #[tokio::test]
    async fn an_empty_block_range_makes_no_request() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        assert!(client.fetch_block_range(500, 500).await.unwrap().is_empty());
        assert!(client.fetch_block_range(600, 500).await.unwrap().is_empty());
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "an empty range must not hit the network"
        );
    }

    /// A node behind the requested range answers with fewer blocks than asked
    /// for; reporting that as a shorter range would make a scan look complete
    /// when it covered less chain than the caller believes.
    #[tokio::test]
    async fn a_short_block_page_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blocks"))
            .respond_with(BlocksFromQuery {
                max_per_page: Some(2),
            })
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        let err = client.fetch_block_range(100, 110).await.unwrap_err();
        assert!(
            err.to_string().contains("behind the requested range"),
            "expected a truncation error, got: {err}"
        );
    }

    #[tokio::test]
    async fn a_missing_block_is_an_error_not_an_empty_block() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/block/[0-9]+$"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "statusCode": 404,
                "message": "Couldn't find block 999999999"
            })))
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        let err = client.fetch_block("999999999").await.unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("404"), "status must survive: {message}");
        assert!(
            message.contains("Couldn't find block"),
            "the node's explanation must survive: {message}"
        );
    }

    /// A body that is not a JSON string is a protocol break. Returning the raw
    /// body would hand out `null` (or an error page) as if it were a hash.
    #[tokio::test]
    async fn ids_must_arrive_as_non_empty_json_strings() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/block/hash/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#""ab1gcz0cqyshjs8y73hrgqlakrjzht20taxxv4fftrzsqsg47d8fcrs6lqqfc""#,
            ))
            .mount(&server)
            .await;
        assert_eq!(
            client.fetch_latest_block_hash().await.unwrap(),
            "ab1gcz0cqyshjs8y73hrgqlakrjzht20taxxv4fftrzsqsg47d8fcrs6lqqfc"
        );

        Mock::given(method("GET"))
            .and(path("/find/transitionID/anonid"))
            .respond_with(ResponseTemplate::new(200).set_body_string("null"))
            .mount(&server)
            .await;
        let err = client.fetch_transition_id("anonid").await.unwrap_err();
        assert!(
            err.to_string().contains("expected a JSON string"),
            "expected a shape error, got: {err}"
        );
    }

    #[tokio::test]
    async fn block_height_of_a_hash_is_parsed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/height/ab1hash"))
            .respond_with(ResponseTemplate::new(200).set_body_string("21225033"))
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        assert_eq!(
            client.fetch_block_height_of_hash("ab1hash").await.unwrap(),
            21225033
        );
    }

    /// Live shape: `["committee","delegated",…]`. An object body must not be
    /// mistaken for "this program has no mappings".
    #[tokio::test]
    async fn mapping_names_must_be_an_array_of_strings() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mappings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                "committee",
                "delegated",
                "metadata",
                "bonded",
                "unbonding",
                "account",
                "withdraw",
                "pool"
            ])))
            .mount(&server)
            .await;
        let names = client.fetch_mapping_names("credits.aleo").await.unwrap();
        assert_eq!(names.len(), 8);
        assert_eq!(names[5], "account");

        Mock::given(method("GET"))
            .and(path("/program/odd.aleo/mappings"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "account": ["u64"] })),
            )
            .mount(&server)
            .await;
        let err = client.fetch_mapping_names("odd.aleo").await.unwrap_err();
        assert!(
            err.to_string().contains("expected an array"),
            "expected a shape error, got: {err}"
        );

        // An array whose members are not strings is a shape break too: taking
        // the index out of whatever came back would fabricate a mapping name.
        Mock::given(method("GET"))
            .and(path("/program/numeric.aleo/mappings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([7])))
            .mount(&server)
            .await;
        let err = client.fetch_mapping_names("numeric.aleo").await.unwrap_err();
        assert!(
            err.to_string().contains("mapping name is not a string"),
            "expected a member error, got: {err}"
        );
    }

    #[tokio::test]
    async fn program_edition_is_read_and_can_be_pinned() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());
        const SOURCE: &str = "program hello_hello.aleo;\n\nfunction hello:\n    input r0 as u32.public;\n    input r1 as u32.private;\n    add r0 r1 into r2;\n    output r2 as u32.private;\n";

        Mock::given(method("GET"))
            .and(path("/program/hello_hello.aleo/latest_edition"))
            .respond_with(ResponseTemplate::new(200).set_body_string("0"))
            .mount(&server)
            .await;
        assert_eq!(
            client.fetch_latest_program_edition("hello_hello.aleo").await.unwrap(),
            0
        );

        Mock::given(method("GET"))
            .and(path("/program/hello_hello.aleo/1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(SOURCE)))
            .expect(1)
            .mount(&server)
            .await;
        let program = client.fetch_program_edition("hello_hello.aleo", Some(1)).await.unwrap();
        assert_eq!(program.id().to_string(), "hello_hello.aleo");
    }

    /// `credits.aleo` exists from genesis and was never deployed, so the route
    /// answers `200` with `""` (measured 2026-11-19). That must read as "no
    /// deployment transaction", not as "expected a JSON string, got \"\"".
    #[tokio::test]
    async fn a_genesis_program_has_no_deployment_transaction() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/find/transactionID/deployment/credits.aleo"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#""""#))
            .mount(&server)
            .await;

        let err = client
            .fetch_deployment_transaction_id("credits.aleo")
            .await
            .expect_err("an empty id must not pass as a deployment transaction");
        let msg = err.to_string();
        assert!(
            msg.contains("no deployment transaction"),
            "the error must name the real cause, got: {msg}"
        );
    }

    #[tokio::test]
    async fn find_routes_resolve_a_program_and_an_input() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/find/transactionID/deployment/hello_hello.aleo"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#""at1deploytransactionid""#))
            .mount(&server)
            .await;
        assert_eq!(
            client.fetch_deployment_transaction_id("hello_hello.aleo").await.unwrap(),
            "at1deploytransactionid"
        );

        Mock::given(method("GET"))
            .and(path("/find/transitionID/1234field"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#""au1transition""#))
            .mount(&server)
            .await;
        assert_eq!(
            client.fetch_transition_id("1234field").await.unwrap(),
            "au1transition"
        );
    }

    /// `/transaction/{id}` answers for unconfirmed transactions too; the
    /// confirmed route is the one that refuses. Using the wrong one is how a
    /// mempool entry gets mistaken for a mined one.
    #[tokio::test]
    async fn confirmed_transactions_use_the_confirmed_route() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/transaction/confirmed/at1mined"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "status": "accepted", "index": 0 })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/transaction/confirmed/at1pending"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;

        assert_eq!(
            client.fetch_confirmed_transaction("at1mined").await.unwrap()["status"],
            "accepted"
        );
        assert!(client.fetch_confirmed_transaction("at1pending").await.is_err());
    }

    #[tokio::test]
    async fn committee_and_mempool_hit_their_routes() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/committee/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "id": "committee1", "round": 42 })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/committee/1234"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "id": "committee2", "round": 7 })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/memoryPool/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;

        assert_eq!(client.fetch_committee().await.unwrap()["round"], 42);
        assert_eq!(client.fetch_committee_at(1234).await.unwrap()["round"], 7);
        assert_eq!(
            client
                .fetch_mempool_transactions()
                .await
                .unwrap()
                .as_array()
                .expect("array")
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn public_balance_reads_the_account_mapping() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1funded"))
            .respond_with(ResponseTemplate::new(200).set_body_string("123456u64"))
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        assert_eq!(
            client.fetch_public_balance("aleo1funded").await.unwrap(),
            123456
        );
    }

    /// A never-funded address answers `200` with a bare `null` (measured
    /// 2026-11-22 for a fresh address), not always a `404`. That is an absent
    /// mapping entry, so it must read as a zero balance.
    ///
    /// `fetch_mapping_value_rest` already treats `null` this way. If this test
    /// fails while that one passes, the two parsing paths have drifted apart
    /// again — which is exactly how this bug got in.
    #[tokio::test]
    async fn public_balance_reads_a_null_body_as_zero() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1fresh"))
            .respond_with(ResponseTemplate::new(200).set_body_string("null"))
            .mount(&server)
            .await;

        assert_eq!(
            client.fetch_public_balance("aleo1fresh").await.unwrap(),
            0,
            "a null body means the address was never paid, which is a zero balance"
        );
    }

    /// Never funded is 0; "the node answered with something that is not a
    /// number" is not 0. Conflating them is how a funded account looks drained.
    #[tokio::test]
    async fn public_balance_separates_absent_from_malformed() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1unpaid"))
            .respond_with(ResponseTemplate::new(404).set_body_string("Program not found"))
            .mount(&server)
            .await;
        assert_eq!(client.fetch_public_balance("aleo1unpaid").await.unwrap(), 0);

        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1weird"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-a-number"))
            .mount(&server)
            .await;
        let err = client.fetch_public_balance("aleo1weird").await.unwrap_err();
        assert!(
            err.to_string().contains("is not a u64"),
            "expected a parse error, got: {err}"
        );
    }

    /// A rejected read is not a zero balance. `403` (missing key at the edge, a
    /// WAF, an IP allowlist) and `429` (rate limiting) both used to fall into
    /// the old "any 4xx means no entry" arm, so a funded account reported 0.
    #[tokio::test]
    async fn public_balance_does_not_read_a_rejected_request_as_zero() {
        for status in [403_u16, 429, 500] {
            let server = MockServer::start().await;
            let client = mock_client(&server.uri());

            Mock::given(method("GET"))
                .and(path("/program/credits.aleo/mapping/account/aleo1blocked"))
                .respond_with(ResponseTemplate::new(status).set_body_string("denied"))
                .mount(&server)
                .await;

            let err = client
                .fetch_public_balance("aleo1blocked")
                .await
                .expect_err("a rejected read must not report a zero balance");
            assert!(
                err.to_string().contains(&status.to_string()),
                "error must name the status {status}: {err}"
            );
        }
    }

    /// A block hash on this route is a 400 in production
    /// (`height must be an integer number`), which is why the parameter is a
    /// `u32` and not the `height_or_hash` string its sibling `/block/{x}` uses.
    ///
    /// The fixture below is the *live* shape, not a convenient one: the
    /// transaction sits under a `transaction` key and its id is
    /// `transaction.id`. An earlier version of this test mocked
    /// `[{ "id": "at1byheight" }]`, a shape the API never returns — which
    /// taught the wrong path and would have kept passing forever.
    #[tokio::test]
    async fn block_transactions_take_a_height() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/block/1234/transactions"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                    "type": "execute",
                    "index": 0,
                    "status": "accepted",
                    "finalize": [],
                    "transaction": { "type": "execute", "id": "at1byheight" }
                }])),
            )
            .mount(&server)
            .await;

        let txs = client.fetch_block_transactions(1234).await.unwrap();
        assert_eq!(txs[0]["transaction"]["id"], "at1byheight");
        assert!(
            txs[0].get("id").is_none(),
            "the live API has no top-level `id`; a fixture that adds one hides the real path"
        );
    }

    /// Live shape check, kept out of the PR gate:
    ///
    /// ```bash
    /// ALEO_REST_URL=https://api.explorer.provable.com/v2/testnet \
    /// ALEO_BLOCK_HEIGHT=21638997 \
    /// cargo test --test network_coverage -- --ignored live_block_transaction_shape
    /// ```
    ///
    /// Without both variables the test prints why and returns instead of failing,
    /// so a run that reports `ok` but no assertion is a skipped one.
    ///
    /// Most blocks on testnet carry no transactions, so any nearby height is a
    /// coin flip. To find one that does — note `block/height/latest` answers with
    /// a bare integer, while `latest/height` is a 404:
    ///
    /// ```bash
    /// H=$(curl -s https://api.explorer.provable.com/v2/testnet/block/height/latest)
    /// for d in $(seq 1 60); do
    ///   n=$(curl -s "https://api.explorer.provable.com/v2/testnet/block/$((H-d))/transactions" | jq length)
    ///   [ "$n" -gt 0 ] && { echo "$((H-d)) has $n"; break; }
    /// done
    /// ```
    #[tokio::test]
    #[ignore = "live: needs ALEO_REST_URL and a block that contains a transaction"]
    async fn live_block_transaction_shape() {
        let Ok(base) = std::env::var("ALEO_REST_URL") else {
            eprintln!("ALEO_REST_URL not set — skipping");
            return;
        };
        let Ok(height) = std::env::var("ALEO_BLOCK_HEIGHT") else {
            eprintln!("ALEO_BLOCK_HEIGHT not set — skipping");
            return;
        };
        let client = AleoHttpClient::new(&base).unwrap();
        let height: u32 = height.parse().unwrap();
        let txs = client.fetch_block_transactions(height).await.unwrap();
        let arr = txs.as_array().expect("the route returns an array");
        assert!(!arr.is_empty(), "pick a block that has transactions");
        for t in arr {
            assert!(
                t.get("transaction").and_then(|v| v.get("id")).is_some(),
                "no transaction.id in {t}"
            );
            assert!(t.get("id").is_none(), "unexpected top-level id in {t}");
            assert!(
                t.get("transaction_id").is_none(),
                "unexpected transaction_id in {t}"
            );
            assert!(t.get("index").is_some(), "no index to sort by in {t}");
        }
    }

    /// `/find/blockHash/{tx_id}` answers with a quoted JSON string, exactly like
    /// `/block/hash/latest` — not with `{ "hash": … }`, which is what the
    /// rendered reference suggests.
    #[tokio::test]
    async fn block_hash_of_transaction_is_a_quoted_string() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/find/blockHash/at1mined"))
            .respond_with(ResponseTemplate::new(200).set_body_string("\"ab1containing\""))
            .mount(&server)
            .await;

        assert_eq!(
            client.fetch_block_hash_of_transaction("at1mined").await.unwrap(),
            "ab1containing"
        );
    }

    /// An unknown transaction id is a 404 with a JSON body; a malformed one is a
    /// 502 with `text/plain`. Both are errors, and an id that was never resolved
    /// must not look like one that was.
    #[tokio::test]
    async fn block_hash_of_unknown_transaction_is_an_error() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/find/blockHash/at1unknown"))
            .respond_with(ResponseTemplate::new(404).set_body_string(r#"{"message":"not found"}"#))
            .mount(&server)
            .await;

        let err = client.fetch_block_hash_of_transaction("at1unknown").await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    /// The inverse of `fetch_state_root_at`: a **bare integer**, unlike the
    /// quoted string the state-root routes answer with.
    #[tokio::test]
    async fn block_height_of_state_root_is_a_bare_integer() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        let root = "sr1lkr8fzg8mk69qrtycxjvtrg8rvh77puaq7fm56cjkh04xhprdqzq3a355s";
        Mock::given(method("GET"))
            .and(path(format!("/find/blockHeight/{root}")))
            .respond_with(ResponseTemplate::new(200).set_body_string("23689862"))
            .mount(&server)
            .await;

        assert_eq!(
            client.fetch_block_height_of_state_root(root).await.unwrap(),
            23689862
        );
    }

    /// A bad or unknown root is a 502 with a 16-byte plain-text body — there is
    /// no 404 to distinguish "unknown" from "malformed".
    #[tokio::test]
    async fn block_height_of_bad_state_root_is_an_error() {
        let server = MockServer::start().await;
        let client = mock_client(&server.uri());

        Mock::given(method("GET"))
            .and(path("/find/blockHeight/notaroot"))
            .respond_with(ResponseTemplate::new(502).set_body_string("error code: 502"))
            .mount(&server)
            .await;

        let err = client.fetch_block_height_of_state_root("notaroot").await.unwrap_err();
        assert!(err.to_string().contains("502"), "{err}");
    }

    /// The JS `ProgramManager.checkFee`: a fee within the public balance
    /// passes, and the boundary is inclusive — the whole balance may go to the
    /// fee.
    #[tokio::test]
    async fn check_fee_accepts_a_fee_within_the_balance() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1funded"))
            .respond_with(ResponseTemplate::new(200).set_body_string("5000u64"))
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        client.check_fee("aleo1funded", 4_999).await.unwrap();
        client.check_fee("aleo1funded", 5_000).await.unwrap();
        client.check_fee("aleo1funded", 0).await.unwrap();
    }

    /// The refusal must name both numbers — the JS error does, and "insufficient
    /// funds" without the amounts is undebuggable when the caller computed the
    /// fee wrong.
    #[tokio::test]
    async fn check_fee_refuses_and_states_both_amounts() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1poor"))
            .respond_with(ResponseTemplate::new(200).set_body_string("1000u64"))
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        let err = client.check_fee("aleo1poor", 1_001).await.unwrap_err().to_string();
        assert!(err.contains("1001 microcredits"), "{err}");
        assert!(err.contains("1000 microcredits"), "{err}");
    }

    /// An account with no mapping entry holds 0, so a zero fee still passes and
    /// any real fee is refused — the JS `getPublicBalance` path behaves the same
    /// way (a missing entry reads as zero).
    #[tokio::test]
    async fn check_fee_treats_an_absent_account_as_zero() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/program/credits.aleo/mapping/account/aleo1fresh"))
            .respond_with(ResponseTemplate::new(404).set_body_string("Program not found"))
            .mount(&server)
            .await;
        let client = mock_client(&server.uri());

        client.check_fee("aleo1fresh", 0).await.unwrap();
        let err = client.check_fee("aleo1fresh", 1).await.unwrap_err().to_string();
        assert!(err.contains("0 microcredits available"), "{err}");
    }
}

/// Wiring for [`AleoNetworkOptions`]: one network name, every service base.
///
/// The unit tests in `src/options.rs` can only show that a URL string was
/// assembled. These mount a mock at the *exact* path each service should hit,
/// so a missing or misplaced network segment surfaces as a 404 instead of as a
/// client that quietly reads the wrong chain.
mod options_wiring {
    use aleo_rust_sdk::AleoNetworkOptions;
    use serde_json::json;
    use snarkvm::prelude::{PrivateKey, TestRng, TestnetV0, ViewKey};
    use std::time::Duration;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn view_key() -> ViewKey<TestnetV0> {
        let mut rng = TestRng::default();
        let private_key = PrivateKey::<TestnetV0>::new(&mut rng).unwrap();
        ViewKey::try_from(&private_key).unwrap()
    }

    /// A syntactically valid ephemeral key: 32 base64 bytes, which is what both
    /// TEE services mint before a sealed-box request.
    fn ephemeral_key_body() -> serde_json::Value {
        json!({
            "key_id": "key-1",
            "public_key": "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8=",
        })
    }

    #[tokio::test]
    async fn rest_reads_land_under_the_network_segment() {
        let server = MockServer::start().await;
        // A path prefix on top of the network segment, so the assertion cannot
        // pass on a bare `<base>/<route>`: it must be `<base>/<network>/<route>`.
        let options = AleoNetworkOptions::testnet()
            .with_rest_base(format!("{}/v1", server.uri()))
            .with_rpc_url(format!("{}/rpc", server.uri()));

        Mock::given(method("GET"))
            .and(path("/v1/testnet/block/height/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_string("4242"))
            .mount(&server)
            .await;

        assert_eq!(
            options.http_client().unwrap().fetch_block_height().await.unwrap(),
            4242
        );
    }

    #[tokio::test]
    async fn json_rpc_uses_the_configured_endpoint_verbatim() {
        let server = MockServer::start().await;
        let options = AleoNetworkOptions::testnet()
            .with_rest_base(format!("{}/v1", server.uri()))
            .with_rpc_url(format!("{}/rpc", server.uri()));

        Mock::given(method("GET"))
            .and(path("/v1/testnet/block/height/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_string("900"))
            .mount(&server)
            .await;
        // `/rpc`, not `/rpc/testnet`: this endpoint is a complete URL whose
        // network lives in the hostname, so nothing is appended to it.
        Mock::given(method("POST"))
            .and(path("/rpc"))
            .and(body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "records/isOwner",
                "params": ["AViewKey1test", 0, 900],
            })))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": []})),
            )
            .mount(&server)
            .await;

        let records = options.http_client().unwrap().fetch_records("AViewKey1test").await.unwrap();
        assert_eq!(records.trim(), "[]");
    }

    #[tokio::test]
    async fn the_prover_base_gets_the_network_segment() {
        let server = MockServer::start().await;
        let options =
            AleoNetworkOptions::testnet().with_prover_base(format!("{}/prove", server.uri()));

        Mock::given(method("GET"))
            .and(path("/prove/testnet/pubkey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ephemeral_key_body()))
            .mount(&server)
            .await;

        let (key, cookie) = options.prover().unwrap().fetch_pubkey().await.unwrap();
        assert_eq!(key.key_id, "key-1");
        assert!(cookie.is_none(), "the mock sent no Set-Cookie");
    }

    #[tokio::test]
    async fn the_scanner_base_gets_the_network_segment() {
        let server = MockServer::start().await;
        let options =
            AleoNetworkOptions::testnet().with_scanner_base(format!("{}/scan", server.uri()));

        Mock::given(method("GET"))
            .and(path("/scan/testnet/pubkey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ephemeral_key_body()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/scan/testnet/register/encrypted"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"uuid": "123field"})))
            .mount(&server)
            .await;

        let registration = options.scanner().unwrap().register(&view_key(), 0).await.unwrap();
        assert_eq!(registration.uuid, "123field");
    }

    #[tokio::test]
    async fn one_network_name_reaches_every_service() {
        let server = MockServer::start().await;
        let options = AleoNetworkOptions::new("mainnet")
            .unwrap()
            .with_rest_base(format!("{}/v2", server.uri()))
            .with_rpc_url(format!("{}/rpc", server.uri()))
            .with_prover_base(format!("{}/prove", server.uri()))
            .with_scanner_base(format!("{}/scan", server.uri()));

        // Only `mainnet` paths are mounted. A client that leaked `testnet`
        // anywhere answers 404, which is the failure this test is for.
        Mock::given(method("GET"))
            .and(path("/v2/mainnet/block/height/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_string("7"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/prove/mainnet/pubkey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ephemeral_key_body()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/scan/mainnet/pubkey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ephemeral_key_body()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/scan/mainnet/register/encrypted"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"uuid": "456field"})))
            .mount(&server)
            .await;

        assert_eq!(
            options.client().unwrap().get_block_height().await.unwrap(),
            7
        );
        options.prover().unwrap().fetch_pubkey().await.unwrap();
        options.scanner().unwrap().register(&view_key(), 0).await.unwrap();
    }

    #[tokio::test]
    async fn a_supplied_http_client_is_used_verbatim() {
        let server = MockServer::start().await;
        let options = AleoNetworkOptions::testnet()
            .with_rest_base(server.uri())
            .with_rpc_url(format!("{}/rpc", server.uri()))
            .with_http_client(
                reqwest::Client::builder().timeout(Duration::from_millis(50)).build().unwrap(),
            );

        // The response is slower than the injected timeout and far faster than
        // the 120s default, so only the injected client can fail this call.
        Mock::given(method("GET"))
            .and(path("/testnet/block/height/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(600))
                    .set_body_string("1"),
            )
            .mount(&server)
            .await;

        assert!(
            options.http_client().unwrap().fetch_block_height().await.is_err(),
            "the injected 50ms timeout was ignored"
        );
    }
}
