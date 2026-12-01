//! Async REST + JSON-RPC transport for Aleo nodes.
//!
//! See [`super`] for the endpoint map and for the two Merkle-query types that
//! live alongside this client.

use anyhow::{Context, Result};
use serde_json::Value;
use snarkvm::prelude::{Network, Program, TestnetV0};
use std::str::FromStr;

use super::BROWSER_UA;
use crate::options::TESTNET_JSON_RPC_URL;

/// Polling schedule for [`AleoHttpClient::wait_for_confirmation_with`].
#[derive(Clone, Copy, Debug)]
pub struct ConfirmationPoll {
    /// Maximum number of checks.
    pub attempts: u32,
    /// Delay between checks. Not applied after the final attempt.
    pub interval: std::time::Duration,
}

impl Default for ConfirmationPoll {
    /// The production schedule: 30 checks, 5 seconds apart (~145s worst case).
    fn default() -> Self {
        Self {
            attempts: 30,
            interval: std::time::Duration::from_secs(5),
        }
    }
}

/// The `status` of a `/transaction/confirmed/{id}` body, if it has the shape
/// this SDK expects.
///
/// The endpoint only answers for transactions that are already in a block, so a
/// 2xx is the signal; requiring a non-empty `status` string on top of it is a
/// shape check, so that a proxy's 200 error page cannot be mistaken for a mined
/// transaction. A false positive here cannot be undone by waiting, a false
/// negative can.
///
/// # The status domain
///
/// `snarkvm-ledger-block`'s `ConfirmedTransaction` serialiser emits only
/// `accepted` or `rejected`, and its deserialiser fails on every other value, so
/// a node cannot produce a third status. Callers nevertheless match `accepted`
/// explicitly instead of treating "not `rejected`" as success.
///
/// # Why not `block_hash`
///
/// Until 0.11.x this looked for a top-level `block_hash` on `/transaction/{id}`.
/// Provable's v2 API answers that route with a bare transaction
/// (`type`/`id`/`execution`/`fee`) and never includes `block_hash` — verified
/// against both `mainnet` and `testnet`, on both `api.provable.com` and
/// `api.explorer.provable.com`, for mined transactions. The mock tests had
/// invented the field, so the check passed in CI and timed out against the real
/// network every single time.
fn confirmation_status(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("status")?
        .as_str()
        .filter(|status| !status.is_empty())
        .map(str::to_owned)
}

/// Turn the `/transaction/broadcast` body into a transaction id.
///
/// The success body is a JSON *string*, so the quotes come off. A body that
/// still looks like JSON after that (`{…}`, `[…]`, `null`) or carries whitespace
/// inside is not an id; guessing at it only moves the failure downstream, where
/// it surfaces as a timeout on a transaction that was never named correctly. The
/// whole body is kept in the error so the node's own words stay visible.
fn decode_tx_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let id = trimmed.trim_matches('"').trim();
    if id.is_empty() {
        anyhow::bail!(
            "broadcast returned no transaction id: {}",
            crate::hosted::truncate(trimmed)
        );
    }
    // `null` is what a node returns when it accepted the request but has no id
    // to hand back. Taken as a literal id it becomes a 404-polling loop against
    // `/transaction/confirmed/null` that only ends as a misleading timeout.
    if id.eq_ignore_ascii_case("null")
        || id.starts_with('{')
        || id.starts_with('[')
        || id.contains(char::is_whitespace)
    {
        anyhow::bail!(
            "broadcast returned something that is not a transaction id: {}",
            crate::hosted::truncate(trimmed)
        );
    }
    Ok(id.to_string())
}

/// HTTP client with browser-like headers for Aleo network interaction.
///
/// # Proxy
///
/// A client from [`AleoHttpClient::new`] follows the proxy environment:
/// `HTTP_PROXY` routes `http://` targets, `HTTPS_PROXY` routes `https://`
/// targets (every Aleo endpoint is https), `ALL_PROXY` covers a scheme whose own
/// variable is unset, and `NO_PROXY` lists hosts that must be reached directly.
/// Both upper- and lower-case spellings are read. An injected client
/// ([`AleoHttpClient::with_http`]) keeps whatever routing its own builder was
/// given instead.
#[derive(Clone, Debug)]
pub struct AleoHttpClient {
    /// Base URL for REST endpoints (e.g. `https://api.explorer.provable.com/v2/testnet`)
    pub base_url: String,
    /// JSON-RPC endpoint (e.g. `https://testnetbeta.aleorpc.com`)
    rpc_url: String,
    inner: reqwest::Client,
}

/// The scheme a proxy rule governs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyScope {
    /// `http://` targets only.
    Http,
    /// `https://` targets only.
    Https,
}

/// One proxy rule: which targets it governs, and how to reach the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyRule {
    scope: ProxyScope,
    url: String,
}

/// Map proxy environment values onto rules, with curl's precedence.
///
/// `HTTP_PROXY` governs only `http://` targets and `HTTPS_PROXY` only
/// `https://` ones; `ALL_PROXY` is the fallback for a scheme whose own variable
/// is unset. Empty and whitespace-only values are ignored — a blank rule would
/// send traffic nowhere while looking configured.
///
/// Kept apart from the builder so the mapping is testable without mutating
/// process-global environment variables.
fn proxy_rules(http: Option<&str>, https: Option<&str>, all: Option<&str>) -> Vec<ProxyRule> {
    fn cleaned(value: Option<&str>) -> Option<String> {
        value.map(str::trim).filter(|value| !value.is_empty()).map(str::to_owned)
    }

    let http = cleaned(http);
    let https = cleaned(https);
    let all = cleaned(all);

    let mut rules = Vec::new();
    if let Some(url) = http.or(all.clone()) {
        rules.push(ProxyRule {
            scope: ProxyScope::Http,
            url,
        });
    }
    if let Some(url) = https.or(all) {
        rules.push(ProxyRule {
            scope: ProxyScope::Https,
            url,
        });
    }
    rules
}

/// First non-empty value among `names`, in the order given.
fn first_env(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .filter(|value| !value.trim().is_empty())
}

/// Whether certificate verification was explicitly disabled via `ALEO_INSECURE_TLS`.
fn insecure_tls_enabled() -> bool {
    std::env::var("ALEO_INSECURE_TLS")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

/// Build the HTTP client every REST read uses.
///
/// Extracted so that [`AleoNetworkOptions`](crate::AleoNetworkOptions) can hand
/// out the same configuration — TLS and proxy handling below must not be
/// re-implemented by a second constructor, because the copy that drifts is the
/// one that keeps signing transactions while quietly skipping verification.
pub(crate) fn default_http_client() -> Result<reqwest::Client> {
    let http_proxy = first_env(&["HTTP_PROXY", "http_proxy"]);
    let https_proxy = first_env(&["HTTPS_PROXY", "https_proxy"]);
    let all_proxy = first_env(&["ALL_PROXY", "all_proxy"]);

    build_http_client(
        http_proxy.as_deref(),
        https_proxy.as_deref(),
        all_proxy.as_deref(),
        reqwest::NoProxy::from_env(),
    )
}

/// Assemble the client from already-resolved proxy inputs.
///
/// Registering any proxy rule disables reqwest's own environment handling, so
/// this function has to be the single place that decides routing: `HTTP_PROXY`
/// never governs `https://` (curl behaves the same), and `NO_PROXY` must be
/// attached to every rule or the hosts it lists would be sent to the proxy.
fn build_http_client(
    http_proxy: Option<&str>,
    https_proxy: Option<&str>,
    all_proxy: Option<&str>,
    no_proxy: Option<reqwest::NoProxy>,
) -> Result<reqwest::Client> {
    // Set here rather than per request so every consumer of the shared client
    // gets it, including `ReqwestKeyTransport`, which downloads key bytes
    // without building a header map of its own — and whose documented contract
    // is that the client "sends the browser-like User-Agent some key hosts
    // require". `AleoHttpClient` still sets it per request, because a caller
    // may inject its own client through `with_http`.
    let mut builder = reqwest::Client::builder()
        .user_agent(BROWSER_UA)
        .http1_only()
        .timeout(std::time::Duration::from_secs(120));

    // Certificate verification is ON by default. Behind a corporate TLS
    // intercepting proxy you can opt out with ALEO_INSECURE_TLS=1 — but
    // never disable it silently: this client signs and broadcasts
    // transactions, so a MITM can steal funds.
    if insecure_tls_enabled() {
        tracing::warn!("ALEO_INSECURE_TLS is set — TLS certificate verification is DISABLED");
        builder = builder.danger_accept_invalid_certs(true);
    }

    // Every Aleo endpoint is `https://`, so `Proxy::http` alone — which
    // intercepts only `http://` — leaves proxy-configured users going direct
    // without saying so. Each variable therefore gets the rule for its own
    // scheme.
    for rule in proxy_rules(http_proxy, https_proxy, all_proxy) {
        let proxy = match rule.scope {
            ProxyScope::Http => reqwest::Proxy::http(&rule.url),
            ProxyScope::Https => reqwest::Proxy::https(&rule.url),
        };
        match proxy {
            Ok(proxy) => builder = builder.proxy(proxy.no_proxy(no_proxy.clone())),
            // A typo in the variable must not take the whole client down: warn
            // and continue without that rule, the way curl ignores a bad proxy.
            Err(error) => {
                tracing::warn!(proxy = %rule.url, "ignoring an unusable proxy URL: {error}");
            }
        }
    }

    builder.build().context("Failed to build HTTP client")
}

/// A `GET` whose body was read. The two arms are the two meanings of a missing
/// value: `404` is "this resource is not here", everything else non-2xx is a
/// fault. Keeping the `404` body lets the caller quote the node's explanation.
enum FetchedBody {
    /// A 2xx body, already checked to be non-empty.
    Value(String),
    /// A `404`, with whatever the node wrote in the body.
    NotFound(String),
}

impl AleoHttpClient {
    /// Create a new client pointing at an Aleo node (default RPC endpoint).
    ///
    /// # Errors
    ///
    /// Fails when the default HTTP client cannot be built.
    pub fn new(base_url: &str) -> Result<Self> {
        Self::new_with_rpc(base_url, TESTNET_JSON_RPC_URL)
    }

    /// Create a client with a custom RPC URL (useful for testing with wiremock).
    ///
    /// # Errors
    ///
    /// Fails when the default HTTP client cannot be built.
    pub fn new_with_rpc(base_url: &str, rpc_url: &str) -> Result<Self> {
        Ok(Self::with_http(base_url, rpc_url, default_http_client()?))
    }

    /// Create a client around an already-built [`reqwest::Client`].
    ///
    /// Lets a caller share one connection pool (and one timeout) with the rest
    /// of an application instead of keeping a pool per SDK client — see
    /// [`AleoNetworkOptions::with_http_client`](crate::AleoNetworkOptions::with_http_client).
    pub fn with_http(base_url: &str, rpc_url: &str, inner: reqwest::Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            inner,
        }
    }

    fn headers() -> reqwest::header::HeaderMap {
        use reqwest::header::{ACCEPT, HeaderValue, USER_AGENT};
        let mut h = reqwest::header::HeaderMap::new();
        // Static literals go through `from_static`: no runtime parsing, no
        // `unwrap()`. `parse().unwrap()` on a constant is a latent panic that
        // a future edit to the constant would turn into a crash.
        h.insert(USER_AGENT, HeaderValue::from_static(BROWSER_UA));
        h.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/plain, */*"),
        );
        h
    }

    /// JSON headers (`Content-Type: application/json`) — required by both the
    /// JSON-RPC POST and the broadcast POST.
    fn json_headers() -> reqwest::header::HeaderMap {
        let mut headers = Self::headers();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        headers
    }

    /// Helper: JSON-RPC POST call.
    async fn json_rpc(&self, method: &str, params: Vec<Value>) -> Result<Value> {
        self.json_rpc_with("JSON-RPC", method, Value::Array(params)).await
    }

    /// POST one JSON-RPC request and return its `result`.
    ///
    /// The single implementation of the call: body, status, parse, the `error`
    /// arm and the `result` extraction. `label` names the request in every
    /// message. Two copies of this existed (`json_rpc` and the `records/all`
    /// fetch) and neither looked at the status code, so a proxy's HTML error
    /// page surfaced as "Failed to parse … response" — an error naming the
    /// parser while the fault was the transport.
    ///
    /// The order of the checks carries meaning. A node answering `500` usually
    /// still explains itself in a JSON-RPC `error` object, and that sentence is
    /// worth more than the status line, so a structured error is reported
    /// first; the status is the fallback when the body carries none.
    async fn json_rpc_with(&self, label: &str, method: &str, params: Value) -> Result<Value> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let resp = self
            .inner
            .post(&self.rpc_url)
            .headers(Self::json_headers())
            .json(&body)
            .send()
            .await
            .with_context(|| format!("POST {method} failed"))?;
        let status = resp.status();
        let text = resp.text().await.with_context(|| {
            format!("POST {method} -> {status}: the response body could not be read")
        })?;

        let parsed: Option<Value> = serde_json::from_str(&text).ok();
        if let Some(error) = parsed.as_ref().and_then(|value| value.get("error")) {
            anyhow::bail!("{label} error ({method}): {error}");
        }
        if !status.is_success() {
            anyhow::bail!("{label} -> {status}: {}", crate::hosted::truncate(&text));
        }
        let value = parsed.with_context(|| {
            format!(
                "Failed to parse {label} response: {}",
                crate::hosted::truncate(&text)
            )
        })?;
        value
            .get("result")
            .cloned()
            .with_context(|| format!("{label} response missing result"))
    }

    /// `GET url`, failing on any non-2xx instead of handing the error page to
    /// the caller.
    ///
    /// Without this check a failed request surfaces as whatever the parser
    /// makes of the error body — `fetch_block_height` on a 404 reports a
    /// `ParseIntError`, which points at the wrong layer.
    ///
    /// The same reasoning applies to the body itself, which is why a body that
    /// cannot be read and a body that arrives empty are both reported here
    /// rather than downstream. Reading the body used to swallow its error with
    /// `unwrap_or_default()`, so a dropped connection mid-body reached the
    /// caller as "did not return JSON" — an error naming the parser while the
    /// fault was in the transport. Both are errors to every caller of this
    /// function; the only question is which layer to blame.
    pub(crate) async fn get_text_checked(&self, url: &str) -> Result<String> {
        match self.get_body(url).await? {
            FetchedBody::Value(body) => Ok(body),
            FetchedBody::NotFound(body) => {
                anyhow::bail!(
                    "GET {url} -> 404 Not Found: {}",
                    crate::hosted::truncate(&body)
                )
            }
        }
    }

    /// `GET url` and read the body, blaming the transport rather than the parser.
    ///
    /// This is the single implementation of "read a body, check the status,
    /// reject an empty body". [`get_text_checked`] requires a value; the
    /// mapping read treats a `404` as "no entry". Both route through here.
    ///
    /// Writing those checks twice is how the two drifted before: the mapping
    /// read skipped the empty-body check, so a `200` with a 0-byte body
    /// answered `Some("")` — a mapping value that never existed — and its
    /// parser then reported "the response format changed" while the fault was
    /// in the transport.
    async fn get_body(&self, url: &str) -> Result<FetchedBody> {
        let resp = self
            .inner
            .get(url)
            .headers(Self::headers())
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        let status = resp.status();
        let body = resp.text().await.with_context(|| {
            format!("GET {url} -> {status}: the response body could not be read")
        })?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(FetchedBody::NotFound(body));
        }
        if !status.is_success() {
            anyhow::bail!("GET {url} -> {status}: {}", crate::hosted::truncate(&body));
        }
        if body.trim().is_empty() {
            anyhow::bail!("GET {url} -> {status} with a 0-byte body; nothing to parse");
        }
        Ok(FetchedBody::Value(body))
    }

    /// `GET url`, parsed as JSON.
    pub(crate) async fn get_json(&self, url: &str) -> Result<Value> {
        let text = self.get_text_checked(url).await?;
        serde_json::from_str(&text).with_context(|| {
            format!(
                "GET {url} did not return JSON: {}",
                crate::hosted::truncate(&text)
            )
        })
    }

    /// `GET url` whose body must be a JSON *string* (`"at1…"`).
    ///
    /// The node pretty-prints these, so the quotes arrive verbatim. A body that
    /// is not a non-empty JSON string is an error rather than a value that
    /// happens to be quoted — an id that was never fetched must not look like
    /// one that was.
    pub(crate) async fn get_json_string(&self, url: &str) -> Result<String> {
        match self.get_json(url).await? {
            Value::String(s) if !s.is_empty() => Ok(s),
            other => anyhow::bail!("GET {url}: expected a JSON string, got {other}"),
        }
    }

    /// Fetch a program from the network (REST GET).
    ///
    /// # Errors
    ///
    /// Fails when the request fails, or when the body is not a valid program. An
    /// unknown id is an error, never an empty program.
    pub async fn fetch_program(&self, program_id: &str) -> Result<Program<TestnetV0>> {
        self.fetch_program_edition(program_id, None).await
    }

    /// Fetch a specific edition of a program (`None` = latest).
    ///
    /// The node serves `program/{id}/{edition}` for a pinned edition and
    /// `program/{id}` for the latest; both answer with the same program text.
    ///
    /// # Errors
    ///
    /// Fails when the request fails, or when the body is not a valid program. A
    /// pinned `edition` the node does not have is an error; pass `None` for the
    /// latest.
    pub async fn fetch_program_edition(
        &self,
        program_id: &str,
        edition: Option<u16>,
    ) -> Result<Program<TestnetV0>> {
        let url = match edition {
            Some(edition) => format!("{}/program/{program_id}/{edition}", self.base_url),
            None => format!("{}/program/{program_id}", self.base_url),
        };
        tracing::info!("GET {url}");
        let text = self.get_text_checked(&url).await?;

        // The node answers with a JSON string — `"program credits.aleo;\n…"` —
        // so the escapes have to be decoded exactly once. Hand-rolled
        // `trim_matches('"')` plus `replace("\\n", "\n")` decodes one escape
        // and silently leaves `\"`, `\\` and `\t` in place, which turns into a
        // parse error that names the program rather than the response.
        // A bare body is still accepted: that is what a plain-text node would
        // return, and refusing it would be a regression for no gain.
        let program_text = if text.trim_start().starts_with('"') {
            serde_json::from_str::<String>(&text)
                .with_context(|| format!("GET {url}: body is not a valid JSON string"))?
        } else {
            text
        };
        Program::<TestnetV0>::from_str(&program_text).context("Failed to parse program")
    }

    /// Fetch the latest block height together with the state root committed at
    /// that height (REST GET).
    ///
    /// ## Why the height is read first
    ///
    /// `/stateRoot/latest` and `/block/height/latest` are backed by caches that
    /// are **not** synchronised: sampling the live API showed the root lagging
    /// or leading the height by one block, in both directions. Reading both
    /// "latest" values and pairing them therefore produced a `(root, height)`
    /// pair that never existed on chain — and the pair is what
    /// [`AleoClient`](crate::AleoClient) uses to pick a consensus version and to
    /// seed [`ProvableQuery`](crate::ProvableQuery).
    ///
    /// Reading `H` first and then `root@H` instead gives a pair that is always
    /// internally consistent; a block mined in between only makes it one block
    /// stale, which is what a "latest" query means anyway.
    ///
    /// # Errors
    ///
    /// Fails when either the height or the root cannot be fetched. The pair is
    /// always internally consistent: the root is read at the height just returned,
    /// so a block mined in between only makes the answer one block stale.
    pub async fn fetch_state_root(&self) -> Result<(<TestnetV0 as Network>::StateRoot, u32)> {
        let height = self.fetch_block_height().await?;
        let state_root = self.fetch_state_root_at(height).await?;
        Ok((state_root, height))
    }

    /// Broadcast a JSON-serialized transaction (REST POST).
    ///
    /// Uses `?check_transaction=true` so the node runs `check_transaction_basic`
    /// and returns a detailed error message if the transaction is invalid,
    /// rather than silently dropping it after accepting the broadcast.
    ///
    /// The Cloud API at `api.explorer.provable.com/v2/testnet/transaction/broadcast` (singular)
    /// matches the snarkOS node REST route definition in `node/rest/src/lib.rs:337`.
    ///
    /// # Errors
    ///
    /// Fails when the node rejects the transaction, or when the body cannot be read.
    /// `check_transaction=true` makes the node run full validation first, so a
    /// rejection here is the verdict rather than a transport hiccup.
    pub async fn broadcast_transaction(&self, tx_json: String) -> Result<String> {
        let url = format!(
            "{}/transaction/broadcast?check_transaction=true",
            self.base_url
        );
        let mut headers = Self::json_headers();
        headers.insert(
            reqwest::header::ORIGIN,
            reqwest::header::HeaderValue::from_static("https://explorer.provable.com"),
        );
        headers.insert(
            reqwest::header::REFERER,
            reqwest::header::HeaderValue::from_static("https://explorer.provable.com/"),
        );

        let resp = self.inner.post(&url).headers(headers).body(tx_json).send().await?;
        let status = resp.status();
        // The body is the node's verdict and, on success, the transaction id —
        // so it is read with its error intact. `unwrap_or_default()` here used
        // to turn "the connection dropped mid-body" into `Ok("")`: a caller
        // would get an empty string where it expected an id, and a rejection
        // would report `400: ` with the reason silently blanked out.
        let body = resp.text().await.with_context(|| {
            format!("Broadcast to {url} -> {status}: the response body could not be read")
        })?;

        if !status.is_success() {
            anyhow::bail!("Broadcast rejected ({status}): {body}");
        }
        if body.trim().is_empty() {
            anyhow::bail!(
                "Broadcast to {url} -> {status} with a 0-byte body; \
                 the node accepted nothing and returned no transaction id"
            );
        }
        Ok(body)
    }

    /// Broadcast and return the **bare** transaction id.
    ///
    /// `/transaction/broadcast` answers with a JSON string — a quoted `"at1…"` —
    /// so the quotes have to come off before the id is usable in a URL, an
    /// explorer link, or [`Self::wait_for_confirmation`]. Four call sites in
    /// [`AleoClient`](crate::client::AleoClient) each did that by hand with
    /// `trim_matches('"')`; the fifth one to be written would have been the one
    /// that forgot, and it would have produced an id with quotes in it that
    /// only fails once it reaches the node.
    ///
    /// `broadcast_transaction` still returns the body verbatim because it is
    /// public and its callers may want the node's own bytes; this is the
    /// typed-answer sibling for in-crate code.
    ///
    /// # Errors
    ///
    /// Same failures as [`Self::broadcast_transaction`], plus a body that is not
    /// a transaction id at all. That check is not decoration: a node that
    /// answers a JSON object — `{"id":"at1…"}`, or an error envelope behind a
    /// 2xx — otherwise hands back a string that looks like an id to every
    /// downstream caller, which then polls a URL built from JSON and reports a
    /// timeout on a transaction that was never identified.
    pub(crate) async fn broadcast_transaction_id(&self, tx_json: String) -> Result<String> {
        let raw = self.broadcast_transaction(tx_json).await?;
        decode_tx_id(&raw)
    }

    /// Fetch a transaction by its ID and return the raw body.
    ///
    /// A non-2xx answer is an error: `/transaction/{id}` 404s for an id the node
    /// does not know, and handing that error body back as if it were a
    /// transaction only moves the failure into the deserializer, where it reads
    /// as "malformed transaction" instead of "unknown transaction".
    ///
    /// # Errors
    ///
    /// Fails for an unknown id (the route 404s) and for any other non-2xx. The body
    /// is returned verbatim, so an error page is never handed back as a transaction.
    pub async fn fetch_transaction(&self, tx_id: &str) -> Result<String> {
        let url = format!("{}/transaction/{tx_id}", self.base_url);
        self.get_text_checked(&url).await
    }

    /// Poll for confirmation with the production schedule (30 attempts, 5s apart).
    ///
    /// See [`Self::wait_for_confirmation_with`] for what counts as confirmed.
    ///
    /// # Errors
    ///
    /// Fails when the status endpoint errors, when the transaction is reported
    /// `rejected`, or when the schedule runs out (30 attempts, ~145 s).
    pub async fn wait_for_confirmation(&self, tx_id: &str) -> Result<()> {
        self.wait_for_confirmation_with(tx_id, ConfirmationPoll::default()).await
    }

    /// Poll for confirmation using an explicit schedule.
    ///
    /// Confirmation is read from `/transaction/confirmed/{id}`: that route
    /// answers 200 only once the transaction is in a block, and 404 while it is
    /// still in the mempool. A 200 additionally has to carry a `status` string,
    /// which rules out a proxy error page being mistaken for a mined
    /// transaction. See `confirmation_status` for why the previous
    /// `block_hash` check could never succeed against the live API.
    ///
    /// A transaction that is on chain but `rejected` by its finalize block is an
    /// error, not a success: the transfer did not happen, and reporting
    /// otherwise would send the caller on to spend records that no longer exist.
    /// Success requires the status to be exactly `accepted`; see
    /// `confirmation_status` for why no other value can appear today, and why
    /// the match is a whitelist regardless.
    ///
    /// The first check happens immediately; the interval only separates
    /// attempts. [`ConfirmationPoll`] is a parameter rather than a constant
    /// because the timeout path otherwise takes 150 seconds and cannot run in
    /// CI, which is how the previous version ended up `#[ignore]`d — present
    /// but never executed.
    ///
    /// # Errors
    ///
    /// Fails when the status endpoint errors, when the transaction is reported
    /// `rejected`, or when `poll.attempts` is exhausted. A 2xx without a `status`
    /// string, and a 2xx with any status other than `accepted`, keep polling
    /// rather than reporting a false confirmation: a false positive cannot be
    /// undone by waiting, a false negative can.
    ///
    /// A non-`404` error status (`403`, `429`, `5xx`) also keeps polling, since
    /// the refusal may be transient, but it is not forgotten: the timeout error
    /// reports the last status and body it saw, because "answer me later" and
    /// "I am refusing every request" are different faults and the caller can
    /// only act on the difference if the message states it.
    pub async fn wait_for_confirmation_with(
        &self,
        tx_id: &str,
        poll: ConfirmationPoll,
    ) -> Result<()> {
        let check_url = format!("{}/transaction/confirmed/{tx_id}", self.base_url);
        tracing::info!(
            "Waiting for confirmation... ({} attempts, {:?} apart)",
            poll.attempts,
            poll.interval
        );

        // A failed poll — whether the request never reached the node, a non-404
        // status came back, or a 2xx arrived with an unreadable body — is
        // treated as "no status yet" and the loop keeps polling, matching the
        // policy above for a 2xx without a status string: a 503 from an
        // overloaded node or a 429 from rate limiting can clear on its own.
        // The most recent failure is remembered, though: when no attempt ever
        // confirms, the terminal error must name the cause instead of reading
        // as a plain "not mined yet" timeout.
        enum LastFailure {
            UnreadableBody(String),
            Transport(String),
            /// A response that was neither 2xx nor the ordinary `404` pending
            /// answer. `404` is the node saying "not in a block yet"; `403`
            /// (missing API key, edge WAF) and `429`/`5xx` mean the poll never
            /// asked the question at all, so the timeout must not imply the
            /// transaction is merely pending. Dropping these on the floor is
            /// how a revoked key comes to look like a slow chain.
            Status {
                status: reqwest::StatusCode,
                body: String,
            },
        }
        let mut last_failure: Option<LastFailure> = None;

        for attempt in 1..=poll.attempts {
            match self.inner.get(&check_url).headers(Self::headers()).send().await {
                Ok(res) if res.status().is_success() => {
                    match res.text().await {
                        Ok(body) => {
                            match confirmation_status(&body).as_deref() {
                                Some("accepted") => {
                                    tracing::info!("Confirmed on chain (status: accepted)!");
                                    tracing::info!(
                                        "🔗 https://testnet.explorer.provable.com/transaction/{tx_id}"
                                    );
                                    return Ok(());
                                }
                                Some("rejected") => anyhow::bail!(
                                    "Transaction {tx_id} is on chain but was rejected (status: rejected)"
                                ),
                                Some(other) => {
                                    // `ConfirmedTransaction` serialises only `accepted`
                                    // or `rejected`, and its deserialiser rejects every
                                    // other value, so this branch is unreachable
                                    // against a healthy node. It exists so that a future
                                    // third status reads as "not confirmed yet": a false
                                    // positive cannot be undone by waiting, a false
                                    // negative can.
                                    tracing::warn!(
                                        "unrecognised confirmation status `{other}` \
                                         (attempt {attempt}); still polling"
                                    );
                                }
                                None => {
                                    // A 200 whose body is not a confirmed-transaction
                                    // wrapper: keep polling rather than trusting the
                                    // status code alone.
                                    tracing::debug!(
                                        "200 without a status field (attempt {attempt})"
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            tracing::debug!(
                                "confirmation body unreadable (attempt {attempt}): {error}"
                            );
                            last_failure = Some(LastFailure::UnreadableBody(error.to_string()));
                        }
                    }
                }
                Ok(res) if res.status() == reqwest::StatusCode::NOT_FOUND => {
                    // 404 is the normal "not mined yet" answer.
                    tracing::debug!("not yet confirmed (404) on attempt {attempt}");
                }
                Ok(res) => {
                    // Neither 2xx-with-a-status nor the pending 404: the node
                    // refused the question. Keep polling (the refusal may be
                    // transient) but remember it, because the timeout has to
                    // say "the endpoint kept answering 503" rather than
                    // "still not mined".
                    let status = res.status();
                    let body = match res.text().await {
                        Ok(body) => crate::hosted::truncate(&body),
                        Err(error) => format!("<body unreadable: {error}>"),
                    };
                    tracing::debug!("confirmation poll got {status} (attempt {attempt}): {body}");
                    last_failure = Some(LastFailure::Status { status, body });
                }
                Err(error) => {
                    tracing::debug!("confirmation poll failed (attempt {attempt}): {error}");
                    last_failure = Some(LastFailure::Transport(error.to_string()));
                }
            }
            if attempt < poll.attempts {
                tokio::time::sleep(poll.interval).await;
            }
        }
        match last_failure {
            Some(LastFailure::UnreadableBody(error)) => anyhow::bail!(
                "Timed out waiting for confirmation of {tx_id}; \
                 the last status response arrived but its body could not be read: {error}"
            ),
            Some(LastFailure::Transport(error)) => anyhow::bail!(
                "Timed out waiting for confirmation of {tx_id}; \
                 the status endpoint could not be reached: {error}"
            ),
            Some(LastFailure::Status { status, body }) => anyhow::bail!(
                "Timed out waiting for confirmation of {tx_id}; \
                 the last status response was {status} rather than a \
                 confirmation: {body}"
            ),
            None => anyhow::bail!("Timed out waiting for confirmation of {tx_id}"),
        }
    }

    // ── On-chain state queries ──────────────────────────────────────────

    /// GET a mapping entry and return the raw body, or `None` on `404`.
    ///
    /// A missing key can also arrive as `200` with a bare `null` body (measured
    /// 2026-11-22 for a fresh address); that is returned verbatim as
    /// `Some("null")` and interpreted by the typed helper below.
    ///
    /// Only `404` means "no entry". Every other non-2xx is a **failed read** and
    /// is returned as an error, because `Ok(None)` from here becomes a zero
    /// balance in [`fetch_public_balance`](Self::fetch_public_balance) and a
    /// missing key in [`fetch_mapping_value_rest`](Self::fetch_mapping_value_rest).
    /// A rejected request (`403` from a missing key or an edge WAF, `429` from
    /// rate limiting, `5xx` from the node) must not impersonate an empty
    /// mapping — that is how a funded account comes to look drained.
    ///
    /// Both public mapping helpers below resolve to the *same* REST route;
    /// the only difference between them is whether the body is parsed as a
    /// `u64`. This is the single place that knows the route, so the two cannot
    /// drift.
    pub(crate) async fn mapping_value_raw(
        &self,
        program_id: &str,
        mapping_name: &str,
        key: &str,
    ) -> Result<Option<String>> {
        let url = format!(
            "{}/program/{program_id}/mapping/{mapping_name}/{key}",
            self.base_url
        );
        match self.get_body(&url).await? {
            FetchedBody::Value(body) => Ok(Some(body)),
            FetchedBody::NotFound(_) => Ok(None),
        }
    }

    /// Turn a numeric mapping body into a value, or `None` for "no entry".
    ///
    /// Three shapes are legal: a bare `null`, `123456u64`, and the quoted
    /// `"123456u64"`. The `u64` is stripped only as a suffix — an occurrence
    /// inside the digits is not a delimiter.
    ///
    /// This is the **only** place that knows these shapes. Both
    /// [`fetch_mapping_value_rest`](Self::fetch_mapping_value_rest) and
    /// [`fetch_public_balance`](Self::fetch_public_balance) route through it.
    /// Before it existed each kept its own copy and they drifted: one learned
    /// that `200` with a bare `null` means "no entry" (measured 2026-11-22 on a
    /// fresh address) and the other did not, so asking for a never-funded
    /// address's balance returned a parse error instead of `0`.
    ///
    /// # Errors
    ///
    /// Fails when the body is neither `null` nor a `u64` literal. A body that
    /// does not parse is **an error, never `Ok(None)`**: reporting "no entry"
    /// for a value that exists is the one failure mode a balance query must not
    /// have.
    pub(crate) fn parse_mapping_u64(body: &str) -> Result<Option<u64>> {
        let literal = body.trim().trim_matches('"');
        if literal == "null" {
            return Ok(None);
        }
        let digits = literal.strip_suffix("u64").unwrap_or(literal);
        digits.parse::<u64>().map(Some).with_context(|| {
            format!("expected a u64 literal or null, got {literal} — the response format changed")
        })
    }

    /// Query a numeric mapping value (`credits.aleo/account`).
    ///
    /// A key that exists answers with a JSON string holding an Aleo literal —
    /// `"6630224u64"` — so the `u64` suffix is stripped and the remainder parsed
    /// as a [`u64`]. A key that does not exist answers either `404` or a bare
    /// JSON `null` with `200`; both mean "no entry" and return `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Fails on any non-2xx other than 404, and when a 2xx body is neither
    /// `null` nor a `u64` literal. A body that does not parse is **an error, not
    /// `Ok(None)`**: reporting "no balance" for a balance that does exist is
    /// the one failure mode a balance query must not have.
    pub async fn fetch_mapping_value_rest(
        &self,
        program_id: &str,
        mapping_name: &str,
        key: &str,
    ) -> Result<Option<u64>> {
        let Some(text) = self.mapping_value_raw(program_id, mapping_name, key).await? else {
            return Ok(None);
        };
        Self::parse_mapping_u64(&text)
            .with_context(|| format!("GET {program_id}/mapping/{mapping_name}"))
    }

    /// Query a mapping value as its raw serialized string.
    ///
    /// Use this for mappings whose values are not `u64` (structs, addresses,
    /// other plaintext literals). Returns `None` on 404; a 200 body of `null`
    /// is returned verbatim as `Some("null".to_string())`.
    ///
    /// # Errors
    ///
    /// Fails on any non-2xx other than 404. A 404 is `Ok(None)` by design.
    pub async fn fetch_mapping_value(
        &self,
        program_id: &str,
        mapping_name: &str,
        key: &str,
    ) -> Result<Option<String>> {
        self.mapping_value_raw(program_id, mapping_name, key).await
    }

    /// Fetch the current block height (REST GET).
    ///
    /// The body is a bare JSON integer (`23688766`), not a quoted string and not
    /// an object — see [`Self::fetch_state_root_only`] for the neighbouring
    /// endpoint that answers in a different shape.
    ///
    /// # Errors
    ///
    /// Fails on a non-2xx, or when the body is not a bare integer. The parse is
    /// strict for that reason: a proxy's 200 error page must not become height 0.
    pub async fn fetch_block_height(&self) -> Result<u32> {
        let url = format!("{}/block/height/latest", self.base_url);
        let text = self.get_text_checked(&url).await?;
        text.trim()
            .parse()
            .with_context(|| format!("GET {url}: block height is not a u32: {text}"))
    }

    /// Fetch the latest state root only (REST GET).
    ///
    /// Answers with a quoted JSON string (`"sr1…"`), so the quotes are stripped
    /// before parsing. Use [`Self::fetch_state_root_at`] when the root has to
    /// pair with a specific height.
    ///
    /// # Errors
    ///
    /// Fails on a non-2xx, or when the unquoted body is not a `StateRoot`.
    pub async fn fetch_state_root_only(&self) -> Result<<TestnetV0 as Network>::StateRoot> {
        let url = format!("{}/stateRoot/latest", self.base_url);
        self.get_state_root_checked(&url).await
    }

    /// Fetch the state root committed at `height` (REST GET).
    ///
    /// `/stateRoot/{height}` is the counterweight to the two desynchronised
    /// `latest` caches: it is indexed by height, so a height read from
    /// [`Self::fetch_block_height`] yields a pair that really existed. Heights
    /// past the node's tip answer 404; a non-numeric height answers 400.
    ///
    /// ## Which side of the block
    ///
    /// The root is the state **after** the block at that height executed, not
    /// the state it started from. Measured on the live testnet API over four
    /// consecutive heights:
    ///
    /// ```text
    /// /stateRoot/21637802  ==  block 21637803's header.previous_state_root
    /// /stateRoot/21637801  ==  block 21637802's header.previous_state_root
    /// /stateRoot/21637800  ==  block 21637801's header.previous_state_root
    /// /stateRoot/21637799  ==  block 21637800's header.previous_state_root
    /// ```
    ///
    /// So the "state root at height `h`" and block `h`'s own
    /// `header.previous_state_root` are different roots, one block apart. Read
    /// "committed at height `h`" as *produced by* block `h`; anything that means
    /// the pre-block state is block `h`'s `previous_state_root`.
    ///
    /// # Errors
    ///
    /// Fails with a 404 for a height past the node's tip and a 400 for a non-numeric
    /// one. Unlike the `statePath` family this endpoint does distinguish them, so the
    /// error text is worth reading rather than treating every failure as retryable.
    pub async fn fetch_state_root_at(
        &self,
        height: u32,
    ) -> Result<<TestnetV0 as Network>::StateRoot> {
        let url = format!("{}/stateRoot/{height}", self.base_url);
        self.get_state_root_checked(&url).await
    }

    /// `GET url` whose body must be a quoted state root.
    ///
    /// Two copies of this lived apart and had drifted: the `latest` one reported
    /// only "Failed to parse state root", with neither the URL nor the body, so
    /// a proxy's error page arrived as a parse failure that named no endpoint.
    /// The error now always carries both — the URL says which call failed and
    /// the body says what the node actually sent.
    async fn get_state_root_checked(&self, url: &str) -> Result<<TestnetV0 as Network>::StateRoot> {
        let text = self.get_text_checked(url).await?;
        <TestnetV0 as Network>::StateRoot::from_str(text.trim().trim_matches('"'))
            .with_context(|| format!("GET {url}: not a state root: {text}"))
    }

    /// Fetch unspent records by view key via JSON-RPC.
    ///
    /// # Errors
    ///
    /// Fails when the current height cannot be read, or when the JSON-RPC call fails.
    /// The window is the last 1 000 blocks from that height.
    pub async fn fetch_records(&self, view_key: &str) -> Result<String> {
        let height = self.fetch_block_height().await?;
        let start = height.saturating_sub(1000);

        let result = self
            .json_rpc(
                "records/isOwner",
                vec![
                    Value::String(view_key.to_string()),
                    Value::Number(serde_json::Number::from(start)),
                    Value::Number(serde_json::Number::from(height)),
                ],
            )
            .await?;

        Ok(serde_json::to_string_pretty(&result)?)
    }

    /// Fetch all records within a block range via JSON-RPC `records/all`.
    ///
    /// Returns raw record ciphertexts that must be decrypted with a view key —
    /// see [`RecordScanner`](crate::record::RecordScanner) for that half.
    ///
    /// # Errors
    ///
    /// Fails when a page cannot be fetched, or when the body is not an array. An
    /// empty array is a legitimate answer, so `Ok(vec![])` and a failure stay
    /// distinguishable.
    pub async fn fetch_all_records(
        &self,
        start: u32,
        end: u32,
        page: u32,
        per_page: u32,
    ) -> Result<Value> {
        let params = serde_json::json!({
            "start": start,
            "end": end,
            "page": page,
            "recordsPerRequest": per_page,
        });
        let result = self.json_rpc_with("records/all", "records/all", params).await?;
        // The documented contract is "not an array is a failure". Without this
        // check a `{"result": {...}}` or `{"result": null}` — an endpoint change
        // or a gateway error page that happens to be valid JSON — is handed back
        // as `Ok`, and `scan_blocks` reads a missing `.as_array()` as a page of
        // zero records and reports "scan complete, nothing owned". That turns a
        // failed read into a confident empty wallet.
        if !result.is_array() {
            anyhow::bail!(
                "records/all result is not an array: {}",
                crate::hosted::truncate(&result.to_string())
            );
        }
        Ok(result)
    }

    // ── Stablecoin API methods ──────────────────────────────────────────

    /// Fetch the freeze list for a compliant stablecoin from the Provable API.
    ///
    /// Endpoint: `GET /v2/{network}/programs/{freeze_list_program_id}/compliance/freeze-list`
    ///
    /// `freeze_list_program_id` is the **freeze-list program**, not the token:
    /// `test_usdcx_freezelist.aleo` / `test_usad_freezelist.aleo` on testnet,
    /// `usdcx_freezelist.aleo` / `usad_freezelist.aleo` on mainnet. The route
    /// segment is `programs` (plural); the singular `/program/…` route has no
    /// `compliance` sub-resource and answers 404.
    ///
    /// The body is an array of decimal strings. The **last** element is the
    /// Merkle root — compare it against
    /// `/program/{freeze_list_program_id}/mapping/freeze_list_root/1u8` to tell
    /// whether the tree changed, which is how a cached exclusion proof is
    /// invalidated. Every element goes through
    /// `SealanceMerkleTree::convert_tree_to_fields`.
    ///
    /// Measured on both networks, 2026-11-19:
    ///
    /// ```text
    /// /v2/testnet/programs/test_usdcx_freezelist.aleo/compliance/freeze-list
    /// /v2/mainnet/programs/usdcx_freezelist.aleo/compliance/freeze-list
    ///   -> 200 ["0","0","3642222252059314292809609689035560016959342421640560347114299934615987159853"]
    /// /v2/testnet/program/test_usdcx_freezelist.aleo/mapping/freeze_list_root/1u8
    ///   -> 200 "3642222252059314292809609689035560016959342421640560347114299934615987159853field"
    /// ```
    ///
    /// This replaces `/stablecoin/{stablecoin}/merkle-tree`, which the published
    /// guide describes but the gateway does not serve: it answers
    /// `404 Cannot GET` on both networks, for every spelling of the name.
    ///
    /// # Errors
    ///
    /// Fails on a non-2xx, or when the body is not an array of decimal strings.
    pub async fn fetch_stablecoin_merkle_tree(
        &self,
        freeze_list_program_id: &str,
    ) -> Result<Vec<String>> {
        let url = format!(
            "{}/programs/{freeze_list_program_id}/compliance/freeze-list",
            self.base_url
        );
        tracing::info!("GET {url}");
        let text = self.get_text_checked(&url).await?;

        let tree: Vec<String> = serde_json::from_str(&text)
            .with_context(|| format!("GET {url}: body is not an array of decimal strings"))?;
        Ok(tree)
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::{ProxyScope, build_http_client, proxy_rules};
    use std::time::Duration;

    /// A stand-in proxy that records the first line of the first request it sees.
    struct ProxyStub {
        listener: tokio::net::TcpListener,
        url: String,
    }

    impl ProxyStub {
        async fn bind() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind a loopback port");
            let url = format!(
                "http://{}",
                listener.local_addr().expect("bound address is known")
            );
            Self { listener, url }
        }

        /// The first line the proxy received, or `None` if nothing connected in time.
        async fn first_line(self, wait: Duration) -> Option<String> {
            let accepted = tokio::time::timeout(wait, self.listener.accept()).await;
            let Ok(Ok((mut stream, _))) = accepted else {
                return None;
            };
            use tokio::io::AsyncReadExt;
            let mut buffer = [0u8; 256];
            let read = stream.read(&mut buffer).await.unwrap_or(0);
            Some(String::from_utf8_lossy(&buffer[..read]).trim().to_string())
        }

        /// The whole request head (up to the blank line), or `None` on silence.
        ///
        /// One `read` is not enough: the head arrives in whatever chunks the
        /// kernel feels like, and a header assertion that silently sees only
        /// half the head would pass or fail by luck.
        async fn head(self, wait: Duration) -> Option<String> {
            use tokio::io::AsyncReadExt;
            let accepted = tokio::time::timeout(wait, self.listener.accept()).await;
            let Ok(Ok((mut stream, _))) = accepted else {
                return None;
            };
            let mut raw = Vec::new();
            let mut chunk = [0u8; 512];
            while raw.len() < 4096 {
                let read = stream.read(&mut chunk).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..read]);
                if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Some(String::from_utf8_lossy(&raw).to_string())
        }
    }

    #[test]
    fn each_variable_governs_its_own_scheme() {
        let rules = proxy_rules(
            Some("http://127.0.0.1:1001"),
            Some("http://127.0.0.1:1002"),
            None,
        );
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].scope, ProxyScope::Http);
        assert_eq!(rules[0].url, "http://127.0.0.1:1001");
        assert_eq!(rules[1].scope, ProxyScope::Https);
        assert_eq!(rules[1].url, "http://127.0.0.1:1002");
    }

    #[test]
    fn all_proxy_fills_in_both_schemes() {
        let rules = proxy_rules(None, None, Some("socks5://127.0.0.1:1080"));
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|rule| rule.url == "socks5://127.0.0.1:1080"));
        assert_eq!(rules[0].scope, ProxyScope::Http);
        assert_eq!(rules[1].scope, ProxyScope::Https);
    }

    #[test]
    fn a_scheme_specific_variable_wins_over_all_proxy() {
        let rules = proxy_rules(
            None,
            Some("http://127.0.0.1:1002"),
            Some("http://127.0.0.1:9999"),
        );
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].url, "http://127.0.0.1:9999");
        assert_eq!(rules[1].url, "http://127.0.0.1:1002");
    }

    #[test]
    fn blank_values_are_ignored() {
        assert!(proxy_rules(Some(""), Some("   "), None).is_empty());
        assert!(proxy_rules(None, None, None).is_empty());
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        let rules = proxy_rules(Some("  http://127.0.0.1:1001  "), None, None);
        assert_eq!(rules[0].url, "http://127.0.0.1:1001");
    }

    #[test]
    fn an_unusable_proxy_url_does_not_stop_the_client() {
        let client = build_http_client(Some("not a url"), None, None, None);
        assert!(client.is_ok(), "a bad proxy URL must only cost that rule");
    }

    /// The shared client must carry the browser User-Agent by itself.
    ///
    /// `ReqwestKeyTransport` reuses this client and sets no headers of its own,
    /// while its docs promise the UA "some key hosts require". Proving it here
    /// keeps the promise and the behaviour in one place.
    #[tokio::test]
    async fn the_shared_client_sends_the_browser_user_agent() {
        let stub = ProxyStub::bind().await;
        let client = build_http_client(Some(&stub.url), None, None, None).expect("client builds");
        let request = tokio::spawn(async move {
            // `.invalid` never resolves, so the stub only sees what we routed.
            let _ = client.get("http://aleo-ua-probe.invalid/v2").send().await;
        });

        let head = stub.head(Duration::from_secs(5)).await.expect("the proxy saw no connection");
        request.abort();
        let head = head.to_ascii_lowercase();
        assert!(
            head.contains(&format!(
                "user-agent: {}",
                crate::network::BROWSER_UA.to_ascii_lowercase()
            )),
            "the client itself must send the UA, got: {head:?}"
        );
    }

    #[tokio::test]
    async fn https_targets_are_sent_to_the_https_proxy() {
        let stub = ProxyStub::bind().await;
        let client = build_http_client(None, Some(&stub.url), None, None).expect("client builds");
        let request = tokio::spawn(async move {
            // `.invalid` never resolves, so anything the stub sees was routed by us.
            let _ = client.get("https://aleo-proxy-probe.invalid/v2").send().await;
        });

        let line = stub
            .first_line(Duration::from_secs(5))
            .await
            .expect("the https proxy saw no connection");
        request.abort();
        assert!(
            line.starts_with("CONNECT "),
            "expected a CONNECT tunnel, got {line:?}"
        );
    }

    #[tokio::test]
    async fn http_targets_are_sent_to_the_http_proxy() {
        let stub = ProxyStub::bind().await;
        let client = build_http_client(Some(&stub.url), None, None, None).expect("client builds");
        let request = tokio::spawn(async move {
            let _ = client.get("http://aleo-proxy-probe.invalid/v2").send().await;
        });

        let line = stub
            .first_line(Duration::from_secs(5))
            .await
            .expect("the http proxy saw no connection");
        request.abort();
        assert!(
            line.contains("aleo-proxy-probe.invalid"),
            "expected an absolute-form request line, got {line:?}"
        );
    }

    #[tokio::test]
    async fn https_proxy_does_not_capture_http_targets() {
        let stub = ProxyStub::bind().await;
        let client = build_http_client(None, Some(&stub.url), None, None).expect("client builds");
        let request = tokio::spawn(async move {
            let _ = client.get("http://aleo-proxy-probe.invalid/v2").send().await;
        });

        // curl semantics: HTTPS_PROXY governs https:// only.
        assert!(
            stub.first_line(Duration::from_millis(500)).await.is_none(),
            "an http:// target must not be routed through HTTPS_PROXY"
        );
        request.abort();
    }

    #[tokio::test]
    async fn no_proxy_hosts_bypass_the_proxy() {
        let stub = ProxyStub::bind().await;
        let no_proxy = reqwest::NoProxy::from_string("aleo-proxy-probe.invalid");
        let client =
            build_http_client(None, Some(&stub.url), None, no_proxy).expect("client builds");
        let request = tokio::spawn(async move {
            let _ = client.get("https://aleo-proxy-probe.invalid/v2").send().await;
        });

        assert!(
            stub.first_line(Duration::from_millis(500)).await.is_none(),
            "a host listed in NO_PROXY must be reached directly"
        );
        request.abort();
    }
}

#[cfg(test)]
mod tx_id_tests {
    use super::decode_tx_id;

    #[test]
    fn a_json_string_body_becomes_a_bare_id() {
        assert_eq!(
            decode_tx_id("\"at1gvw6lgx4fmh7js9qpvq4twyd8au8y6nvw0tpcm4kdkf8u2mcwy8qwhr3vr\"")
                .unwrap(),
            "at1gvw6lgx4fmh7js9qpvq4twyd8au8y6nvw0tpcm4kdkf8u2mcwy8qwhr3vr"
        );
    }

    #[test]
    fn surrounding_whitespace_does_not_reach_the_id() {
        // `trim_matches('"')` alone leaves `"  at1…  "` as `  at1…  `, and an id
        // with spaces in it builds a URL that 404s.
        assert_eq!(decode_tx_id("  \"at1abc\"\n").unwrap(), "at1abc");
    }

    #[test]
    fn an_unquoted_id_is_accepted() {
        assert_eq!(decode_tx_id("at1abc").unwrap(), "at1abc");
    }

    #[test]
    fn a_json_object_is_not_an_id() {
        // The case the four hand-written copies missed: a 2xx carrying
        // `{"id":"at1…"}` would have been returned as the "id" verbatim.
        let err = decode_tx_id(r#"{"id":"at1abc"}"#).unwrap_err().to_string();
        assert!(err.contains("not a transaction id"), "{err}");
        assert!(
            err.contains("at1abc"),
            "the body must survive into the error: {err}"
        );
    }

    #[test]
    fn a_json_array_is_not_an_id() {
        let err = decode_tx_id("[1,2]").unwrap_err().to_string();
        assert!(err.contains("not a transaction id"), "{err}");
    }

    #[test]
    fn an_empty_body_is_not_an_id() {
        let err = decode_tx_id("  \n").unwrap_err().to_string();
        assert!(err.contains("no transaction id"), "{err}");
    }

    #[test]
    fn a_quoted_empty_string_is_not_an_id() {
        let err = decode_tx_id("\"\"").unwrap_err().to_string();
        assert!(err.contains("no transaction id"), "{err}");
    }

    #[test]
    fn a_json_null_is_not_an_id() {
        // A node that accepted the broadcast but has no id returns `null`.
        // Treating it as the literal id sends every confirmation poll to
        // `/transaction/confirmed/null`, ending as a misleading timeout.
        for raw in ["null", "\"null\"", " NULL ", "NuLl"] {
            let err = decode_tx_id(raw).unwrap_err().to_string();
            assert!(err.contains("not a transaction id"), "raw {raw:?}: {err}");
        }
    }
}
