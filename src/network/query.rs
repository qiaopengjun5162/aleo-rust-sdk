//! `snarkVM` `QueryTrait` implementations used during proving.
//!
//! Proving needs Merkle state paths for the commitments a transition touches.
//! snarkVM defines the [`QueryTrait`] abstraction for that; this module supplies
//! two implementations:
//!
//! - [`ProvableQuery`] — fetches real paths from Provable API v2 (production).
//! - [`FixedStateRootQuery`] — returns a pinned root and no paths (offline/tests).

use anyhow::Result;
use async_trait::async_trait;
use snarkvm::ledger::query::QueryTrait;
use snarkvm::prelude::{Field, Network, StatePath, TestnetV0};
use std::str::FromStr;
use std::sync::LazyLock;
use std::time::Duration;

use super::BROWSER_UA;

/// The agent every state-path fetch uses.
///
/// `ureq`'s default agent sets a connect timeout but leaves the **read**
/// timeout unset, so a host that completes the TCP handshake and then goes
/// silent holds the call open forever. That is bad on its own, and worse here:
/// these fetches happen inside the async API, where a stuck call also pins a
/// runtime worker.
///
/// One agent, not one per call, so the connection pool is reused across the
/// several commitments a single proof touches.
static AGENT: LazyLock<ureq::Agent> = LazyLock::new(|| {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(60))
        .build()
});

/// Blocking GET with the browser User-Agent, returning the raw body.
///
/// `ureq` is used rather than `reqwest` because `QueryTrait::get_state_path_*`
/// are synchronous and called from inside snarkVM's prover, which is not an
/// async context. Cloudflare rejects `ureq`'s default agent, hence the shared
/// [`BROWSER_UA`].
fn ureq_get_text(label: &str, url: &str) -> Result<String> {
    let response = AGENT
        .get(url)
        .set("User-Agent", BROWSER_UA)
        .set("Accept", "application/json")
        .call()
        .map_err(|e| anyhow::anyhow!("Provable {label} GET {url} failed: {e}"))?;
    response
        .into_string()
        .map_err(|e| anyhow::anyhow!("Failed to read {label} response from {url}: {e}"))
}

/// Fetch off the async executor, falling back to a direct call outside one.
///
/// `QueryTrait`'s async methods are `?Send` and the prover calls them from an
/// async context, so calling the blocking fetch inline would hold a runtime
/// worker for the whole round trip — with several proofs in flight, the
/// executor has no worker left to run anything else.
///
/// Outside a runtime there is nothing to yield to, so the call runs inline: a
/// `spawn_blocking` there would panic, turning a network error into a crash.
async fn ureq_get_text_off_thread(label: &'static str, url: String) -> Result<String> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle
            .spawn_blocking(move || ureq_get_text(label, &url))
            .await
            .map_err(|error| anyhow::anyhow!("Provable {label} fetch task failed: {error}"))?,
        Err(_) => ureq_get_text(label, &url),
    }
}

/// Strip the surrounding quotes Provable puts around single-value responses.
///
/// The API answers `statePath/{commitment}` with a JSON string (`"path1..."`,
/// quotes included) rather than a bare value, while a body pasted through a
/// proxy may arrive without them. Both shapes are accepted.
///
/// Kept separate from the fetch so the unwrapping rule can be tested without a
/// network call — it is the only thing standing between the API's quoting
/// choice and `StatePath::from_str`.
fn unwrap_quoted(body: &str) -> &str {
    body.trim().trim_matches('"')
}

/// Build the single-commitment state path URL.
fn state_path_url(api_base_url: &str, commitment: &Field<TestnetV0>) -> String {
    format!(
        "{}/statePath/{commitment}",
        api_base_url.trim_end_matches('/')
    )
}

/// Build the batched state path URL.
///
/// Provable expects the commitments as one comma-separated `commitments`
/// query parameter, not one parameter per commitment.
fn state_paths_url(api_base_url: &str, commitments: &[Field<TestnetV0>]) -> String {
    let joined = commitments.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",");
    format!(
        "{}/statePaths?commitments={joined}",
        api_base_url.trim_end_matches('/')
    )
}

/// Custom query returning a fixed state root (bypasses ureq/WAF issues).
#[derive(Clone, Debug)]
pub struct FixedStateRootQuery<N: Network> {
    /// The state root every call reports, regardless of `block_height`.
    pub state_root: N::StateRoot,
    /// The block height every call reports.
    pub block_height: u32,
}

#[async_trait(?Send)]
impl<N: Network> QueryTrait<N> for FixedStateRootQuery<N> {
    fn current_state_root(&self) -> Result<N::StateRoot> {
        Ok(self.state_root)
    }
    fn current_block_height(&self) -> Result<u32> {
        Ok(self.block_height)
    }
    fn get_state_path_for_commitment(&self, _commitment: &Field<N>) -> Result<StatePath<N>> {
        // Not "unavailable" — structurally impossible: this query exists to pin a
        // root for offline execution and has no path data at all. Callers that
        // need to prove must use [`ProvableQuery`].
        anyhow::bail!("FixedStateRootQuery holds no Merkle paths; use ProvableQuery to prove")
    }
    fn get_state_paths_for_commitments(
        &self,
        _commitments: &[Field<N>],
    ) -> Result<Vec<StatePath<N>>> {
        Ok(Vec::new())
    }
    async fn current_state_root_async(&self) -> Result<N::StateRoot> {
        Ok(self.state_root)
    }
    async fn current_block_height_async(&self) -> Result<u32> {
        Ok(self.block_height)
    }
    async fn get_state_path_for_commitment_async(
        &self,
        _commitment: &Field<N>,
    ) -> Result<StatePath<N>> {
        anyhow::bail!("FixedStateRootQuery holds no Merkle paths; use ProvableQuery to prove")
    }
    async fn get_state_paths_for_commitments_async(
        &self,
        _commitments: &[Field<N>],
    ) -> Result<Vec<StatePath<N>>> {
        Ok(Vec::new())
    }
}

/// A custom query that fetches Merkle state paths from the Provable API v2
/// `statePath/{commitment}` endpoint during `trace.prepare()`.
///
/// The state root returned by `current_state_root()` is cached from the most
/// recently fetched state path — ensuring the Merkle proof and the root it
/// verifies against are consistent.
#[derive(Debug)]
pub struct ProvableQuery {
    /// Fallback state root, used until the first state path has been fetched.
    /// Afterwards [`Self::current_state_root`] returns the cached value instead.
    pub state_root: <TestnetV0 as Network>::StateRoot,
    /// Block height reported alongside the state root.
    pub block_height: u32,
    /// Provable API v2 base URL (e.g. `https://api.provable.com/v2/testnet`)
    pub api_base_url: String,
    /// Cached state root extracted from the most recently fetched state path.
    /// `current_state_root()` returns this cached value so the Merkle proof
    /// verifies against the same root.
    last_state_root: std::sync::Mutex<Option<<TestnetV0 as Network>::StateRoot>>,
}

impl Clone for ProvableQuery {
    fn clone(&self) -> Self {
        Self {
            state_root: self.state_root,
            block_height: self.block_height,
            api_base_url: self.api_base_url.clone(),
            // Each clone gets a fresh empty cache — it will be populated lazily
            // on the first get_state_path_for_commitment call.
            last_state_root: std::sync::Mutex::new(None),
        }
    }
}

impl ProvableQuery {
    /// Lock the state-root cache, recovering from a poisoned mutex.
    ///
    /// The guarded value is a cache that gets overwritten on the next
    /// `statePath` fetch, so poisoning carries no useful information. Using
    /// `.unwrap()` here would mean that one panic anywhere under this lock
    /// makes every subsequent call panic forever — turning a single transient
    /// failure into a permanently unusable query object.
    fn lock_state_root(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<<TestnetV0 as Network>::StateRoot>> {
        self.last_state_root.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Build a query for one block height.
    ///
    /// `state_root` is the fallback reported before any state path has been
    /// fetched; pass the root you expect the height to have (or any placeholder
    /// if you will only ever use it after `trace.prepare()` has run).
    pub fn new(
        state_root: <TestnetV0 as Network>::StateRoot,
        block_height: u32,
        api_base_url: &str,
    ) -> Self {
        Self {
            state_root,
            block_height,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            last_state_root: std::sync::Mutex::new(None),
        }
    }

    /// Parse a `statePath` body and cache the root the path was built against.
    ///
    /// The single place that turns a body into a path plus its cache update:
    /// the sync and async entry points both call it, so they cannot disagree
    /// about which root `current_state_root()` should report.
    fn state_path_from_body(&self, body: &str) -> Result<StatePath<TestnetV0>> {
        let trimmed = unwrap_quoted(body);
        let path = StatePath::<TestnetV0>::from_str(trimmed)
            .map_err(|e| anyhow::anyhow!("Failed to parse state path from '{trimmed}': {e}"))?;
        // Cache the global state root embedded in the path so current_state_root
        // returns the same root the Merkle proof was built against.
        *self.lock_state_root() = Some(path.global_state_root());
        Ok(path)
    }

    /// Parse a `statePaths` body and cache the front path's root.
    fn state_paths_from_body(&self, body: &str) -> Result<Vec<StatePath<TestnetV0>>> {
        let paths: Vec<StatePath<TestnetV0>> = serde_json::from_str(body)
            .map_err(|e| anyhow::anyhow!("Failed to parse state paths from '{body}': {e}"))?;
        // Cache the root the same way the single-commitment fetch does, and for
        // the same reason: `current_state_root()` has to agree with the paths or
        // a proof gets verified against a root it was not built for. Without
        // this, the batch call left the constructor's placeholder in place and
        // `current_state_root()` kept reporting it after a successful fetch.
        //
        // The front path is not an arbitrary pick. snarkVM's own
        // `trace.prepare` reads exactly this vector's `front()` for the root it
        // records in the execution, so reporting anything else here would mean
        // this object disagrees with the proof it just helped build.
        if let Some(first) = paths.first() {
            *self.lock_state_root() = Some(first.global_state_root());
        }
        Ok(paths)
    }
}

#[async_trait(?Send)]
impl QueryTrait<TestnetV0> for ProvableQuery {
    fn current_state_root(&self) -> Result<<TestnetV0 as Network>::StateRoot> {
        // Return the root cached from the most recently fetched state path.
        // This ensures the Merkle proof returned by get_state_path_for_commitment
        // verifies against the same root.
        let guard = self.lock_state_root();
        match *guard {
            Some(root) => Ok(root),
            None => Ok(self.state_root),
        }
    }
    fn current_block_height(&self) -> Result<u32> {
        Ok(self.block_height)
    }
    fn get_state_path_for_commitment(
        &self,
        commitment: &Field<TestnetV0>,
    ) -> Result<StatePath<TestnetV0>> {
        let url = state_path_url(&self.api_base_url, commitment);
        let body = ureq_get_text("statePath", &url)?;
        self.state_path_from_body(&body)
    }
    fn get_state_paths_for_commitments(
        &self,
        commitments: &[Field<TestnetV0>],
    ) -> Result<Vec<StatePath<TestnetV0>>> {
        if commitments.is_empty() {
            return Ok(Vec::new());
        }
        let url = state_paths_url(&self.api_base_url, commitments);
        let body = ureq_get_text("statePaths", &url)?;
        self.state_paths_from_body(&body)
    }
    async fn current_state_root_async(&self) -> Result<<TestnetV0 as Network>::StateRoot> {
        // Must match the sync version: return the root cached from the last
        // `statePath` fetch so the Merkle proof and the root agree.
        let guard = self.lock_state_root();
        Ok((*guard).unwrap_or(self.state_root))
    }
    async fn current_block_height_async(&self) -> Result<u32> {
        Ok(self.block_height)
    }
    async fn get_state_path_for_commitment_async(
        &self,
        commitment: &Field<TestnetV0>,
    ) -> Result<StatePath<TestnetV0>> {
        let url = state_path_url(&self.api_base_url, commitment);
        let body = ureq_get_text_off_thread("statePath", url).await?;
        self.state_path_from_body(&body)
    }
    async fn get_state_paths_for_commitments_async(
        &self,
        commitments: &[Field<TestnetV0>],
    ) -> Result<Vec<StatePath<TestnetV0>>> {
        if commitments.is_empty() {
            return Ok(Vec::new());
        }
        let url = state_paths_url(&self.api_base_url, commitments);
        let body = ureq_get_text_off_thread("statePaths", url).await?;
        self.state_paths_from_body(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::ureq_get_text_off_thread;
    use std::task::{Context, Poll, Waker};

    /// Nothing listens on port 9, so the failure is a refused connection:
    /// the test finishes in milliseconds instead of waiting for a timeout.
    const DEAD_URL: &str = "http://127.0.0.1:9/statePath/1field";

    /// Poll a future to completion without a runtime.
    ///
    /// The inline fallback finishes on the first poll, so a no-op waker is
    /// enough — there is nothing to wake.
    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        let mut future = Box::pin(future);
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
                return value;
            }
            std::thread::yield_now();
        }
    }

    /// Inside a runtime the fetch must be handed to the blocking pool, and the
    /// caller must get the network error — not a panic from the hand-off.
    #[tokio::test]
    async fn a_fetch_inside_a_runtime_goes_off_the_worker() {
        let err = ureq_get_text_off_thread("statePath", DEAD_URL.to_string())
            .await
            .expect_err("a refused connection is an error")
            .to_string();
        assert!(err.contains("Provable statePath"), "{err}");
        assert!(err.contains(DEAD_URL), "the URL must be named: {err}");
    }

    /// Outside a runtime `spawn_blocking` would panic. The fallback has to run
    /// the fetch inline so a caller with its own executor still gets an error.
    #[test]
    fn a_fetch_without_a_runtime_runs_inline_instead_of_panicking() {
        let err = block_on(ureq_get_text_off_thread("statePath", DEAD_URL.to_string()))
            .expect_err("a refused connection is an error")
            .to_string();
        assert!(err.contains("Provable statePath"), "{err}");
    }
}
