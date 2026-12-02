//! Shared Markdown fence parser for the documentation guards.
//!
//! Two integration tests need to agree on what counts as a Rust code block in
//! a Markdown page: the doctest-wiring guard (`doc_code_policy`) and the import
//! guard (`example_import_policy`). A second copy of the fence rules would
//! drift — the first version of each guard only understood three backticks —
//! so the parser lives here and both tests use it.
//!
//! The rules are CommonMark's, because that is what rustdoc applies to an
//! `#[doc = include_str!(…)]` page:
//!
//! * an opener is three or more backticks **or** tildes, indented at most three
//!   spaces;
//! * a closer uses the same character and is at least as long as the opener;
//! * a closer carries no info string — a line like ```` ```rust ```` inside a
//!   block is text, not a new opener;
//! * an unclosed fence runs to the end of the file.

// Each guard test uses a different subset of these helpers. `mod common` is
// compiled into every test binary that imports it, so the unused ones are
// expected — CI's `-D warnings` must not fail on that.
#![allow(dead_code)]

/// A fenced code block and where it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    /// `` ` `` or `~`.
    pub marker: char,
    /// Number of fence characters on the opening line (at least three).
    pub width: usize,
    /// Info string after the marker, e.g. `rust,no_run`.
    pub info: String,
    /// 1-based line number of the opening fence.
    pub line: usize,
    /// Content lines, with the opening and closing fences removed.
    pub body: Vec<String>,
}

/// Parse every fenced block in `markdown`.
pub fn fences(markdown: &str) -> Vec<Fence> {
    let mut out = Vec::new();
    let mut current: Option<Fence> = None;

    for (index, line) in markdown.lines().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let marker = trimmed.chars().next();
        let is_fence = indent <= 3 && matches!(marker, Some('`' | '~'));
        let width = if is_fence {
            let m = marker.unwrap_or('`');
            trimmed.chars().take_while(|c| *c == m).count()
        } else {
            0
        };

        if width < 3 {
            if let Some(block) = current.as_mut() {
                block.body.push(line.to_string());
            }
            continue;
        }

        let marker = marker.unwrap_or('`');
        let info = trimmed[width..].trim().to_string();
        match current.take() {
            Some(mut block) => {
                if marker == block.marker && width >= block.width && info.is_empty() {
                    out.push(block);
                } else {
                    // Not this block's closer (wrong marker, shorter, or carries
                    // an info string): it is content inside the block.
                    block.body.push(line.to_string());
                    current = Some(block);
                }
            }
            None => {
                current = Some(Fence {
                    marker,
                    width,
                    info,
                    line: index + 1,
                    body: Vec::new(),
                });
            }
        }
    }

    // An unclosed fence still counts: rustdoc treats the rest of the page as
    // its body, so dropping it here would silently lose coverage.
    if let Some(block) = current {
        out.push(block);
    }
    out
}

/// Whether a fence is a Rust doctest block (the first info-string token).
pub fn is_rust(block: &Fence) -> bool {
    block.info.split(',').next().unwrap_or("").trim() == "rust"
}

/// The attributes after the language tag of a Rust fence.
pub fn rust_attributes(block: &Fence) -> impl Iterator<Item = &str> {
    block.info.split(',').skip(1).map(str::trim)
}

/// Every Rust fence as `(is_compile_only, line_number)`.
///
/// Only `no_run` counts as compile-only. `ignore` also avoids execution, but
/// rustdoc does not compile it at all, so accepting it here would let a page's
/// doctest coverage drop to zero while every guard stays green.
pub fn rust_blocks(markdown: &str) -> Vec<(bool, usize)> {
    fences(markdown)
        .iter()
        .filter(|block| is_rust(block))
        .map(|block| {
            let compile_only = rust_attributes(block).any(|attr| attr == "no_run");
            (compile_only, block.line)
        })
        .collect()
}

/// The body lines of every Rust fence, paired with their 1-based page line.
///
/// Used by the import guard, which needs to scan code but not the prose around
/// it: a table cell may legitimately discuss a wrong import without using it.
pub fn rust_code_lines(markdown: &str) -> Vec<(usize, String)> {
    fences(markdown)
        .into_iter()
        .filter(is_rust)
        .flat_map(|block| {
            block
                .body
                .into_iter()
                .enumerate()
                .map(move |(offset, line)| (block.line + 1 + offset, line))
        })
        .collect()
}
