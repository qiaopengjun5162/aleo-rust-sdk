//! Guards the *wiring*, not the code: the READMEs are compiled as doctests, and
//! that only holds while three things stay true.
//!
//! The README used to be nobody's job. `examples/readme_quickstart.rs` was a
//! hand-maintained mirror whose own header said "changing `README.md`'s Quick
//! Start means changing this file too" — a copy that had to be kept in sync by
//! discipline. It drifted the way copies do, and the mirror was deleted once
//! `src/lib.rs` started pulling both READMEs in with
//! `#[cfg(doctest)] #[doc = include_str!(…)]`.
//!
//! That leaves three ways for the check to rot silently, all of them invisible
//! until someone copies a snippet that no longer compiles:
//!
//! 1. Someone drops the `#[cfg(doctest)]` item — the READMEs go back to being
//!    plain markdown nobody compiles.
//! 2. Someone adds a ```rust block without `no_run` — CI then *runs* it, and a
//!    placeholder like `"APrivateKey1..."` turns a doc typo into a red build.
//! 3. Someone rewrites a block as ```text or indents it — coverage drops to zero
//!    without any test changing state.
//! 4. Someone marks a block `ignore` — rustdoc then does not compile it at all,
//!    which also drops coverage while every other check stays green.
//!
//! None of these can be caught by compiling the crate, because the failure is in
//! a Markdown file. So this test reads the files.

mod common;

use common::{rust_blocks, rust_code_lines};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Every Markdown page whose code blocks are compiled by `cargo test --doc`.
///
/// Each one is wired into `src/lib.rs` with `#[cfg(doctest)]
/// #[doc = include_str!(…)]`, and each was previously guarded by a hand-copied
/// mirror instead — `examples/readme_quickstart.rs` for the two front pages and
/// `examples/doc_examples.rs` for the guide. Both mirrors are gone.
const DOC_PAGES: [&str; 3] = ["README.md", "README.zh-CN.md", "docs/js-rust-guide.md"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn assert_page_is_wired_into_doctests(lib_rs: &str, page: &str) {
    let needle = format!("include_str!(\"../{page}\")");
    assert!(
        lib_rs.contains(&needle),
        "src/lib.rs no longer pulls `{page}` into doctests (`{needle}` is gone). \
         Without it the page's code blocks are plain markdown again, and the first \
         person to copy one finds out it stopped compiling. Re-add the \
         `#[cfg(doctest)] #[doc = include_str!(\"../{page}\")]` item."
    );
}

fn assert_every_block_is_compile_only(page: &str, markdown: &str) {
    let blocks = rust_blocks(markdown);
    assert!(
        !blocks.is_empty(),
        "`{page}` has no ```rust blocks at all. Either the language tag changed \
         (```rust → ```text or an indented block) or the snippets were removed; \
         both drop doctest coverage to zero."
    );
    for (has_no_run, line) in blocks {
        assert!(
            has_no_run,
            "`{page}:{line}` opens a ```rust block without `no_run`. Doctests \
             execute by default, so CI would run this snippet: a placeholder like \
             `\"APrivateKey1...\"` fails at runtime, and a real node call makes the \
             build depend on the network. Mark it ```rust,no_run — behaviour is \
             covered by the `#[ignore]`d tests in `tests/live_contract.rs`."
        );
    }
}

/// The pages `src/lib.rs` actually pulls into doctests. A one-way check ("every
/// listed page is wired") lets someone silently shrink this test's scope by
/// deleting both an entry here and its `include_str!` item in lib.rs — the
/// page's snippets go back to being plain Markdown and nothing goes red.
fn doctest_pages_in_lib(lib_rs: &str) -> BTreeSet<String> {
    const MARKER: &str = "include_str!(\"../";
    let mut pages = BTreeSet::new();
    let mut rest = lib_rs;
    while let Some(offset) = rest.find(MARKER) {
        let after = &rest[offset + MARKER.len()..];
        if let Some(end) = after.find("\")") {
            pages.insert(after[..end].to_string());
        }
        rest = after;
    }
    pages
}

#[test]
fn every_page_with_snippets_is_compiled_as_a_doctest() {
    let lib_rs = read("src/lib.rs");
    for page in DOC_PAGES {
        assert_page_is_wired_into_doctests(&lib_rs, page);
    }
    // The reverse direction is the one that used to be missing: no entry in
    // this list may be dropped just because its lib.rs item was dropped too.
    let wired = doctest_pages_in_lib(&lib_rs);
    let listed: BTreeSet<String> = DOC_PAGES.iter().map(|p| p.to_string()).collect();
    assert_eq!(
        wired, listed,
        "src/lib.rs doctest pages and DOC_PAGES must be the same set. \
         lib.rs has {wired:?}; DOC_PAGES has {listed:?}. A page compiled as a \
         doctest but absent here has no policy guard, and a page present here \
         but not compiled has no coverage."
    );
}

#[test]
fn every_documented_block_compiles_without_running() {
    for page in DOC_PAGES {
        let markdown = read(page);
        assert_every_block_is_compile_only(page, &markdown);
    }
}

/// The two pages are translations of each other, and a reader who switches
/// languages expects the same snippets. Comparing block *counts* catches the
/// common drift: a section added to one page and forgotten in the other.
#[test]
fn both_readmes_have_the_same_number_of_code_blocks() {
    let english = rust_blocks(&read("README.md")).len();
    let chinese = rust_blocks(&read("README.zh-CN.md")).len();
    assert_eq!(
        english, chinese,
        "README.md has {english} ```rust blocks and README.zh-CN.md has {chinese}. \
         The pages are kept in step; a new snippet on one side owes the other a \
         translation, not omission."
    );
}

/// The mirrors, gone. A copy kept in step by a comment ("change both") is not a
/// build step; if one comes back, two sources disagree and the guard above only
/// proves the Markdown one compiles.
#[test]
fn the_mirror_examples_stay_deleted() {
    for gone in ["examples/readme_quickstart.rs", "examples/doc_examples.rs"] {
        assert!(
            !repo_root().join(gone).exists(),
            "`{gone}` is a hand-copied mirror of a page that `cargo test --doc` \
             already compiles. Keeping it means two copies to update."
        );
    }
}

/// The parser above decides whether every other test in this file means
/// anything. These cases pin the shapes it has to get right — each one is a way
/// the real files have looked or could plausibly look.
#[test]
fn the_fence_parser_handles_the_shapes_that_matter() {
    let markdown = "\
```rust,no_run
let a = 1;
```

```rust
let b = 2;
```

  ```rust,no_run
  // nested under a list item: rustdoc still compiles this
  ```

```bash
echo not-rust
```

```text
```rust
not a fence — this is inside a text block
```

```rust,ignore
let c = 3;
```
";
    let blocks = rust_blocks(markdown);
    assert_eq!(
        blocks,
        vec![(true, 1), (false, 5), (true, 9), (false, 22)],
        "expected the four rust fences and neither the bash block nor the \
         ```rust line inside the text block. The `ignore` block is `false`: \
         rustdoc does not compile it, so it is not compile-only."
    );

    // A file with no rust blocks is the failure mode case 3 exists for.
    assert!(rust_blocks("just prose\n").is_empty());
}

/// CommonMark allows fences of three or more backticks **or** tildes. The first
/// parser only stripped three backticks: a four-backtick closer left `open`
/// stuck forever, so every later block — including a bare ```rust — was
/// skipped. rustdoc would still compile and run those blocks.
#[test]
fn the_fence_parser_handles_longer_and_tilde_fences() {
    let markdown = "\
````rust
let a = 1;
````

~~~rust,no_run
let b = 2;
~~~

  ~~~~rust,no_run
  let c = 3;
  ~~~~

````text
```rust
this line is inside a longer fence, not a new opener
````

```rust
let d = 4;
```
";
    let blocks = rust_blocks(markdown);
    assert_eq!(
        blocks,
        vec![(false, 1), (true, 5), (true, 9), (false, 18)],
        "four-backtick, tilde, and indented longer fences must all be parsed, \
         the ```rust line inside the text fence must be ignored, and the final \
         bare ```rust must still be seen (the old parser desynced here)"
    );
}

/// A longer closing fence closes a shorter opener (CommonMark), but a shorter
/// one does not. Pinned so the width comparison cannot be dropped.
#[test]
fn a_closer_must_use_the_same_marker_and_not_be_shorter() {
    let closed = "```rust,no_run\nlet a = 1;\n````\n";
    assert_eq!(rust_blocks(closed), vec![(true, 1)]);

    let still_open = "````rust,no_run\nlet a = 1;\n```\nlet b = 2;\n";
    // The three-backtick line is content, not a closer; the fence runs to EOF.
    let blocks = rust_blocks(still_open);
    assert_eq!(blocks, vec![(true, 1)]);
    assert_eq!(rust_code_lines(still_open).len(), 3);
}
