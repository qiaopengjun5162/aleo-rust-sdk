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
//!
//! None of these can be caught by compiling the crate, because the failure is in
//! a Markdown file. So this test reads the files.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// Every `rust` block in the file, as `(is_compile_only, line_number)`.
///
/// Follows CommonMark's two rules, both of which matter here:
///
/// * a fence may be indented up to three spaces and is still a doctest, so a
///   block nested under a list item is checked like any other;
/// * a **closing** fence carries no info string. Without that rule a ```rust
///   line quoted *inside* a ```text block reads as a new opener and desyncs
///   everything after it.
fn rust_blocks(markdown: &str) -> Vec<(bool, usize)> {
    let mut blocks = Vec::new();
    let mut open = false;
    for (index, line) in markdown.lines().enumerate() {
        let Some(info) = line.trim_start().strip_prefix("```") else {
            continue;
        };
        let info = info.trim();
        if open {
            if info.is_empty() {
                open = false;
            }
            continue;
        }
        open = true;
        let mut parts = info.split(',');
        if parts.next().unwrap_or("").trim() != "rust" {
            continue;
        }
        let compile_only = parts.any(|attr| matches!(attr.trim(), "no_run" | "ignore"));
        blocks.push((compile_only, index + 1));
    }
    blocks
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

#[test]
fn readmes_are_compiled_as_doctests() {
    let lib_rs = read("src/lib.rs");
    for page in ["README.md", "README.zh-CN.md"] {
        assert_page_is_wired_into_doctests(&lib_rs, page);
    }
}

#[test]
fn readme_blocks_compile_without_running() {
    for page in ["README.md", "README.zh-CN.md"] {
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

/// `doc_examples.rs` is the third page with snippets, and it is an *example*
/// rather than a doctest source — so nothing above covers it. Check it is still
/// declared in the manifest, because `cargo build --all-targets` is what
/// compiles it.
#[test]
fn the_guide_example_is_still_declared() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("name = \"doc_examples\""),
        "`[[example]] name = \"doc_examples\"` is gone from Cargo.toml, so \
         `cargo build --all-targets` no longer compiles the snippets in \
         `docs/js-rust-guide.md`."
    );
    assert!(
        Path::new(&repo_root().join("examples/doc_examples.rs")).exists(),
        "Cargo.toml declares the `doc_examples` example but the file is missing"
    );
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
        vec![(true, 1), (false, 5), (true, 9), (true, 22)],
        "expected the four rust fences and neither the bash block nor the \
         ```rust line inside the text block"
    );

    // A file with no rust blocks is the failure mode case 3 exists for.
    assert!(rust_blocks("just prose\n").is_empty());
}
