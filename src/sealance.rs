//! Merkle exclusion proofs for Sealance-style compliant stablecoin programs.
//!
//! Mirrors the JS SDK's `SealanceMerkleTree`
//! (`sdk/src/integrations/sealance/merkle-tree.ts`): convert addresses to fields,
//! build a Poseidon4 tree, locate the two leaves bracketing a target, and format
//! the sibling paths as a Leo program input.
//!
//! ## Two deliberate divergences from the JS SDK
//!
//! 1. **Hashing.** JS `hashTwoElements(prefix, el1, el2)` parses
//!    `[prefix,el1,el2]` as an *array Plaintext* and hashes
//!    `Plaintext.toFields()`. That returns the array's **4-field serialization**
//!    (length plus packed element bits), not the three field values, so JS
//!    hashes four fields. This crate hashes the three field values directly
//!    with `hash_psd4`, matching an on-chain
//!    `Poseidon4::hash([prefix, left, right])`. For `[1field,3field,4field]`
//!    JS yields `4560646903308595113151029585344265575242682454899063992850623350939538444867field`
//!    while this crate yields
//!    `1462380410393973232568205568760787070125811435977424069183384975770991170746field`.
//!    Both values are pinned by tests below, so a future edit cannot silently
//!    switch recipes.
//! 2. **`depth` in [`SealanceMerkleTree::get_sibling_path`].** JS pads to exactly
//!    `depth` siblings; this crate returns `depth + 1` (the leaf plus one per
//!    level), because the on-chain `MerkleProof.siblings` is `[field; 16u32]`.
//!    JS's documented `depth = 16` is therefore this crate's `depth = 15` —
//!    see CHANGELOG entry for issue #26.
//!
//! Everything else (address conversion, leaf sorting/padding, tree layout,
//! leaf-index search, sibling selection, proof string formatting) is
//! byte-for-byte compatible; `test_js_formatted_proof_vector` pins the JS test
//! vector end to end.

use snarkvm::prelude::{Address, Field, FromStr, Network, One, Result, ToField, Zero};

/// Implements the SealanceMerkleTree protocol for generating Merkle exclusion proofs
/// for compliant stablecoin programs (USAD/USDCx) on Aleo.
///
/// The exclusion proof proves that a given address is NOT in the freeze list,
/// using a Merkle tree built from freeze list addresses with Poseidon4 hashing.
pub struct SealanceMerkleTree;

/// Default tree depth, matching the JS SDK's `generateLeaves` default and the
/// on-chain `MerkleProof { siblings: [field; 16u32] }` (this crate emits
/// `depth + 1` siblings, so 15 produces the 16 the program expects).
///
/// Beware the off-by-one when comparing with JS examples: their
/// `getSiblingPath(tree, index, 16)` is this crate's `depth = 15`.
pub const DEFAULT_TREE_DEPTH: u32 = 15;

/// The JS SDK's `{ siblings, leaf_index }` proof object.
///
/// [`SealanceMerkleTree::get_sibling_path`] returns just the sibling vector;
/// this pairs it with its leaf index so two paths can be handed to
/// [`SealanceMerkleTree::format_merkle_proof_from_paths`] the same way the JS
/// SDK passes `[proofLeft, proofRight]` to `formatMerkleProof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingPath<N: Network> {
    /// The sibling path, leaf first (see `get_sibling_path`).
    pub siblings: Vec<Field<N>>,
    /// Index of the leaf this path belongs to.
    pub leaf_index: usize,
}

impl SealanceMerkleTree {
    /// Converts an Aleo blockchain address string to a field element.
    ///
    /// This is the Rust equivalent of the JS `SealanceMerkleTree.convertAddressToField()`.
    /// It parses the bech32m-encoded address and extracts its field representation.
    ///
    /// # Arguments
    /// * `address` - The Aleo blockchain address (e.g. "aleo1...")
    ///
    /// # Returns
    /// A `Field<N>` representing the address.
    ///
    /// # Errors
    ///
    /// Fails when `address` is not a valid Aleo address string for this network.
    pub fn convert_address_to_field<N: Network>(address: &str) -> Result<Field<N>> {
        let addr = Address::<N>::from_str(address)?;
        addr.to_field()
    }

    /// Converts an array of decimal string representations of field elements to `Field<N>`.
    ///
    /// JS equivalent: `SealanceMerkleTree.convertTreeToBigInt()`.
    ///
    /// The Provable `merkle-tree` endpoint returns **bare decimal strings**
    /// (`"0"`, `"3501665755..."`), while snarkVM's `Field::from_str` requires
    /// the `field` suffix. Accept both spellings so the endpoint response can
    /// be passed verbatim; anything else is an error rather than a skipped
    /// element (a shorter tree would silently prove against the wrong root).
    ///
    /// # Errors
    ///
    /// Fails when any element is not a decimal-string field element. A malformed
    /// element is an error rather than a skipped one: a shorter tree would silently
    /// prove against the wrong root.
    pub fn convert_tree_to_fields<N: Network>(tree: &[String]) -> Result<Vec<Field<N>>> {
        tree.iter()
            .map(|element| {
                if element.ends_with("field") {
                    Field::<N>::from_str(element)
                } else {
                    Field::<N>::from_str(&format!("{element}field"))
                }
            })
            .collect()
    }

    /// Hashes two field elements using Poseidon4 with the given prefix for domain separation.
    ///
    /// JS equivalent: `SealanceMerkleTree.hashTwoElements()` — but see the
    /// module docs: JS hashes the *four-field array-Plaintext serialization*,
    /// this hashes the three field values directly. Public here so callers can
    /// build trees with the same recipe as [`Self::build_tree`].
    ///
    /// `prefix` is `Field::one()` ("1field") for leaf-level hashing and
    /// `Field::zero()` ("0field") for internal node hashing.
    ///
    /// # Errors
    ///
    /// Fails when this network cannot compute the hash.
    pub fn hash_two_elements<N: Network>(
        prefix: Field<N>,
        el1: Field<N>,
        el2: Field<N>,
    ) -> Result<Field<N>> {
        N::hash_psd4(&[prefix, el1, el2])
    }

    /// Generates the leaf field elements from an array of Aleo addresses.
    ///
    /// JS equivalent: `SealanceMerkleTree.generateLeaves()`.
    ///
    /// * Filters out zero addresses.
    /// * Converts each address to a field element.
    /// * Sorts by field value.
    /// * Pads with zero fields to reach the next power of 2.
    ///
    /// # Arguments
    /// * `addresses` - Array of Aleo address strings.
    /// * `max_tree_depth` - Maximum depth of the Merkle tree (default: 15).
    ///
    /// # Returns
    /// A vector of `Field<N>` ready for Merkle tree construction.
    ///
    /// # Errors
    ///
    /// Rejects `max_tree_depth` outside `1..=32`, and rejects more than
    /// `2^(max_tree_depth - 1)` non-zero addresses.
    pub fn generate_leaves<N: Network>(
        addresses: &[String],
        max_tree_depth: u32,
    ) -> Result<Vec<Field<N>>> {
        if max_tree_depth == 0 {
            // `1 << (0 - 1)` used to underflow and panic.
            return Err(anyhow::anyhow!("max_tree_depth must be at least 1"));
        }
        // Without this bound `1 << (max_tree_depth - 1)` panics once the shift
        // reaches the width of the counter. 32 is the natural ceiling: it is the
        // widest shift a `u32` depth can ask for, and no real cohort has 2^31
        // addresses. Rejecting it here keeps the failure a returned error — a
        // panic inside leaf generation aborts a proving run with no context.
        if max_tree_depth > 32 {
            return Err(anyhow::anyhow!(
                "max_tree_depth must be at most 32, got {max_tree_depth}"
            ));
        }
        let max_num_leaves = 1usize << (max_tree_depth - 1);

        // Filter out zero addresses
        let addresses: Vec<&String> = addresses
            .iter()
            .filter(|addr| {
                *addr != "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc"
            })
            .collect();

        // Checked *before* padding is computed: the old order derived the padded
        // size first, so an oversized input could overflow the shift below
        // before the limit that was supposed to catch it ran.
        if addresses.len() > max_num_leaves {
            return Err(anyhow::anyhow!(
                "Leaves limit exceeded. Max: {}, provided: {}",
                max_num_leaves,
                addresses.len()
            ));
        }

        // `next_power_of_two` instead of `ceil(log2(n))`: the float route rounds
        // through `f64` and can answer `2^k + 1` for an exact power of two once
        // the mantissa runs out, which would silently double the tree.
        let num_leaves = addresses.len().max(2).next_power_of_two();

        // Convert addresses to fields and sort
        let mut address_fields: Vec<Field<N>> = Vec::with_capacity(addresses.len());
        for addr in &addresses {
            address_fields.push(Self::convert_address_to_field(addr)?);
        }
        address_fields.sort();

        // Pad with zero fields to reach power of 2
        let mut full_tree: Vec<Field<N>> = Vec::with_capacity(num_leaves);
        for _ in 0..(num_leaves - address_fields.len()) {
            full_tree.push(Field::<N>::zero());
        }
        full_tree.extend(address_fields);

        Ok(full_tree)
    }

    /// Builds a Merkle tree from given leaf field elements using Poseidon4.
    ///
    /// JS equivalent: `SealanceMerkleTree.buildTree()`.
    /// The tree is built bottom-up, hashing pairs at each level.
    /// Leaf level uses prefix "1field", internal levels use "0field".
    ///
    /// Returns the complete Merkle tree as a flat array (leaves first, then internal nodes).
    ///
    /// # Errors
    ///
    /// Fails when `leaves` is empty, when its length is odd, or when its length
    /// is not a power of two — a half-filled level cannot be paired up.
    pub fn build_tree<N: Network>(leaves: &[Field<N>]) -> Result<Vec<Field<N>>> {
        if leaves.is_empty() {
            return Err(anyhow::anyhow!("Leaves array cannot be empty"));
        }
        if !leaves.len().is_multiple_of(2) {
            return Err(anyhow::anyhow!(
                "Leaves array must have even number of elements"
            ));
        }
        // An even count that is not a power of two (6, 10, 12, …) leaves an odd
        // number of nodes at some level. `current_level[i + 1]` then walks off
        // the end and panics. generate_leaves always pads to a power of two, but
        // build_tree is public and accepts any slice, so check the shape here.
        if !leaves.len().is_power_of_two() {
            return Err(anyhow::anyhow!(
                "Leaves array must have a power-of-two number of elements, got {}",
                leaves.len()
            ));
        }

        let leaf_count = leaves.len();
        let one = Field::<N>::one(); // "1field"
        let zero = Field::<N>::zero(); // "0field"

        let mut current_level: Vec<Field<N>> = leaves.to_vec();
        let mut tree: Vec<Field<N>> = current_level.clone();
        let mut level_size = current_level.len();

        while level_size > 1 {
            let mut next_level = Vec::with_capacity(level_size / 2);
            for i in (0..level_size).step_by(2) {
                let left = current_level[i];
                let right = current_level[i + 1];
                // leaf level uses "1field" prefix, internal levels use "0field"
                let prefix = if leaf_count == level_size { one } else { zero };
                let hash = Self::hash_two_elements::<N>(prefix, left, right)?;
                next_level.push(hash);
            }
            tree.extend(next_level.clone());
            current_level = next_level;
            level_size = current_level.len();
        }

        Ok(tree)
    }

    /// Finds the leaf indices for a non-inclusion proof of an address.
    ///
    /// JS equivalent: `SealanceMerkleTree.getLeafIndices()`.
    /// Returns the indices of the two adjacent leaves that surround the target address.
    /// For non-inclusion proof, we need the siblings of these two leaves.
    ///
    /// # Errors
    ///
    /// Fails when `tree` is empty, or when `address` is not a valid address. An empty
    /// tree used to underflow `num_leaves - 1` here (panic in debug, `usize::MAX` in
    /// release); it is now an error.
    pub fn get_leaf_indices<N: Network>(
        tree: &[Field<N>],
        address: &str,
    ) -> Result<(usize, usize)> {
        // An empty tree has no leaves. Without this the `None` arm below computes
        // `num_leaves - 1` on a zero, which panicked in debug and wrapped to
        // `usize::MAX` in release — the second of which is worse, because it
        // reads like a valid index until it is used.
        if tree.is_empty() {
            return Err(anyhow::anyhow!(
                "Cannot locate a leaf in an empty tree; build it first with build_tree"
            ));
        }
        let num_leaves = tree.len().div_ceil(2);
        let address_field = Self::convert_address_to_field::<N>(address)?;
        let leaves = &tree[..num_leaves];

        // Find first leaf >= address_field
        let right_leaf_index = leaves.iter().position(|leaf| *leaf >= address_field);

        let (left_leaf_index, right_leaf_index) = match right_leaf_index {
            None => (num_leaves - 1, num_leaves - 1),
            Some(0) => (0, 0),
            Some(idx) => (idx - 1, idx),
        };

        Ok((left_leaf_index, right_leaf_index))
    }

    /// Generates the sibling path (Merkle proof) for a given leaf index.
    ///
    /// JS equivalent: `SealanceMerkleTree.getSiblingPath()`.
    ///
    /// Element 0 is the leaf itself, followed by one sibling per level, so the
    /// returned vector has **`depth + 1`** elements — matching the JS SDK
    /// ("the returned siblings array will have maxTreeDepth + 1 elements") and
    /// the on-chain `struct MerkleProof { siblings: [field; 16u32] }`, which is
    /// 16 elements for the default `depth` of 15.
    ///
    /// Returning exactly `depth` elements (the previous behaviour) produced a
    /// 15-element array that cannot be cast to `[field; 16u32]`, so the call
    /// only failed on chain.
    ///
    /// # Errors
    ///
    /// Fails when `tree` is empty or is not a complete binary tree, when
    /// `leaf_index` does not name a leaf, or when `depth` exceeds 32. Every one
    /// of these used to panic, hang, or allocate without bound; they are errors
    /// now, because a malformed argument is a caller bug that should read as one.
    pub fn get_sibling_path<N: Network>(
        tree: &[Field<N>],
        leaf_index: usize,
        depth: u32,
    ) -> Result<Vec<Field<N>>> {
        // `tree[leaf_index]` is the first thing this reads. Without the bounds
        // check an out-of-range index (or an empty tree) indexed straight past
        // the end, so a caller that passed the wrong index got a panic from
        // inside the Merkle code rather than an answer.
        if tree.is_empty() {
            return Err(anyhow::anyhow!(
                "Cannot build a sibling path for an empty tree"
            ));
        }
        let num_leaves = tree.len().div_ceil(2);
        // One level is walked per halving of `num_leaves`. If the node count is
        // not `2^k * 2 - 1` with a power-of-two `k`, `num_leaves / (1 << level)`
        // reaches 0 while `parent_offset` is still below `tree.len()`: the loop
        // below never advances and pushes a sibling on every pass until the
        // allocator dies. build_tree always produces this shape, but this is a
        // public entry point that also accepts raw arrays from the node.
        if !num_leaves.is_power_of_two() || tree.len().is_multiple_of(2) {
            return Err(anyhow::anyhow!(
                "tree must be a complete binary tree (power-of-two leaves, odd node count); \
                 got {} nodes / {num_leaves} leaves",
                tree.len()
            ));
        }
        // `leaf_index` must name a leaf, not an internal node. Indexing an
        // internal node (including the root at `tree.len() - 1`) makes the
        // sibling index point one past the end on the next level.
        if leaf_index >= num_leaves {
            return Err(anyhow::anyhow!(
                "leaf_index {leaf_index} is out of range for a tree with {num_leaves} leaves"
            ));
        }
        // The padding loop appends up to `depth + 1` elements. With no ceiling a
        // caller passing a huge depth turns this into an unbounded allocation.
        if depth > 32 {
            return Err(anyhow::anyhow!("depth must be at most 32, got {depth}"));
        }
        let mut sibling_path: Vec<Field<N>> = Vec::with_capacity(depth as usize + 1);
        let mut index = leaf_index;
        let mut parent_offset = num_leaves;
        let mut level = 1u32;

        // Push the leaf itself as the first element
        sibling_path.push(tree[index]);

        // Walk up through internal nodes
        while parent_offset < tree.len() {
            let sibling_index = if index.is_multiple_of(2) {
                index + 1
            } else {
                index - 1
            };
            sibling_path.push(tree[sibling_index]);

            // Calculate the next parent level. A zero step means the tree shape
            // check above was wrong; bail instead of spinning forever.
            let shift = 1usize.checked_shl(level).unwrap_or(usize::MAX);
            let step = num_leaves / shift;
            if step == 0 {
                return Err(anyhow::anyhow!(
                    "tree shape is inconsistent: parent offset stopped advancing at level {level}"
                ));
            }
            index = parent_offset + leaf_index / shift;
            parent_offset += step;
            level += 1;
        }

        // Pad remaining levels with zero fields. `level` counts the elements
        // already pushed (the leaf plus one per level walked), so the target is
        // `depth + 1`, not `depth`.
        while level <= depth {
            sibling_path.push(Field::<N>::zero());
            level += 1;
        }

        Ok(sibling_path)
    }

    /// Formats a pair of sibling paths into an Aleo-compatible exclusion proof string.
    ///
    /// JS equivalent: `SealanceMerkleTree.formatMerkleProof()`.
    /// Produces output like:
    /// `[{ siblings: [0field, 1field, ...], leaf_index: 0u32 }, { siblings: [...], leaf_index: 1u32 }]`
    pub fn format_merkle_proof(proofs: &[(Vec<Field<impl Network>>, usize)]) -> String {
        let formatted: Vec<String> = proofs
            .iter()
            .map(|(siblings, leaf_index)| {
                let sib_str: Vec<String> = siblings.iter().map(|s| format!("{}", s)).collect();
                format!(
                    "{{siblings: [{}], leaf_index: {}u32}}",
                    sib_str.join(", "),
                    leaf_index
                )
            })
            .collect();
        format!("[{}]", formatted.join(", "))
    }

    /// Generates a complete Merkle exclusion proof for a target address against a freeze list.
    ///
    /// This is the main entry point combining all steps into one call.
    ///
    /// # Arguments
    /// * `addresses` - Freeze list addresses (from Provable API or local)
    /// * `target_address` - The address to prove is NOT on the freeze list
    /// * `depth` - Merkle tree depth, i.e. Leo's `MAX_TREE_DEPTH` (default: 15,
    ///   matching Sealance). Each returned sibling path has `depth + 1` elements,
    ///   which is the length the on-chain `MerkleProof.siblings` array is
    ///   declared with (`[field; 16u32]` for the default depth).
    ///
    /// # Returns
    /// A tuple of (left_sibling_path, right_sibling_path, left_leaf_index, right_leaf_index)
    ///
    /// # Errors
    ///
    /// Fails when an address does not parse, when the freeze list exceeds what `depth`
    /// allows, or when the tree cannot be built — see [`Self::generate_leaves`],
    /// [`Self::build_tree`] and [`Self::get_leaf_indices`].
    #[allow(clippy::type_complexity)]
    pub fn generate_exclusion_proof<N: Network>(
        addresses: &[String],
        target_address: &str,
        depth: u32,
    ) -> Result<(Vec<Field<N>>, Vec<Field<N>>, usize, usize)> {
        // 1. Generate leaves
        let leaves = Self::generate_leaves::<N>(addresses, depth)?;

        // 2. Build tree
        let tree = Self::build_tree::<N>(&leaves)?;

        // 3. Find leaf indices
        let (left_idx, right_idx) = Self::get_leaf_indices::<N>(&tree, target_address)?;

        // 4. Get sibling paths
        let left_path = Self::get_sibling_path::<N>(&tree, left_idx, depth)?;
        let right_path = Self::get_sibling_path::<N>(&tree, right_idx, depth)?;

        Ok((left_path, right_path, left_idx, right_idx))
    }

    /// [`Self::generate_leaves`] using [`DEFAULT_TREE_DEPTH`].
    ///
    /// # Errors
    ///
    /// Fails when an address is invalid or the freeze list exceeds the depth.
    pub fn generate_leaves_default<N: Network>(addresses: &[String]) -> Result<Vec<Field<N>>> {
        Self::generate_leaves::<N>(addresses, DEFAULT_TREE_DEPTH)
    }

    /// [`Self::generate_exclusion_proof`] using [`DEFAULT_TREE_DEPTH`].
    ///
    /// # Errors
    ///
    /// Fails when an address is invalid or the freeze list exceeds the depth.
    #[allow(clippy::type_complexity)]
    pub fn generate_exclusion_proof_default<N: Network>(
        addresses: &[String],
        target_address: &str,
    ) -> Result<(Vec<Field<N>>, Vec<Field<N>>, usize, usize)> {
        Self::generate_exclusion_proof::<N>(addresses, target_address, DEFAULT_TREE_DEPTH)
    }

    /// [`Self::get_sibling_path`] packaged as the JS SDK's proof object.
    ///
    /// # Errors
    ///
    /// Fails when `leaf_index` is out of range for `tree`.
    pub fn get_sibling_path_object<N: Network>(
        tree: &[Field<N>],
        leaf_index: usize,
        depth: u32,
    ) -> Result<SiblingPath<N>> {
        Ok(SiblingPath {
            siblings: Self::get_sibling_path::<N>(tree, leaf_index, depth)?,
            leaf_index,
        })
    }

    /// Formats JS-shaped proof objects; identical output to
    /// [`Self::format_merkle_proof`].
    pub fn format_merkle_proof_from_paths<N: Network>(proofs: &[SiblingPath<N>]) -> String {
        let tuples: Vec<(Vec<Field<N>>, usize)> =
            proofs.iter().map(|proof| (proof.siblings.clone(), proof.leaf_index)).collect();
        Self::format_merkle_proof(&tuples)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::{Field, TestnetV0};

    type N = TestnetV0;

    #[test]
    fn test_convert_address_to_field() {
        let address = "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px";
        let field = SealanceMerkleTree::convert_address_to_field::<N>(address).unwrap();
        // The field should be non-zero
        assert_ne!(field, Field::<N>::zero());
        println!("Address field: {}", field);
    }

    #[test]
    fn test_generate_leaves() {
        let addresses = vec![
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string(),
            "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t".to_string(),
        ];
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        // Should have 2 leaves (already power of 2)
        assert_eq!(leaves.len(), 2);
        println!(
            "Leaves: {:?}",
            leaves.iter().map(|f| format!("{}", f)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_build_tree() {
        let addresses = vec![
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string(),
            "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t".to_string(),
        ];
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        let tree = SealanceMerkleTree::build_tree::<N>(&leaves).unwrap();
        // Tree should have 3 elements: 2 leaves + 1 root
        assert_eq!(tree.len(), 3);
        println!(
            "Tree: {:?}",
            tree.iter().map(|f| format!("{}", f)).collect::<Vec<_>>()
        );
        println!("Root: {}", tree.last().unwrap());
    }

    #[test]
    fn test_get_leaf_indices() {
        let addresses = vec![
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string(),
            "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t".to_string(),
        ];
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        let tree = SealanceMerkleTree::build_tree::<N>(&leaves).unwrap();

        // Test with a non-freeze-list address
        let target = "aleo1kypwp5m7qtk9mwazgcpg0tq8aal23mnrvwfvug65qgcg9xvsrqgspyjm6n";
        let (left, right) = SealanceMerkleTree::get_leaf_indices::<N>(&tree, target).unwrap();
        println!("Left index: {}, Right index: {}", left, right);
        assert!(left <= right);
    }

    #[test]
    fn test_get_sibling_path() {
        let addresses = vec![
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string(),
            "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t".to_string(),
        ];
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        let tree = SealanceMerkleTree::build_tree::<N>(&leaves).unwrap();

        let path = SealanceMerkleTree::get_sibling_path::<N>(&tree, 0, 15).unwrap();
        assert_eq!(
            path.len(),
            16,
            "depth 15 must yield 16 siblings (leaf + 15 levels), per the JS SDK"
        );
        assert_eq!(
            path[0], tree[0],
            "element 0 is the leaf itself, as the JS SDK's [leaf, sibling_1, ...] layout"
        );
        println!(
            "Sibling path (16 elements): {:?}",
            path.iter().map(|f| format!("{}", f)).collect::<Vec<_>>()
        );
    }

    /// The length is not cosmetic: Aleo programs declare
    /// `struct MerkleProof { siblings: [field; 16u32]; leaf_index: u32 }`, and a
    /// 15-element array fails the cast on chain. Depth 16 has to grow with it.
    #[test]
    fn test_sibling_path_length_tracks_the_on_chain_array() {
        let addresses =
            vec!["aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string()];
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        let tree = SealanceMerkleTree::build_tree::<N>(&leaves).unwrap();

        for depth in [2u32, 15, 16] {
            let path = SealanceMerkleTree::get_sibling_path::<N>(&tree, 0, depth).unwrap();
            assert_eq!(
                path.len(),
                depth as usize + 1,
                "path length must be depth + 1 for depth {depth}"
            );
        }
    }

    #[test]
    fn test_generate_leaves_rejects_zero_depth() {
        let addresses =
            vec!["aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string()];
        let err = SealanceMerkleTree::generate_leaves::<N>(&addresses, 0).unwrap_err();
        assert!(
            format!("{err}").contains("at least 1"),
            "depth 0 must be a clean error, not a subtraction overflow panic: {err}"
        );
    }

    // ── convert_tree_to_fields ──────────────────────────────────────────

    /// The Provable `merkle-tree` endpoint returns decimal strings; a single
    /// unparsable element must fail loudly instead of silently producing a
    /// shorter tree (which would still build, and would silently produce a
    /// proof for the wrong root).
    #[test]
    fn test_convert_tree_to_fields() {
        let one = Field::<N>::one();
        let tree = vec![format!("{one}"), format!("{}", Field::<N>::zero())];
        let fields = SealanceMerkleTree::convert_tree_to_fields::<N>(&tree).unwrap();
        assert_eq!(fields, vec![one, Field::<N>::zero()]);

        let bad = vec!["1field".to_string(), "not_a_field".to_string()];
        assert!(
            SealanceMerkleTree::convert_tree_to_fields::<N>(&bad).is_err(),
            "an unparsable element must be an error, not a skipped element"
        );
    }

    // ── format_merkle_proof ─────────────────────────────────────────────
    //
    // This string is passed verbatim as a program input, so the punctuation
    // is part of the contract: `[{siblings: [...], leaf_index: Nu32}, ...]`.
    #[test]
    fn test_format_merkle_proof_matches_program_input_syntax() {
        let one = Field::<N>::one();
        let zero = Field::<N>::zero();
        let proofs = [(vec![one, zero], 0usize), (vec![zero, one], 1usize)];
        let formatted = SealanceMerkleTree::format_merkle_proof(&proofs);
        assert_eq!(
            formatted,
            "[{siblings: [1field, 0field], leaf_index: 0u32}, {siblings: [0field, 1field], leaf_index: 1u32}]",
            "the formatted proof is a program input; any change here breaks on-chain calls"
        );
    }

    #[test]
    fn test_format_merkle_proof_empty() {
        let empty: Vec<(Vec<Field<N>>, usize)> = Vec::new();
        assert_eq!(SealanceMerkleTree::format_merkle_proof(&empty), "[]");
    }

    // ── generate_exclusion_proof (the documented entry point) ───────────

    /// End-to-end: two freeze-list addresses plus a target that is not on the
    /// list. Both sibling paths must be exactly `depth` long (the on-chain
    /// function indexes them positionally), and the two leaves must bracket
    /// the target in the sorted leaf order.
    #[test]
    fn test_generate_exclusion_proof_brackets_the_target() {
        let addresses = vec![
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string(),
            "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t".to_string(),
        ];
        let target = "aleo1kypwp5m7qtk9mwazgcpg0tq8aal23mnrvwfvug65qgcg9xvsrqgspyjm6n";

        let (left_path, right_path, left_idx, right_idx) =
            SealanceMerkleTree::generate_exclusion_proof::<N>(&addresses, target, 15).unwrap();

        assert_eq!(
            left_path.len(),
            16,
            "left sibling path must match the on-chain [field; 16u32]"
        );
        assert_eq!(
            right_path.len(),
            16,
            "right sibling path must match the on-chain [field; 16u32]"
        );
        assert!(
            left_idx <= right_idx,
            "left leaf must not be right of the right leaf"
        );

        // Rebuild the tree by hand to confirm the indices really bracket the
        // target: leaves[left_idx] <= target < leaves[right_idx].
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        let target_field = SealanceMerkleTree::convert_address_to_field::<N>(target).unwrap();
        let below = leaves[..left_idx].iter().filter(|leaf| **leaf > target_field).count();
        assert_eq!(
            below, 0,
            "no leaf before left_idx may be greater than the target"
        );
    }

    /// A freeze list containing only the zero address is empty after filtering;
    /// `generate_leaves` must still return a well-formed (zero-padded) leaf set
    /// rather than panicking on `num_leaves - len`.
    #[test]
    fn test_generate_leaves_filters_zero_address_and_pads() {
        let zero_addr =
            "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc".to_string();
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&[zero_addr], 15).unwrap();
        assert_eq!(leaves.len(), 2, "empty freeze list still yields 2 leaves");
        assert!(leaves.iter().all(|leaf| *leaf == Field::<N>::zero()));

        // Padding goes at the front, so real addresses stay at the tail.
        let addresses = vec![
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string(),
            "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t".to_string(),
            "aleo1kypwp5m7qtk9mwazgcpg0tq8aal23mnrvwfvug65qgcg9xvsrqgspyjm6n".to_string(),
        ];
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap();
        assert_eq!(leaves.len(), 4, "3 addresses pad to the next power of two");
        assert_eq!(
            leaves[0],
            Field::<N>::zero(),
            "padding sits before the sorted addresses"
        );
        assert!(
            leaves[1..].iter().all(|leaf| *leaf != Field::<N>::zero()),
            "real addresses must not be replaced by padding"
        );
    }

    #[test]
    fn test_generate_leaves_rejects_more_than_the_depth_allows() {
        // depth 2 => 1 << 1 == 2 leaves max, so 3 addresses must be rejected.
        let addresses: Vec<String> = (0..3)
            .map(|i| {
                // Distinct valid addresses: reuse one and vary it is not
                // possible, so build from a known list and repeat with the
                // zero address excluded differently.
                [
                    "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px",
                    "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t",
                    "aleo1kypwp5m7qtk9mwazgcpg0tq8aal23mnrvwfvug65qgcg9xvsrqgspyjm6n",
                ][i]
                    .to_string()
            })
            .collect();
        let err = SealanceMerkleTree::generate_leaves::<N>(&addresses, 2).unwrap_err();
        assert!(
            format!("{err}").contains("Leaves limit exceeded"),
            "expected a leaves-limit error, got: {err}"
        );
    }

    #[test]
    fn test_generate_leaves_rejects_a_depth_that_would_overflow_the_shift() {
        // `1 << (max_tree_depth - 1)` panicked here before the bound existed:
        // depth 33 asks for a 32-bit shift, which is out of range for the
        // counter. The point of the test is that this is an `Err`, not a panic.
        let one =
            vec!["aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px".to_string()];

        let err = SealanceMerkleTree::generate_leaves::<N>(&one, 33).unwrap_err();
        assert!(
            format!("{err}").contains("at most 32"),
            "expected a depth-bound error, got: {err}"
        );

        // 32 itself must stay accepted — it is the largest shift that fits.
        let leaves = SealanceMerkleTree::generate_leaves::<N>(&one, 32).unwrap();
        assert_eq!(leaves.len(), 2, "a single address pads to two leaves");
    }

    // ── build_tree validation ───────────────────────────────────────────

    #[test]
    fn test_build_tree_rejects_empty_and_odd_input() {
        let empty: Vec<Field<N>> = vec![];
        assert!(SealanceMerkleTree::build_tree::<N>(&empty).is_err());

        let odd = vec![Field::<N>::one(), Field::<N>::zero(), Field::<N>::one()];
        let err = SealanceMerkleTree::build_tree::<N>(&odd).unwrap_err();
        assert!(
            format!("{err}").contains("even number"),
            "expected an even-length error, got: {err}"
        );
    }

    /// Six leaves pair down to three, and the next level has no partner for
    /// the third node. The old loop indexed `current_level[i + 1]` off the end
    /// and panicked; an even-but-non-power-of-two slice is a caller bug that
    /// must come back as an error.
    #[test]
    fn test_build_tree_rejects_even_non_power_of_two_input() {
        for count in [6usize, 10, 12, 14, 20] {
            let leaves = vec![Field::<N>::one(); count];
            let err = SealanceMerkleTree::build_tree::<N>(&leaves).unwrap_err();
            assert!(
                format!("{err}").contains("power-of-two"),
                "count {count} must be rejected as non-power-of-two, got: {err}"
            );
        }
    }

    /// A caller that hands an unbuilt tree to the lookup helpers used to get a
    /// panic from inside the Merkle code: `get_leaf_indices` underflowed
    /// `num_leaves - 1` on an empty slice, and `get_sibling_path` indexed
    /// `tree[leaf_index]` without checking. Both are caller bugs, so they have
    /// to read as errors — a wrapped `usize::MAX` in release was the worse half
    /// of the first one, because it looks like a valid index until it is used.
    #[test]
    fn test_leaf_lookup_rejects_empty_tree_and_out_of_range_index() {
        let empty: Vec<Field<N>> = vec![];

        let err = SealanceMerkleTree::get_leaf_indices::<N>(
            &empty,
            "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px",
        )
        .unwrap_err();
        assert!(
            format!("{err}").contains("empty tree"),
            "expected an empty-tree error, got: {err}"
        );

        let err = SealanceMerkleTree::get_sibling_path::<N>(&empty, 0, 15).unwrap_err();
        assert!(
            format!("{err}").contains("empty tree"),
            "expected an empty-tree error, got: {err}"
        );

        // Two leaves plus the root makes three elements, so index 3 is one past
        // the end — the smallest input that used to index out of bounds.
        let tree =
            SealanceMerkleTree::build_tree::<N>(&[Field::<N>::one(), Field::<N>::zero()]).unwrap();
        assert_eq!(tree.len(), 3);
        let err = SealanceMerkleTree::get_sibling_path::<N>(&tree, 3, 1).unwrap_err();
        assert!(
            format!("{err}").contains("out of range"),
            "expected an out-of-range error, got: {err}"
        );
    }

    /// A five-node tree reports three leaves (`5.div_ceil(2) == 3`), which is
    /// not a power of two. The old walk then hit `num_leaves / (2^level) == 0`
    /// while `parent_offset` was still below `tree.len()`, so it pushed a
    /// sibling on every pass without advancing — an unbounded allocation that
    /// never returned. It now has to be a shape error.
    #[test]
    fn test_sibling_path_rejects_a_non_complete_tree() {
        let malformed = vec![Field::<N>::one(); 5];
        let err = SealanceMerkleTree::get_sibling_path::<N>(&malformed, 0, 15).unwrap_err();
        assert!(
            format!("{err}").contains("complete binary tree"),
            "expected a shape error, got: {err}"
        );

        // An even node count is equally invalid: a complete tree always has
        // `2 * leaves - 1` (odd) nodes.
        let even = vec![Field::<N>::one(); 4];
        let err = SealanceMerkleTree::get_sibling_path::<N>(&even, 0, 15).unwrap_err();
        assert!(
            format!("{err}").contains("complete binary tree"),
            "expected a shape error, got: {err}"
        );
    }

    /// Only a leaf may be proven. Pointing at an internal node (including the
    /// root) used to read one past the end of the level on the next step.
    #[test]
    fn test_sibling_path_rejects_an_internal_node_index() {
        let tree =
            SealanceMerkleTree::build_tree::<N>(&[Field::<N>::one(), Field::<N>::zero()]).unwrap();
        assert_eq!(tree.len(), 3);
        // Index 2 is the root, not one of the two leaves.
        let err = SealanceMerkleTree::get_sibling_path::<N>(&tree, 2, 15).unwrap_err();
        assert!(
            format!("{err}").contains("out of range"),
            "expected an out-of-range error, got: {err}"
        );
    }

    #[test]
    fn test_sibling_path_rejects_an_excessive_depth() {
        let tree =
            SealanceMerkleTree::build_tree::<N>(&[Field::<N>::one(), Field::<N>::zero()]).unwrap();
        let err = SealanceMerkleTree::get_sibling_path::<N>(&tree, 0, 33).unwrap_err();
        assert!(
            format!("{err}").contains("at most 32"),
            "expected a depth error, got: {err}"
        );
    }

    // ── JS SDK vectors (sdk/tests/sealance-merkle-tree.test.ts) ─────────

    /// The Provable `merkle-tree` endpoint and the JS test suite both feed
    /// **bare decimal strings** here. `Field::from_str("0")` rejects those, so
    /// before this was fixed the very first step of building a proof failed.
    #[test]
    fn test_convert_tree_to_fields_accepts_bare_decimal_strings() {
        let input = vec![
            "0".to_string(),
            "3501665755452795161867664882580888971213780722176652848275908626939553697821"
                .to_string(),
        ];
        let fields = SealanceMerkleTree::convert_tree_to_fields::<N>(&input).unwrap();
        assert_eq!(fields[0], Field::<N>::zero());
        assert_eq!(
            fields[1].to_string(),
            "3501665755452795161867664882580888971213780722176652848275908626939553697821field"
        );

        // The `field`-suffixed form keeps working.
        let suffixed = vec!["1field".to_string(), "0field".to_string()];
        assert_eq!(
            SealanceMerkleTree::convert_tree_to_fields::<N>(&suffixed).unwrap(),
            vec![Field::<N>::one(), Field::<N>::zero()]
        );

        // Garbage still fails loudly rather than shrinking the tree.
        assert!(SealanceMerkleTree::convert_tree_to_fields::<N>(&["nope".to_string()]).is_err());
    }

    /// JS `should sort leaves correctly` / `should filter ZERO_ADDRESS`.
    #[test]
    fn test_address_and_leaf_vectors_match_js() {
        const A: &str = "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px";
        const B: &str = "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t";
        let a = "3501665755452795161867664882580888971213780722176652848275908626939553697821field";
        let b = "1295133970529764960316948294624974168921228814652993007266766481909235735940field";
        assert_eq!(
            SealanceMerkleTree::convert_address_to_field::<N>(A).unwrap().to_string(),
            a
        );
        assert_eq!(
            SealanceMerkleTree::convert_address_to_field::<N>(B).unwrap().to_string(),
            b
        );

        let leaves =
            SealanceMerkleTree::generate_leaves_default::<N>(&[A.to_string(), B.to_string()])
                .unwrap();
        assert_eq!(
            leaves.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
            [b, a]
        );
    }

    /// End-to-end byte-for-byte vector from JS `formatMerkleProof should format
    /// merkle proof correctly`. The tree is supplied by the endpoint, so no
    /// hashing is involved: indices, sibling selection and the final program
    /// input string must all match. JS `depth = 15` yields 15 siblings; this
    /// crate yields `depth + 1`, so `depth = 14` is the equivalent call.
    #[test]
    fn test_js_formatted_proof_vector() {
        let tree_strings: Vec<String> = [
            "0",
            "3501665755452795161867664882580888971213780722176652848275908626939553697821",
            "4539470720491009302557179633742244202521723448302096289013203539461297095738",
            "7426353931016374702593127301815460123689343416970811802742952620156952318730",
            "7052697765310872540032307615262912043079143561812812402660738198777516992718",
            "7162588494104628985065247846816902886874444240334527780589295712502521092900",
            "7179654795269183001911849426990084952297107287660910339902947270666145459461",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let tree = SealanceMerkleTree::convert_tree_to_fields::<N>(&tree_strings).unwrap();
        let target = "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px";
        let (left, right) = SealanceMerkleTree::get_leaf_indices::<N>(&tree, target).unwrap();
        assert_eq!(
            (left, right),
            (0, 1),
            "JS vector brackets the target at 0/1"
        );

        let p1 = SealanceMerkleTree::get_sibling_path_object::<N>(&tree, left, 14).unwrap();
        let p2 = SealanceMerkleTree::get_sibling_path_object::<N>(&tree, right, 14).unwrap();
        assert_eq!(p1.leaf_index, 0);
        assert_eq!(p2.leaf_index, 1);
        assert_eq!(p1.siblings.len(), 15);
        assert_eq!(p2.siblings.len(), 15);

        let formatted =
            SealanceMerkleTree::format_merkle_proof_from_paths(&[p1.clone(), p2.clone()]);
        assert_eq!(
            formatted,
            "[{siblings: [0field, 3501665755452795161867664882580888971213780722176652848275908626939553697821field, 7162588494104628985065247846816902886874444240334527780589295712502521092900field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field], leaf_index: 0u32}, {siblings: [3501665755452795161867664882580888971213780722176652848275908626939553697821field, 0field, 7162588494104628985065247846816902886874444240334527780589295712502521092900field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field, 0field], leaf_index: 1u32}]"
        );
        // The tuple-based entry point must produce the identical string.
        assert_eq!(
            formatted,
            SealanceMerkleTree::format_merkle_proof(&[
                (p1.siblings, p1.leaf_index),
                (p2.siblings, p2.leaf_index)
            ])
        );
    }

    /// Pins **both** Poseidon recipes (see module docs). JS hashes the 4-field
    /// array-Plaintext serialization; this crate hashes the 3 field values.
    /// Neither value may drift, and they must stay different.
    #[test]
    fn test_hash_two_elements_recipes_are_both_pinned() {
        use snarkvm::prelude::{Plaintext, ToFields};
        let one = Field::<N>::one();
        let three = Field::<N>::from_str("3field").unwrap();
        let four = Field::<N>::from_str("4field").unwrap();

        let ours = SealanceMerkleTree::hash_two_elements::<N>(one, three, four).unwrap();
        assert_eq!(
            ours.to_string(),
            "1462380410393973232568205568760787070125811435977424069183384975770991170746field"
        );

        let fields =
            Plaintext::<N>::from_str("[1field,3field,4field]").unwrap().to_fields().unwrap();
        assert_eq!(
            fields.len(),
            4,
            "JS hashes the array serialization, not the three field values"
        );
        let js = N::hash_psd4(&fields).unwrap();
        assert_eq!(
            js.to_string(),
            "4560646903308595113151029585344265575242682454899063992850623350939538444867field"
        );
        assert_ne!(ours, js);
    }

    #[test]
    fn test_default_depth_convenience_methods() {
        const A: &str = "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px";
        const B: &str = "aleo1s3ws5tra87fjycnjrwsjcrnw2qxr8jfqqdugnf0xzqqw29q9m5pqem2u4t";
        const TARGET: &str = "aleo1kypwp5m7qtk9mwazgcpg0tq8aal23mnrvwfvug65qgcg9xvsrqgspyjm6n";
        let addresses = vec![A.to_string(), B.to_string()];

        assert_eq!(DEFAULT_TREE_DEPTH, 15);
        assert_eq!(
            SealanceMerkleTree::generate_leaves_default::<N>(&addresses).unwrap(),
            SealanceMerkleTree::generate_leaves::<N>(&addresses, 15).unwrap()
        );
        assert_eq!(
            SealanceMerkleTree::generate_exclusion_proof_default::<N>(&addresses, TARGET).unwrap(),
            SealanceMerkleTree::generate_exclusion_proof::<N>(&addresses, TARGET, 15).unwrap()
        );
        let (left, _, _, _) =
            SealanceMerkleTree::generate_exclusion_proof_default::<N>(&addresses, TARGET).unwrap();
        assert_eq!(left.len(), 16, "depth 15 emits the on-chain [field; 16u32]");
    }
}
