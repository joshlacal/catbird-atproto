//! Homomorphic set hash (`LtHash`) helpers for `atproto-spacesd`, backed by `petrel-spaces`.

use petrel_spaces::{LtHash as PetrelLtHash, LTHASH_BYTES};

pub const LTHASH_COMMITMENT_BYTES: usize = 32;
pub use petrel_spaces::LTHASH_BYTES as STATE_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LtHash {
    inner: PetrelLtHash,
}

impl LtHash {
    pub const fn empty() -> Self {
        Self {
            inner: PetrelLtHash::new(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let arr: [u8; LTHASH_BYTES] = bytes.try_into().map_err(|_| {
            format!(
                "expected {LTHASH_BYTES}-byte LtHash state, got {}",
                bytes.len()
            )
        })?;
        Ok(Self {
            inner: PetrelLtHash::from_state(arr),
        })
    }

    pub fn add(&mut self, entry_bytes: &[u8]) {
        assert_eq!(entry_bytes.len(), LTHASH_BYTES);
        let mut state = *self.inner.state();
        for offset in (0..LTHASH_BYTES).step_by(2) {
            let cur = u16::from_le_bytes([state[offset], state[offset + 1]]);
            let delta = u16::from_le_bytes([entry_bytes[offset], entry_bytes[offset + 1]]);
            let next = cur.wrapping_add(delta).to_le_bytes();
            state[offset] = next[0];
            state[offset + 1] = next[1];
        }
        self.inner = PetrelLtHash::from_state(state);
    }

    pub fn remove(&mut self, entry_bytes: &[u8]) {
        assert_eq!(entry_bytes.len(), LTHASH_BYTES);
        let mut state = *self.inner.state();
        for offset in (0..LTHASH_BYTES).step_by(2) {
            let cur = u16::from_le_bytes([state[offset], state[offset + 1]]);
            let delta = u16::from_le_bytes([entry_bytes[offset], entry_bytes[offset + 1]]);
            let next = cur.wrapping_sub(delta).to_le_bytes();
            state[offset] = next[0];
            state[offset + 1] = next[1];
        }
        self.inner = PetrelLtHash::from_state(state);
    }

    pub fn add_record(&mut self, collection: &str, rkey: &str, cid: &cid::Cid) {
        self.inner
            .add_entry(&format!("{collection}/{rkey}"), &cid.to_string());
    }

    pub fn remove_record(&mut self, collection: &str, rkey: &str, cid: &cid::Cid) {
        self.inner
            .remove_entry(&format!("{collection}/{rkey}"), &cid.to_string());
    }

    pub fn checksum(&self) -> [u8; LTHASH_BYTES] {
        *self.inner.state()
    }

    pub fn commitment(&self) -> [u8; LTHASH_COMMITMENT_BYTES] {
        self.inner.digest()
    }
}

/// Compute CIDv1 (`dag-cbor` `0x71`, `sha2-256` `0x12`) over canonical DAG-CBOR bytes.
pub fn compute_dagcbor_cid(dagcbor_bytes: &[u8]) -> cid::Cid {
    petrel_core::Cid::for_dag_cbor(dagcbor_bytes)
        .to_string()
        .parse()
        .expect("petrel_core::Cid is valid cid::Cid")
}

/// Domain-separated canonical element hash for one writer-inventory row
/// (`atproto-space-writer-inventory-v1`), matching `mls-ds` and `catbird-mls`.
pub fn compute_inventory_element_hash(
    did: &str,
    repo_rev: &str,
    space_rev: &str,
    data_32: &[u8; LTHASH_COMMITMENT_BYTES],
) -> Result<[u8; LTHASH_BYTES], String> {
    const DOMAIN: &[u8] = b"atproto-space-writer-inventory-v1";
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN);
    for (name, value) in [
        ("did", did.as_bytes()),
        ("repoRev", repo_rev.as_bytes()),
        ("spaceRev", space_rev.as_bytes()),
    ] {
        let len = u16::try_from(value.len())
            .map_err(|_| format!("inventory {name} exceeds 65535 bytes"))?;
        hasher.update(&len.to_be_bytes());
        hasher.update(value);
    }
    hasher.update(data_32);
    let mut out = [0u8; LTHASH_BYTES];
    hasher.finalize_xof().fill(&mut out);
    Ok(out)
}
