use alloy_primitives::{B256, U256};
pub use evm2::{account_key, AccountKey, AccountKeyMap, WordIndex, WordIndexMap};

#[cfg(feature = "reth-codec")]
const WORD_INDEX_LEN: usize = size_of::<WordIndex>();

/// Trait for `DupSort` table values that contain a subkey.
///
/// This trait allows extracting the subkey from a value during database iteration,
/// enabling proper range queries and filtering on `DupSort` tables.
pub trait ValueWithSubKey {
    /// The type of the subkey.
    type SubKey;

    /// Extract the subkey from the value.
    fn get_subkey(&self) -> Self::SubKey;
}

/// Plain account storage entry.
///
/// `key` is the word index within the account, and the subkey when used as a value in the
/// `PlainStorageState` and `StorageChangeSets` tables.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "reth-codec", reth_codecs::add_arbitrary_tests(compact))]
pub struct StorageEntry {
    /// Word index within the account.
    pub key: WordIndex,
    /// Value at the word index.
    pub value: U256,
}

impl StorageEntry {
    /// Create a new `StorageEntry` with given key and value.
    #[inline]
    pub const fn new(key: WordIndex, value: U256) -> Self {
        Self { key, value }
    }
}

impl ValueWithSubKey for StorageEntry {
    type SubKey = WordIndex;

    #[inline]
    fn get_subkey(&self) -> Self::SubKey {
        self.key
    }
}

impl From<(WordIndex, U256)> for StorageEntry {
    #[inline]
    fn from((key, value): (WordIndex, U256)) -> Self {
        Self { key, value }
    }
}

/// Hashed account storage entry, the value of the `HashedStorages` table.
///
/// `key` is the hashed storage slot.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "reth-codec", reth_codecs::add_arbitrary_tests(compact))]
pub struct HashedStorageEntry {
    /// Hashed storage slot.
    pub key: B256,
    /// Value at the hashed slot.
    pub value: U256,
}

impl HashedStorageEntry {
    /// Create a new `HashedStorageEntry` with given key and value.
    #[inline]
    pub const fn new(key: B256, value: U256) -> Self {
        Self { key, value }
    }
}

impl ValueWithSubKey for HashedStorageEntry {
    type SubKey = B256;

    #[inline]
    fn get_subkey(&self) -> Self::SubKey {
        self.key
    }
}

impl From<(B256, U256)> for HashedStorageEntry {
    #[inline]
    fn from((key, value): (B256, U256)) -> Self {
        Self { key, value }
    }
}

// NOTE: Removing reth_codec and manually encode subkey
// and compress second part of the value. If we have compression
// over whole value (Even SubKey) that would mess up fetching of values with seek_by_key_subkey
#[cfg(feature = "reth-codec")]
impl reth_codecs::Compact for StorageEntry {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        // for now put full bytes and later compress it.
        buf.put_slice(&self.key.to_be_bytes());
        self.value.to_compact(buf) + WORD_INDEX_LEN
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        let (key, rest) = buf.split_first_chunk().expect("a storage entry starts with its key");
        let key = WordIndex::from_be_bytes(*key);
        let (value, out) = U256::from_compact(rest, len - WORD_INDEX_LEN);
        (Self { key, value }, out)
    }
}

#[cfg(feature = "reth-codec")]
reth_codecs::impl_compression_for_compact!(StorageEntry);

#[cfg(feature = "reth-codec")]
impl reth_codecs::Compact for HashedStorageEntry {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        buf.put_slice(&self.key[..]);
        self.value.to_compact(buf) + B256::len_bytes()
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        let key = B256::from_slice(&buf[..B256::len_bytes()]);
        let (value, out) = U256::from_compact(&buf[B256::len_bytes()..], len - B256::len_bytes());
        (Self { key, value }, out)
    }
}

#[cfg(feature = "reth-codec")]
reth_codecs::impl_compression_for_compact!(HashedStorageEntry);

#[cfg(all(test, feature = "reth-codec"))]
mod tests {
    use super::*;
    use reth_codecs::Compact;

    #[test]
    fn storage_entry_round_trips() {
        for key in [WordIndex::MIN, 7, WordIndex::MAX] {
            for value in [U256::ZERO, U256::from(1), U256::MAX] {
                let entry = StorageEntry::new(key, value);
                let mut buf = Vec::new();
                let len = entry.to_compact(&mut buf);
                assert_eq!(len, buf.len());
                assert_eq!(buf[..WORD_INDEX_LEN], key.to_be_bytes());
                assert_eq!(StorageEntry::from_compact(&buf, len), (entry, &[][..]));
            }
        }
    }

    #[test]
    fn hashed_storage_entry_round_trips() {
        for key in [B256::ZERO, B256::repeat_byte(0xab), B256::repeat_byte(0xff)] {
            for value in [U256::ZERO, U256::from(1), U256::MAX] {
                let entry = HashedStorageEntry::new(key, value);
                let mut buf = Vec::new();
                let len = entry.to_compact(&mut buf);
                assert_eq!(len, buf.len());
                assert_eq!(buf[..32], key[..]);
                assert_eq!(HashedStorageEntry::from_compact(&buf, len), (entry, &[][..]));
            }
        }
    }
}
