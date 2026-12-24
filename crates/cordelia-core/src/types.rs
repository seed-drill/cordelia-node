//! Core type definitions used across all crates.

use serde::{Deserialize, Serialize};

/// Ed25519 public key, 32 bytes. Canonical node identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

/// Channel identifier. Hex-encoded SHA-256 for named channels,
/// "dm_" + hex for DMs, "grp_" + UUID for groups.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChannelId(pub String);

/// Item identifier. Format: "ci_" + ULID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ItemId(pub String);

impl NodeId {
    /// The whole key in hex. It goes in a log at debug only
    /// (docs/specs/operations.md §6.4).
    pub fn whole(&self) -> String {
        hex::encode(self.0)
    }
}

/// How many characters of a node's key name it in a log.
const NAME_CHARS: u32 = 8;

/// The first eight characters of the key as it is shown everywhere else,
/// after `cordelia_pk1`: what a log says of a peer. It is a hint and no
/// proof, since anyone can make a key that begins as another does.
///
/// Each character of Bech32 (BIP-173) holds five bits of the key, so these
/// are its first five bytes. `cordelia-crypto` checks them against the
/// whole key as it writes it.
impl std::fmt::Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let first = self.0[..5]
            .iter()
            .fold(0u64, |bits, byte| (bits << 8) | u64::from(*byte));
        for at in (0..NAME_CHARS).rev() {
            let char = BECH32[(first >> (5 * at)) as usize & 31];
            write!(f, "{}", char::from(char))?;
        }
        Ok(())
    }
}

impl std::fmt::Display for ChannelId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Display for ItemId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name's characters are those of Bech32, five bits to each, and the
    /// whole key is said only where it is asked for.
    #[test]
    fn a_node_is_named_by_the_start_of_its_key() {
        assert_eq!(NodeId([0; 32]).to_string(), "qqqqqqqq");
        assert_eq!(NodeId([0xff; 32]).to_string(), "llllllll");
        let mut key = [0; 32];
        // 00001 00010 00011 00100 00101 00110 00111 01000
        key[..5].copy_from_slice(&[0x08, 0x86, 0x42, 0x98, 0xe8]);
        assert_eq!(NodeId(key).to_string(), "pzry9x8g");
        assert_eq!(NodeId(key).whole(), hex::encode(key));
    }
}
