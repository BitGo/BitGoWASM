//! Zcash TEX (transparent-source-only) addresses, ZIP 320.
//!
//! A TEX address is the 20-byte key hash of a P2PKH address, re-encoded in Bech32m with the HRP
//! `tex` (Mainnet) or `textest` (Testnet). It pays the ordinary P2PKH script.
//!
//! ZIP 320 also requires that a transaction paying a TEX address spends only transparent inputs.
//! A codec cannot enforce that: the decoded script no longer shows that the address was TEX, so
//! callers have to check it themselves.
//!
//! <https://zips.z.cash/zip-0320>

use super::{AddressCodec, AddressError, Result};
use crate::bitcoin::hashes::Hash;
use crate::bitcoin::{PubkeyHash, Script, ScriptBuf};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};

/// Codec for Zcash TEX addresses on one network
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TexCodec {
    /// Bech32m Human Readable Part (HRP)
    pub hrp: &'static str,
}

impl TexCodec {
    /// Create a new TEX codec with the specified HRP
    pub const fn new(hrp: &'static str) -> Self {
        Self { hrp }
    }

    fn check_hrp(&self, hrp: &str) -> Result<()> {
        // Bech32 allows all-uppercase strings, and the crate keeps the HRP's original case.
        let hrp = hrp.to_ascii_lowercase();
        if hrp == self.hrp {
            return Ok(());
        }
        Err(AddressError::InvalidAddress(match hrp.as_str() {
            "tex" | "textest" => format!(
                "TEX address is for the wrong network: expected HRP '{}', got '{}'",
                self.hrp, hrp
            ),
            "texregtest" => "Regtest TEX addresses (texregtest) are not supported".to_string(),
            _ => format!("Not a TEX address: unknown HRP '{}'", hrp),
        }))
    }
}

impl AddressCodec for TexCodec {
    fn encode(&self, script: &Script) -> Result<String> {
        if !script.is_p2pkh() {
            return Err(AddressError::UnsupportedScriptType(
                "TEX addresses only support P2PKH".to_string(),
            ));
        }
        let hrp = Hrp::parse(self.hrp)
            .map_err(|e| AddressError::Bech32Error(format!("Invalid HRP '{}': {}", self.hrp, e)))?;
        bech32::encode::<Bech32m>(hrp, &script.as_bytes()[3..23])
            .map_err(|e| AddressError::Bech32Error(format!("TEX encoding failed: {}", e)))
    }

    fn decode(&self, address: &str) -> Result<ScriptBuf> {
        let checked = CheckedHrpstring::new::<Bech32m>(address)
            .map_err(|e| AddressError::Bech32Error(format!("Not a valid Bech32m string: {}", e)))?;
        self.check_hrp(checked.hrp().as_str())?;

        // `byte_iter` silently drops leftover bits, so the length check below is not enough to
        // reject a second spelling of the same key hash.
        checked
            .validate_segwit_padding()
            .map_err(|e| AddressError::Bech32Error(format!("Invalid TEX padding: {}", e)))?;
        let payload: Vec<u8> = checked.byte_iter().collect();
        let hash: [u8; 20] = payload.try_into().map_err(|p: Vec<u8>| {
            AddressError::InvalidAddress(format!("TEX payload must be 20 bytes, got {}", p.len()))
        })?;
        Ok(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(hash)))
    }
}

/// A ZIP 320 vector from `test/fixtures/zcash/tex_address.json`, shared by the address tests.
#[cfg(test)]
#[derive(serde::Deserialize)]
pub(crate) struct TestVector {
    pub id: String,
    pub direction: String,
    /// "main", "test" or "regtest"
    pub network: String,
    pub input: String,
    /// scriptPubKey hex ("decode") or TEX address ("from_transparent"); `None` means reject
    pub expect: Option<String>,
}

/// All vectors for `direction` ("decode" or "from_transparent").
#[cfg(test)]
pub(crate) fn test_vectors(direction: &str) -> Vec<TestVector> {
    use crate::fixed_script_wallet::test_utils::fixtures::load_fixture;
    let json = load_fixture("zcash/tex_address.json").expect("load tex_address.json");
    let mut f: serde_json::Value = serde_json::from_str(&json).expect("parse tex_address.json");
    let mut cases: Vec<TestVector> = serde_json::from_value(f["cases"].take()).expect("cases");
    cases.retain(|c| c.direction == direction);
    cases
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{ZCASH, ZCASH_TEST, ZCASH_TEST_TEX, ZCASH_TEX};

    #[test]
    fn tex_decodes_every_vector() {
        let cases = test_vectors("decode");
        assert_eq!(cases.len(), 70);
        for c in cases {
            let (codecs, expect) = match c.network.as_str() {
                "main" => (vec![ZCASH_TEX], c.expect),
                "test" => (vec![ZCASH_TEST_TEX], c.expect),
                // Regtest is not supported, so both codecs must reject it.
                _ => (vec![ZCASH_TEX, ZCASH_TEST_TEX], None),
            };
            for codec in codecs {
                let script = codec.decode(&c.input).ok().map(|s| s.to_hex_string());
                assert_eq!(script, expect, "{} ({})", c.id, codec.hrp);
            }
        }
    }

    #[test]
    fn tex_encodes_every_transparent_vector() {
        let cases = test_vectors("from_transparent");
        assert_eq!(cases.len(), 28);
        for c in cases {
            let (base58, tex) = match c.network.as_str() {
                "main" => (ZCASH, ZCASH_TEX),
                _ => (ZCASH_TEST, ZCASH_TEST_TEX),
            };
            let encoded = base58.decode(&c.input).and_then(|s| tex.encode(&s)).ok();
            if c.network == "regtest" {
                // Not supported: a tm address only ever becomes textest, never texregtest.
                assert_ne!(encoded, c.expect, "{}", c.id);
            } else {
                assert_eq!(encoded, c.expect, "{}", c.id);
            }
        }
    }

    #[test]
    fn tex_errors_name_the_reason() {
        let cases = [
            (
                ZCASH_TEST_TEX,
                "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte",
                "wrong network",
            ),
            (
                ZCASH_TEX,
                "texregtest1s2rt77ggv6q989lr49rkgzmh5slsksa990zqpk",
                "not supported",
            ),
            (
                ZCASH_TEX,
                "textestnet1s2rt77ggv6q989lr49rkgzmh5slsksa9gjvfrq",
                "unknown HRP",
            ),
            // The right payload with a plain Bech32 checksum
            (
                ZCASH_TEX,
                "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9rtaywm",
                "invalid checksum",
            ),
            (
                ZCASH_TEX,
                "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9qsjp53u",
                "padding",
            ),
            (
                ZCASH_TEX,
                "tex1s2rt77ggv6q989lr49rkgzmh5slskscxv8q42",
                "must be 20 bytes, got 19",
            ),
        ];
        for (codec, address, reason) in cases {
            let err = codec.decode(address).unwrap_err().to_string();
            assert!(err.contains(reason), "{address}: {err}");
        }
    }
}
