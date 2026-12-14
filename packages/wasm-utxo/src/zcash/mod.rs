//! Zcash network parameters
//!
//! Static constants for Zcash network upgrades, consensus branch IDs,
//! and activation heights for mainnet and testnet.
//!
//! References:
//! - <https://github.com/ZcashFoundation/zebra/blob/main/zebra-chain/src/parameters/network_upgrade.rs>
//! - <https://github.com/ZcashFoundation/zebra/blob/main/zebra-chain/src/parameters/constants.rs>
//!
//! Tests verify parity with `zebra-chain` crate.

pub mod address;
pub mod blake2b;
/// orchard PCZT ↔ v6 IronwoodBundle bridge (Constructor / Signer / Extractor roles).
pub mod ironwood_build;
/// The key-free Ironwood spend Constructor: builds deshield and
/// shielded→shielded bundles without any viewing key.
pub mod ironwood_construct;
/// Serialization of the orchard PCZT Ironwood bundle (proof-service payload / PSBT carry).
pub mod ironwood_pczt;
/// The key-free verifier for Ironwood PCZT bundles.
pub mod ironwood_verify;
pub mod transaction;
pub mod unified_address;
pub mod v6;
pub mod zip317;

/// Zcash network upgrade identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkUpgrade {
    Overwinter,
    Sapling,
    Blossom,
    Heartwood,
    Canopy,
    Nu5,
    Nu6,
    Nu6_1,
    Nu6_2,
    Nu6_3,
    Nu7,
    Nu8,
}

/// Parameters for a single network upgrade
#[derive(Debug, Clone, Copy)]
pub struct UpgradeParams {
    pub branch_id: u32,
    /// Mainnet activation height. Set to `u32::MAX` when the upgrade has no assigned mainnet
    /// height yet. A `u32::MAX` height is unreachable in practice, so mainnet stays on the
    /// previous upgrade's rules until a real height is set.
    pub mainnet_activation_height: u32,
    pub testnet_activation_height: u32,
}

impl NetworkUpgrade {
    /// All network upgrades in chronological order
    pub const ALL: &'static [NetworkUpgrade] = &[
        NetworkUpgrade::Overwinter,
        NetworkUpgrade::Sapling,
        NetworkUpgrade::Blossom,
        NetworkUpgrade::Heartwood,
        NetworkUpgrade::Canopy,
        NetworkUpgrade::Nu5,
        NetworkUpgrade::Nu6,
        NetworkUpgrade::Nu6_1,
        NetworkUpgrade::Nu6_2,
        NetworkUpgrade::Nu6_3,
        NetworkUpgrade::Nu7,
        NetworkUpgrade::Nu8,
    ];

    /// Get the parameters for this network upgrade
    pub const fn params(self) -> UpgradeParams {
        match self {
            NetworkUpgrade::Overwinter => UpgradeParams {
                branch_id: 0x5ba81b19,
                mainnet_activation_height: 347500,
                testnet_activation_height: 207500,
            },
            NetworkUpgrade::Sapling => UpgradeParams {
                branch_id: 0x76b809bb,
                mainnet_activation_height: 419200,
                testnet_activation_height: 280000,
            },
            NetworkUpgrade::Blossom => UpgradeParams {
                branch_id: 0x2bb40e60,
                mainnet_activation_height: 653600,
                testnet_activation_height: 584000,
            },
            NetworkUpgrade::Heartwood => UpgradeParams {
                branch_id: 0xf5b9230b,
                mainnet_activation_height: 903000,
                testnet_activation_height: 903800,
            },
            NetworkUpgrade::Canopy => UpgradeParams {
                branch_id: 0xe9ff75a6,
                mainnet_activation_height: 1046400,
                testnet_activation_height: 1028500,
            },
            NetworkUpgrade::Nu5 => UpgradeParams {
                branch_id: 0xc2d6d0b4,
                mainnet_activation_height: 1687104,
                testnet_activation_height: 1842420,
            },
            // https://zips.z.cash/zip-0253
            NetworkUpgrade::Nu6 => UpgradeParams {
                branch_id: 0xc8e71055,
                mainnet_activation_height: 2726400,
                testnet_activation_height: 2976000,
            },
            // https://zips.z.cash/zip-0254
            NetworkUpgrade::Nu6_1 => UpgradeParams {
                branch_id: 0x4dec4df0,
                mainnet_activation_height: 3146400,
                testnet_activation_height: 3536500,
            },
            // NU6.2: emergency hard fork re-enabling Orchard with the corrected circuit
            // after GHSA-ghc3-g8w4-whf9.
            NetworkUpgrade::Nu6_2 => UpgradeParams {
                branch_id: 0x5437f330,
                mainnet_activation_height: 3364600,
                testnet_activation_height: 4052000,
            },
            // https://zips.z.cash/zip-0255
            NetworkUpgrade::Nu6_3 => UpgradeParams {
                branch_id: 0x37a5165b,
                mainnet_activation_height: 3428143,
                testnet_activation_height: 4134000,
            },
            // https://zips.z.cash/zip-0259 — NU7. Per ZIP-2003 version 4 transactions become
            // invalid once NU7 activates; only v5 (ZIP-225) and v6 (ZIP-229) stay valid.
            // Mainnet activation height 3543405 was assigned in ZIP-259 (ZIP editors agreed
            // 2026-10-20; ~2026-11-05 at 75s pre-NU7 spacing).
            // CSHLD:788
            NetworkUpgrade::Nu7 => UpgradeParams {
                branch_id: 0x77190ad9,
                mainnet_activation_height: 3543405,
                testnet_activation_height: 4465026,
            },
            // https://zips.z.cash/zip-0280 — NU8. The NU8 epoch uses branch id
            // 0x42e13092; ZIP-280 keeps v5 and v6 transaction formats valid after
            // activation while introducing v7 for new post-quantum features.
            NetworkUpgrade::Nu8 => UpgradeParams {
                branch_id: 0x42e13092,
                mainnet_activation_height: 3685000,
                testnet_activation_height: 4726000,
            },
        }
    }

    /// Get the consensus branch ID for this network upgrade
    pub const fn branch_id(self) -> u32 {
        self.params().branch_id
    }

    /// Get the mainnet activation height
    pub const fn mainnet_activation_height(self) -> u32 {
        self.params().mainnet_activation_height
    }

    /// Get the testnet activation height
    pub const fn testnet_activation_height(self) -> u32 {
        self.params().testnet_activation_height
    }

    /// Get the activation height for the specified network
    pub const fn activation_height(self, is_mainnet: bool) -> u32 {
        if is_mainnet {
            self.mainnet_activation_height()
        } else {
            self.testnet_activation_height()
        }
    }
}

/// Get the network upgrade active at a given block height
///
/// Returns `None` if the height is before Overwinter activation.
pub fn network_upgrade_at_height(height: u32, is_mainnet: bool) -> Option<NetworkUpgrade> {
    // Iterate in reverse chronological order
    NetworkUpgrade::ALL
        .iter()
        .rev()
        .find(|&&upgrade| height >= upgrade.activation_height(is_mainnet))
        .copied()
}

/// Get the consensus branch ID for a given block height
///
/// Returns `None` if the height is before Overwinter activation.
pub fn branch_id_for_height(height: u32, is_mainnet: bool) -> Option<u32> {
    network_upgrade_at_height(height, is_mainnet).map(|u| u.branch_id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_upgrade_ordering() {
        // Verify chronological ordering on mainnet.
        for i in 1..NetworkUpgrade::ALL.len() {
            let prev = NetworkUpgrade::ALL[i - 1];
            let curr = NetworkUpgrade::ALL[i];
            assert!(
                prev.mainnet_activation_height() < curr.mainnet_activation_height(),
                "{:?} should activate before {:?} on mainnet",
                prev,
                curr
            );
        }

        // Testnet: every upgrade has a real assigned height.
        for i in 1..NetworkUpgrade::ALL.len() {
            let prev = NetworkUpgrade::ALL[i - 1];
            let curr = NetworkUpgrade::ALL[i];
            assert!(
                prev.testnet_activation_height() < curr.testnet_activation_height(),
                "{:?} should activate before {:?} on testnet",
                prev,
                curr
            );
        }
    }

    #[test]
    fn test_nu7_activation_boundary() {
        // ZIP-259: NU7 activates on Mainnet at 3543405 (branch 0x77190ad9); the
        // preceding block is still Nu6_3 (0x37a5165b). Version 4 transactions are
        // invalid from this height per ZIP-2003.
        assert_eq!(
            network_upgrade_at_height(3543404, true),
            Some(NetworkUpgrade::Nu6_3)
        );
        assert_eq!(
            network_upgrade_at_height(3543405, true),
            Some(NetworkUpgrade::Nu7)
        );
        assert_eq!(branch_id_for_height(3543404, true), Some(0x37a5165b));
        assert_eq!(branch_id_for_height(3543405, true), Some(0x77190ad9));
    }

    #[test]
    fn test_nu8_activation_boundary() {
        // ZIP-280: NU8 activates with branch 0x42e13092. v6 transactions remain
        // valid after activation but must carry the NU8 branch id.
        assert_eq!(
            network_upgrade_at_height(3684999, true),
            Some(NetworkUpgrade::Nu7)
        );
        assert_eq!(
            network_upgrade_at_height(3685000, true),
            Some(NetworkUpgrade::Nu8)
        );
        assert_eq!(branch_id_for_height(3684999, true), Some(0x77190ad9));
        assert_eq!(branch_id_for_height(3685000, true), Some(0x42e13092));

        assert_eq!(
            network_upgrade_at_height(4725999, false),
            Some(NetworkUpgrade::Nu7)
        );
        assert_eq!(
            network_upgrade_at_height(4726000, false),
            Some(NetworkUpgrade::Nu8)
        );
        assert_eq!(branch_id_for_height(4725999, false), Some(0x77190ad9));
        assert_eq!(branch_id_for_height(4726000, false), Some(0x42e13092));
    }

    /// Tests that verify our constants match zebra-chain crate.
    /// These tests are exhaustive - they verify ALL upgrades in zebra-chain
    /// and will fail if we're missing any.
    #[cfg(not(target_arch = "wasm32"))]
    mod parity_with_zebra_chain {
        use super::*;
        use zebra_chain::parameters::{
            Network as ZebraNetwork, NetworkUpgrade as ZebraNetworkUpgrade,
        };

        /// Map our NetworkUpgrade to zebra-chain's NetworkUpgrade.
        /// This match is exhaustive — a new upgrade added here without a mapping will fail to compile.
        fn to_zebra_upgrade(upgrade: NetworkUpgrade) -> ZebraNetworkUpgrade {
            match upgrade {
                NetworkUpgrade::Overwinter => ZebraNetworkUpgrade::Overwinter,
                NetworkUpgrade::Sapling => ZebraNetworkUpgrade::Sapling,
                NetworkUpgrade::Blossom => ZebraNetworkUpgrade::Blossom,
                NetworkUpgrade::Heartwood => ZebraNetworkUpgrade::Heartwood,
                NetworkUpgrade::Canopy => ZebraNetworkUpgrade::Canopy,
                NetworkUpgrade::Nu5 => ZebraNetworkUpgrade::Nu5,
                NetworkUpgrade::Nu6 => ZebraNetworkUpgrade::Nu6,
                NetworkUpgrade::Nu6_1 => ZebraNetworkUpgrade::Nu6_1,
                NetworkUpgrade::Nu6_2 => ZebraNetworkUpgrade::Nu6_2,
                NetworkUpgrade::Nu6_3 => ZebraNetworkUpgrade::Nu6_3,
                NetworkUpgrade::Nu7 => ZebraNetworkUpgrade::Nu7,
                NetworkUpgrade::Nu8 => ZebraNetworkUpgrade::Nu8,
            }
        }

        /// Map zebra-chain's NetworkUpgrade to ours.
        /// This match is exhaustive - if zebra adds a new upgrade, this will fail to compile.
        /// We skip Genesis and BeforeOverwinter as they have no branch IDs.
        fn from_zebra_upgrade(upgrade: ZebraNetworkUpgrade) -> Option<NetworkUpgrade> {
            match upgrade {
                ZebraNetworkUpgrade::Genesis | ZebraNetworkUpgrade::BeforeOverwinter => None,
                ZebraNetworkUpgrade::Overwinter => Some(NetworkUpgrade::Overwinter),
                ZebraNetworkUpgrade::Sapling => Some(NetworkUpgrade::Sapling),
                ZebraNetworkUpgrade::Blossom => Some(NetworkUpgrade::Blossom),
                ZebraNetworkUpgrade::Heartwood => Some(NetworkUpgrade::Heartwood),
                ZebraNetworkUpgrade::Canopy => Some(NetworkUpgrade::Canopy),
                ZebraNetworkUpgrade::Nu5 => Some(NetworkUpgrade::Nu5),
                ZebraNetworkUpgrade::Nu6 => Some(NetworkUpgrade::Nu6),
                ZebraNetworkUpgrade::Nu6_1 => Some(NetworkUpgrade::Nu6_1),
                ZebraNetworkUpgrade::Nu6_2 => Some(NetworkUpgrade::Nu6_2),
                ZebraNetworkUpgrade::Nu6_3 => Some(NetworkUpgrade::Nu6_3),
                ZebraNetworkUpgrade::Nu7 => Some(NetworkUpgrade::Nu7),
                ZebraNetworkUpgrade::Nu8 => Some(NetworkUpgrade::Nu8),
                #[cfg(zcash_unstable = "zfuture")]
                ZebraNetworkUpgrade::ZFuture => None,
            }
        }

        #[test]
        fn test_exhaustive_coverage() {
            // Verify we have a mapping for every zebra upgrade with a branch ID
            for zebra_upgrade in ZebraNetworkUpgrade::iter() {
                // Skip upgrades without branch IDs
                if zebra_upgrade.branch_id().is_none() {
                    continue;
                }

                #[cfg(zcash_unstable = "zfuture")]
                if matches!(zebra_upgrade, ZebraNetworkUpgrade::ZFuture) {
                    continue;
                }

                let our_upgrade = from_zebra_upgrade(zebra_upgrade).unwrap_or_else(|| {
                    panic!(
                        "Missing mapping for zebra upgrade {:?}. Add it to NetworkUpgrade enum!",
                        zebra_upgrade
                    )
                });

                assert_eq!(
                    to_zebra_upgrade(our_upgrade),
                    zebra_upgrade,
                    "Round-trip failed for {:?}",
                    zebra_upgrade
                );
            }

            // Verify every upgrade in our ALL list maps to zebra.
            for &our_upgrade in NetworkUpgrade::ALL {
                let zebra_upgrade = to_zebra_upgrade(our_upgrade);
                assert!(
                    zebra_upgrade.branch_id().is_some(),
                    "{:?} should have a branch ID",
                    our_upgrade
                );
            }
        }

        #[test]
        fn test_branch_ids_match_zebra() {
            for &upgrade in NetworkUpgrade::ALL {
                let zebra_upgrade = to_zebra_upgrade(upgrade);
                let expected = zebra_upgrade
                    .branch_id()
                    .map(u32::from)
                    .expect("upgrade should have branch_id");

                assert_eq!(
                    upgrade.branch_id(),
                    expected,
                    "{:?} branch_id mismatch: ours=0x{:08x}, zebra=0x{:08x}",
                    upgrade,
                    upgrade.branch_id(),
                    expected
                );
            }
        }

        #[test]
        fn test_mainnet_heights_match_zebra() {
            let network = ZebraNetwork::Mainnet;
            for &upgrade in NetworkUpgrade::ALL {
                let zebra_height = to_zebra_upgrade(upgrade)
                    .activation_height(&network)
                    .map(|h| h.0);
                match zebra_height {
                    Some(expected) => assert_eq!(
                        upgrade.mainnet_activation_height(),
                        expected,
                        "{:?} mainnet activation height mismatch: ours={}, zebra={}",
                        upgrade,
                        upgrade.mainnet_activation_height(),
                        expected
                    ),
                    None if upgrade == NetworkUpgrade::Nu8 => assert_eq!(
                        upgrade.mainnet_activation_height(),
                        3685000,
                        "NU8 mainnet height is pinned from ZIP-280 until zebra-chain exposes it"
                    ),
                    None => assert_eq!(
                        upgrade.mainnet_activation_height(),
                        u32::MAX,
                        "{:?} has no zebra mainnet height, expected u32::MAX sentinel",
                        upgrade
                    ),
                }
            }
        }

        #[test]
        fn test_testnet_heights_match_zebra() {
            let network = ZebraNetwork::new_default_testnet();
            for &upgrade in NetworkUpgrade::ALL {
                let zebra_upgrade = to_zebra_upgrade(upgrade);
                let expected = zebra_upgrade
                    .activation_height(&network)
                    .map(|h| h.0)
                    .expect("upgrade should have testnet activation height");

                assert_eq!(
                    upgrade.testnet_activation_height(),
                    expected,
                    "{:?} testnet activation height mismatch: ours={}, zebra={}",
                    upgrade,
                    upgrade.testnet_activation_height(),
                    expected
                );
            }
        }
    }
}
