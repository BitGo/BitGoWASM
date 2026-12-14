use anyhow::{anyhow, bail, Context, Result};
use wasm_utxo::fixed_script_wallet::bitgo_psbt::ZcashBitGoPsbt;
use wasm_utxo::zcash::NetworkUpgrade;
use wasm_utxo::Network;

use crate::input::parse_u32_flexible;

pub fn handle_create_zcash_v6_command(
    network: Network,
    consensus_branch_id: String,
    lock_time: u32,
    expiry_height: u32,
) -> Result<()> {
    let consensus_branch_id =
        parse_u32_flexible(&consensus_branch_id).context("invalid --consensus-branch-id")?;

    // v6 (Ironwood) is only valid at or after NU6.3 activation. Reject any branch id that
    // doesn't correspond to NU6.3 or later, rather than building a PSBT the CLI's later steps
    // would fail on with a less obvious error. Derived from `NetworkUpgrade::ALL` (kept
    // chronological by `test_upgrade_ordering`) so NU8 and every later upgrade are accepted
    // without editing this list again.
    let valid_branch_ids: Vec<u32> = NetworkUpgrade::ALL
        .iter()
        .filter(|upgrade| **upgrade >= NetworkUpgrade::Nu6_3)
        .map(|upgrade| upgrade.branch_id())
        .collect();
    if !valid_branch_ids.contains(&consensus_branch_id) {
        bail!(
            "--consensus-branch-id 0x{consensus_branch_id:08x} is not at or after NU6.3 \
             (Ironwood) activation (expected one of: {})",
            valid_branch_ids
                .iter()
                .map(|id| format!("0x{id:08x}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let psbt = ZcashBitGoPsbt::new_v6_bare(
        network,
        consensus_branch_id,
        Some(lock_time),
        Some(expiry_height),
    );

    println!("{}", hex::encode(psbt.serialize().map_err(|e| anyhow!(e))?));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_every_branch_id_from_nu6_3_onward() {
        // The allow-list is derived from NetworkUpgrade::ALL, so a new upgrade only needs
        // its enum entry — the CLI picks it up here without another edit.
        for upgrade in NetworkUpgrade::ALL {
            if *upgrade >= NetworkUpgrade::Nu6_3 {
                handle_create_zcash_v6_command(
                    Network::ZcashTestnet,
                    format!("0x{:08x}", upgrade.branch_id()),
                    0,
                    0,
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn accepts_the_nu8_branch_id() {
        handle_create_zcash_v6_command(Network::ZcashTestnet, "0x42e13092".into(), 0, 0).unwrap();
    }

    #[test]
    fn rejects_a_pre_nu6_3_branch_id() {
        let err = handle_create_zcash_v6_command(Network::ZcashTestnet, "0xc2d6d0b4".into(), 0, 0)
            .unwrap_err();
        assert!(err.to_string().contains("not at or after NU6.3"));
    }

    #[test]
    fn rejects_an_unknown_branch_id() {
        let err = handle_create_zcash_v6_command(Network::ZcashTestnet, "0x12345678".into(), 0, 0)
            .unwrap_err();
        assert!(err.to_string().contains("0x12345678"));
    }
}
