//! Zcash-scoped WASM bindings.
//!
//! Groups the `zcash_*` free functions and the [`ZcashUnifiedAddress`] wrapper so
//! Zcash surface lives in one zec-namespaced module rather than spread through the
//! generic fixed-script-wallet bindings.

use crate::error::WasmUtxoError;
use crate::wasm::try_into_js_value::TryIntoJsValue;
use wasm_bindgen::prelude::*;

/// Return the Zcash consensus branch ID active at `height` on `network`.
///
/// `network`: "zcash" / "zec" for mainnet, "zcashTest" / "tzec" for testnet.
/// Returns `None` if `height` is before Overwinter activation.
/// Throws if `network` is not a recognised Zcash network name.
///
/// Errors are thrown as the crate-standard [`WasmUtxoError`] (a marked `js_sys::Error`
/// with `.message` and `.code`), not a bare string.
#[wasm_bindgen]
pub fn zcash_branch_id_for_height(
    network: &str,
    height: u32,
) -> Result<Option<u32>, WasmUtxoError> {
    let is_mainnet = match network {
        "zcash" | "zec" => true,
        "zcashTest" | "tzec" => false,
        _ => {
            return Err(WasmUtxoError::from(format!(
                "unknown Zcash network {network:?}: expected \"zcash\", \"zec\", \"zcashTest\", or \"tzec\""
            )))
        }
    };
    Ok(crate::zcash::branch_id_for_height(height, is_mainnet))
}

/// The Zcash v6 (Ironwood / NU6.3) version group id.
///
/// Exported so the TypeScript layer can derive its `IRONWOOD_VERSION_GROUP_ID` from the Rust
/// constant instead of hard-coding a second copy: the two are used together to tell v6 PSBTs from
/// v4/Sapling ones, and a silent divergence would route v6 bytes down the v4 path.
#[wasm_bindgen]
pub fn zcash_ironwood_version_group_id() -> u32 {
    crate::zcash::transaction::ZCASH_IRONWOOD_VERSION_GROUP_ID
}

/// A validated Merkle witness for an Ironwood/Orchard note commitment, from
/// [`ironwood_build_witness`]. Its `position` and `auth_path` are what
/// `BitGoPsbt::add_ironwood_shielded_spends` takes as a spend's witness.
#[wasm_bindgen]
pub struct IronwoodWitness {
    inner: crate::zcash::ironwood_build::IronwoodWitness,
}

#[wasm_bindgen]
impl IronwoodWitness {
    /// The leaf's position in the note commitment tree.
    #[wasm_bindgen(getter)]
    pub fn position(&self) -> u32 {
        self.inner.position
    }

    /// The 32 sibling hashes (leaf-to-root order), flattened into a single 1024-byte array
    /// (32 hashes × 32 bytes each).
    #[wasm_bindgen(getter)]
    pub fn auth_path(&self) -> Vec<u8> {
        self.inner.auth_path.concat()
    }
}

/// Build and validate a Merkle witness for an Ironwood/Orchard note commitment.
///
/// `cmx` is the note commitment being witnessed; `auth_path` must be exactly 32 sibling hashes (32
/// bytes each), leaf-to-root order; `anchor` is the expected note-commitment-tree root. Throws if
/// any input isn't a canonical field element, or if the witness doesn't recompute to `anchor`.
///
/// This crate has no chain state, so the raw sibling-hash path must be supplied by the caller
/// (typically BitGo's backend, querying a Zcash-aware service). The returned witness's
/// `position` and `auth_path` feed a spend in `BitGoPsbt::add_ironwood_shielded_spends`.
#[wasm_bindgen]
pub fn ironwood_build_witness(
    cmx: &[u8],
    position: u32,
    auth_path: Vec<js_sys::Uint8Array>,
    anchor: &[u8],
) -> Result<IronwoodWitness, WasmUtxoError> {
    use crate::zcash::ironwood_build::{build_ironwood_witness, IRONWOOD_MERKLE_DEPTH};

    let cmx: [u8; 32] = cmx
        .try_into()
        .map_err(|_| WasmUtxoError::new(&format!("cmx must be 32 bytes, got {}", cmx.len())))?;
    let anchor: [u8; 32] = anchor.try_into().map_err(|_| {
        WasmUtxoError::new(&format!("anchor must be 32 bytes, got {}", anchor.len()))
    })?;
    if auth_path.len() != IRONWOOD_MERKLE_DEPTH {
        return Err(WasmUtxoError::new(&format!(
            "authPath must have exactly {} entries, got {}",
            IRONWOOD_MERKLE_DEPTH,
            auth_path.len()
        )));
    }
    let mut path = [[0u8; 32]; IRONWOOD_MERKLE_DEPTH];
    for (i, entry) in auth_path.iter().enumerate() {
        let bytes = entry.to_vec();
        path[i] = bytes.try_into().map_err(|_| {
            WasmUtxoError::new(&format!(
                "authPath[{i}] must be 32 bytes, got {}",
                entry.length()
            ))
        })?;
    }

    Ok(IronwoodWitness {
        inner: build_ironwood_witness(&cmx, position, &path, &anchor)?,
    })
}

/// Build and validate an Ironwood witness from a pruned shard + cap, instead of a
/// caller-precomputed 32-entry path (see `ironwood_build_witness`).
///
/// `shardHeight` chooses which level the shard's root sits at (it spans up to `2^shardHeight`
/// leaves); `shard` is the pruned subtree containing `position`, rooted at that level; `cap` is the
/// pruned tree above every shard, down to (and including) shard-root nodes. `leafCount` is the
/// total number of leaves committed to the tree as of `anchor` — positions beyond it are treated
/// as canonically empty. `shard`/`cap` are plain JS objects (not JSON strings) shaped like:
/// `{ type: "Nil" } | { type: "Leaf", hash: Uint8Array } | { type: "Parent", hash?: Uint8Array,
/// left: ShardTreeNode, right: ShardTreeNode }`.
///
/// Throws under the same conditions as `ironwood_build_witness`, plus if `shard`/`cap` don't have
/// enough detail to witness `position` as of `leafCount`.
#[wasm_bindgen]
pub fn ironwood_build_witness_from_shard(
    position: u32,
    shard_height: u8,
    leaf_count: u64,
    cmx: &[u8],
    shard: JsValue,
    cap: JsValue,
    anchor: &[u8],
) -> Result<IronwoodWitness, WasmUtxoError> {
    use crate::zcash::ironwood_build::{
        build_ironwood_witness_from_shard, ShardTreeNode, ShardWitnessInput,
    };

    let cmx: [u8; 32] = cmx
        .try_into()
        .map_err(|_| WasmUtxoError::new(&format!("cmx must be 32 bytes, got {}", cmx.len())))?;
    let anchor: [u8; 32] = anchor.try_into().map_err(|_| {
        WasmUtxoError::new(&format!("anchor must be 32 bytes, got {}", anchor.len()))
    })?;
    let shard: ShardTreeNode = serde_wasm_bindgen::from_value(shard)
        .map_err(|e| WasmUtxoError::new(&format!("shard: {e}")))?;
    let cap: ShardTreeNode = serde_wasm_bindgen::from_value(cap)
        .map_err(|e| WasmUtxoError::new(&format!("cap: {e}")))?;

    Ok(IronwoodWitness {
        inner: build_ironwood_witness_from_shard(
            &ShardWitnessInput {
                position,
                shard_height,
                leaf_count,
                cmx: &cmx,
                shard: &shard,
                cap: &cap,
            },
            &anchor,
        )?,
    })
}

/// Resolve the Orchard/Ironwood receiver of a ZIP-316 unified address for `coin`'s network, as
/// its raw 43 bytes (diversifier + `pk_d`) — there is no scriptPubKey for a shielded output, so
/// this can't return script bytes uniformly and returns raw receiver bytes instead.
///
/// A UA that has no Orchard/Ironwood receiver (e.g. Sapling-only) throws rather than falling back
/// to the transparent receiver. If `address` merely looks like a unified address for this coin's
/// network (right Bech32m HRP) but is malformed, this also throws. `address` must be a unified
/// address — an ordinary transparent address is rejected, since it can never carry a shielded
/// receiver; use {@link toOutputScriptWithCoin} in `js/address.ts` for the transparent case.
/// Resolve the transparent receiver of an `address` for `coin`'s network, as its scriptPubKey
/// bytes. When `address` is a ZIP-316 unified address, resolves its transparent receiver rather
/// than rejecting the UA string outright — a UA with no transparent receiver (e.g. Orchard-only)
/// throws rather than falling back to a shielded one. An ordinary (non-UA) address falls through
/// to the same transparent codec path as any other coin.
///
/// This is the zcash-aware counterpart of `toOutputScriptWithCoin` in `js/address.ts`, which
/// dispatches here for zcash/tzec so that non-zcash coins never pay for a unified-address check.
#[wasm_bindgen(js_name = zcashToTransparentReceiverWithCoin)]
pub fn zcash_to_transparent_receiver_with_coin(
    address: &str,
    coin: &str,
) -> std::result::Result<Vec<u8>, JsValue> {
    crate::zcash::address::to_output_script_or_shielded_receiver_with_coin(address, coin, false)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen(js_name = zcashToShieldedReceiverWithCoin)]
pub fn zcash_to_shielded_receiver_with_coin(
    address: &str,
    coin: &str,
) -> std::result::Result<Vec<u8>, JsValue> {
    crate::zcash::address::to_output_script_or_shielded_receiver_with_coin(address, coin, true)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Whether `address` is a ZIP-316 unified address for `coin`'s network carrying an
/// Orchard/Ironwood receiver. `false` (never throws) for a malformed/wrong-network unified
/// address, an ordinary address, or a UA with no Orchard/Ironwood receiver.
#[wasm_bindgen(js_name = zcashHasOrchardReceiver)]
pub fn zcash_has_orchard_receiver(address: &str, coin: &str) -> bool {
    crate::zcash::address::has_orchard_receiver(address, coin)
}

/// Whether `address` has a usable transparent receiver for `coin`'s network: either it's a
/// unified address carrying a transparent receiver, or it's itself a valid transparent address
/// for `coin`. `false` (never throws) otherwise.
#[wasm_bindgen(js_name = zcashHasTransparentReceiver)]
pub fn zcash_has_transparent_receiver(address: &str, coin: &str) -> bool {
    crate::zcash::address::has_transparent_receiver(address, coin)
}

/// Whether `address` is a ZIP 320 TEX address for `coin`'s network. `false` (never throws) for a
/// malformed/wrong-network TEX address, any other address, or a `coin` that is not Zcash.
#[wasm_bindgen(js_name = zcashIsTexAddress)]
pub fn zcash_is_tex_address(address: &str, coin: &str) -> bool {
    crate::zcash::address::is_tex_address(address, coin)
}

/// A parsed ZIP-316 Unified Address.
///
/// Decode once with [`ZcashUnifiedAddress::parse`], then read each component through
/// its accessor (returns `undefined` when absent). Ironwood reuses the Orchard
/// receiver, so `orchardReceiver` is the shielded receiver for Ironwood output notes.
#[wasm_bindgen]
pub struct ZcashUnifiedAddress {
    inner: crate::zcash::unified_address::UnifiedAddress,
    orchard: Option<Vec<u8>>,
    sapling: Option<Vec<u8>>,
    transparent: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl ZcashUnifiedAddress {
    /// Parse a Unified Address for `network` ("zcash"/"zec" or "zcashTest"/"tzec").
    ///
    /// All receiver components are resolved and validated eagerly, so the accessors
    /// below are infallible. Throws if the address is malformed or on the wrong network.
    #[wasm_bindgen]
    pub fn parse(address: &str, network: &str) -> Result<ZcashUnifiedAddress, WasmUtxoError> {
        let inner = crate::zcash::unified_address::UnifiedAddress::parse(address, network)?;
        let orchard = inner.orchard_receiver()?;
        let sapling = inner.sapling_receiver()?;
        let transparent = inner.transparent_script()?;
        Ok(ZcashUnifiedAddress {
            inner,
            orchard,
            sapling,
            transparent,
        })
    }

    /// The Orchard/Ironwood receiver's raw 43 bytes (diversifier + pk_d), or `undefined`.
    #[wasm_bindgen(getter, js_name = orchardReceiver)]
    pub fn orchard_receiver(&self) -> Option<Vec<u8>> {
        self.orchard.clone()
    }

    /// The Sapling receiver's raw 43 bytes (diversifier + pk_d), or `undefined`.
    #[wasm_bindgen(getter, js_name = saplingReceiver)]
    pub fn sapling_receiver(&self) -> Option<Vec<u8>> {
        self.sapling.clone()
    }

    /// The transparent receiver as scriptPubKey bytes (P2PKH/P2SH), or `undefined`.
    #[wasm_bindgen(getter, js_name = transparentScript)]
    pub fn transparent_script(&self) -> Option<Vec<u8>> {
        self.transparent.clone()
    }

    /// Whether this Unified Address carries an Orchard/Ironwood receiver.
    ///
    /// Equivalent to `orchardReceiver !== undefined`, without cloning the receiver bytes
    /// when the caller only needs presence.
    #[wasm_bindgen(getter, js_name = hasOrchardReceiver)]
    pub fn has_orchard_receiver(&self) -> bool {
        self.orchard.is_some()
    }

    /// Whether this Unified Address carries a transparent (P2PKH/P2SH) receiver.
    ///
    /// Equivalent to `transparentScript !== undefined`, without cloning the script bytes
    /// when the caller only needs presence.
    #[wasm_bindgen(getter, js_name = hasTransparentReceiver)]
    pub fn has_transparent_receiver(&self) -> bool {
        self.transparent.is_some()
    }

    /// Whether `candidate` (another Unified Address, or a transparent Zcash address
    /// on the same network) is a receiver of this Unified Address.
    #[wasm_bindgen]
    pub fn contains(&self, candidate: &str) -> Result<bool, WasmUtxoError> {
        Ok(self.inner.contains(candidate)?)
    }

    /// Encode a raw 43-byte Orchard/Ironwood receiver as a single-receiver Unified Address for
    /// `network` ("zcash"/"zec" or "zcashTest"/"tzec").
    ///
    /// Deliberately narrower than a general UA encoder: this always produces exactly one
    /// receiver, so it can't reproduce a multi-receiver UA (transparent + Sapling + Orchard) a
    /// sender might have originally pasted in — only give back *a* valid, usable address for the
    /// Orchard/Ironwood receiver itself.
    #[wasm_bindgen(js_name = encodeOrchardReceiver)]
    pub fn encode_orchard_receiver(
        receiver: &[u8],
        network: &str,
    ) -> Result<String, WasmUtxoError> {
        let receiver: [u8; 43] = receiver.try_into().map_err(|_| {
            WasmUtxoError::new(&format!(
                "orchard receiver must be 43 bytes, got {}",
                receiver.len()
            ))
        })?;
        Ok(crate::zcash::unified_address::encode_orchard_receiver(
            &receiver, network,
        )?)
    }
}

/// A parsed Zcash v6 (Ironwood / NU6.3) transaction — for inspection and txid.
///
/// This wraps the raw v6 wire codec. The transaction id is exposed as an instance
/// method [`ZcashV6Transaction::get_id`] (canonical display-order hex), matching the
/// `getId()` convention used by the other transaction/PSBT wrappers, so callers never
/// pass raw bytes to a txid function or juggle internal vs display byte order.
#[wasm_bindgen]
pub struct ZcashV6Transaction {
    inner: crate::zcash::v6::ZcashV6Transaction,
}

#[wasm_bindgen]
impl ZcashV6Transaction {
    /// Decode a v6 transaction from raw wire bytes. Throws if the bytes are not a
    /// valid v6 (Ironwood) transaction.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &[u8]) -> Result<ZcashV6Transaction, WasmUtxoError> {
        Ok(ZcashV6Transaction {
            inner: crate::zcash::v6::ZcashV6Transaction::from_bytes(bytes)?,
        })
    }

    /// Serialize back to raw v6 wire bytes.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Result<Vec<u8>, WasmUtxoError> {
        Ok(self.inner.to_bytes()?)
    }

    /// The canonical (display-order) ZIP-244 txid as a lowercase hex string.
    ///
    /// `Txid`'s `Display` emits display-order (byte-reversed) hex, matching how a
    /// transaction id is printed everywhere else in the codebase.
    #[wasm_bindgen(js_name = getId)]
    pub fn get_id(&self) -> String {
        use miniscript::bitcoin::hashes::Hash;
        miniscript::bitcoin::Txid::from_byte_array(self.inner.txid()).to_string()
    }

    /// The ZIP-244 txid in internal (non-reversed) byte order.
    #[wasm_bindgen(js_name = txidBytes)]
    pub fn txid_bytes(&self) -> Vec<u8> {
        self.inner.txid().to_vec()
    }

    /// Consensus branch id carried in the v6 header.
    #[wasm_bindgen(getter, js_name = consensusBranchId)]
    pub fn consensus_branch_id(&self) -> u32 {
        self.inner.consensus_branch_id
    }

    /// Expiry height.
    #[wasm_bindgen(getter, js_name = expiryHeight)]
    pub fn expiry_height(&self) -> u32 {
        self.inner.expiry_height
    }

    /// Number of Ironwood actions (0 when the Ironwood slot is empty).
    #[wasm_bindgen(getter, js_name = ironwoodActionCount)]
    pub fn ironwood_action_count(&self) -> usize {
        self.inner
            .ironwood_bundle
            .as_ref()
            .map_or(0, |b| b.actions.len())
    }

    /// Net value crossing the Ironwood pool boundary (0 when there is no bundle).
    #[wasm_bindgen(getter, js_name = ironwoodValueBalance)]
    pub fn ironwood_value_balance(&self) -> i64 {
        self.inner
            .ironwood_bundle
            .as_ref()
            .map_or(0, |b| b.value_balance)
    }

    /// The Ironwood bundle flag byte, or `undefined` when there is no bundle.
    #[wasm_bindgen(getter, js_name = ironwoodFlags)]
    pub fn ironwood_flags(&self) -> Option<u8> {
        self.inner.ironwood_bundle.as_ref().map(|b| b.flags)
    }

    /// The Ironwood note-commitment tree anchor (32 bytes), or `undefined`.
    #[wasm_bindgen(getter, js_name = ironwoodAnchor)]
    pub fn ironwood_anchor(&self) -> Option<Vec<u8>> {
        self.inner
            .ironwood_bundle
            .as_ref()
            .map(|b| b.anchor.to_vec())
    }

    /// The ZIP-244 per-input transparent sighash (32 bytes) for transparent input `index` of
    /// this transaction — the free-standing counterpart to
    /// `ZcashIronwoodBitGoPsbt.transparentSighash`, for a transaction inspected directly from
    /// its raw bytes rather than one built via this codebase's PSBT flow (e.g. independently
    /// verifying an already-broadcast transaction's signatures).
    ///
    /// `input_amounts`/`input_script_pubkeys` are the spent outputs' values (zatoshi) and
    /// scriptPubKeys for *every* transparent input of this transaction, in input order — the
    /// same data `add-input`/`addWalletInput` would have carried in a PSBT's `witness_utxo`.
    #[wasm_bindgen(js_name = transparentSighash)]
    pub fn transparent_sighash(
        &self,
        index: usize,
        input_amounts: Vec<i64>,
        input_script_pubkeys: Vec<js_sys::Uint8Array>,
    ) -> Result<Vec<u8>, WasmUtxoError> {
        let scripts: Vec<miniscript::bitcoin::ScriptBuf> = input_script_pubkeys
            .iter()
            .map(|u| miniscript::bitcoin::ScriptBuf::from(u.to_vec()))
            .collect();
        crate::zcash::v6::compute_v6_transparent_sighash(
            &self.inner,
            index,
            &input_amounts,
            &scripts,
        )
        .map(|h| h.to_vec())
        .map_err(|e| WasmUtxoError::new(&e.to_string()))
    }

    /// The transparent inputs of this transaction, in input order — each input's
    /// `previousOutput` (display-order txid + vout), sequence, scriptSig, and witness, carried
    /// verbatim from the wire. Empty for a fully shielded transaction.
    #[wasm_bindgen(js_name = getInputs, unchecked_return_type = "TxInputData[]")]
    pub fn get_inputs(&self) -> Result<JsValue, WasmUtxoError> {
        super::transaction::tx_inputs_from(&self.inner.transparent).try_to_js_value()
    }
}
