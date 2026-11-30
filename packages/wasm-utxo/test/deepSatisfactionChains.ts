import * as assert from "assert";
import * as utxolib from "@bitgo/utxo-lib";
import { Descriptor, isWasmUtxoError } from "../js/index.js";
import { finalizePsbt, updateInputWithDescriptor } from "./psbt.util.js";

// CSHLD-2226 regression guards. The satisfaction engine used to re-evaluate
// the satisfaction and dissatisfaction of every child node independently,
// making PSBT finalization exponential in the nesting depth of or_b/or_d/
// andor/thresh chains (2^depth satisfier calls, a thread-hanging DoS on
// counterparty-supplied scripts). rust-miniscript tag
// miniscript-13.0.0-bitgo.8 (commit b11373fc) computes each node's outcomes
// exactly once in a post-order pass, so deep chains finalize in milliseconds,
// and scripts beyond a context resource budget are rejected before any
// signature is requested. If the engine ever regresses, mocha's per-test
// timeout fails these tests instead of hanging CI on an exponential finalize.

const rootWalletKeys = new utxolib.bitgo.RootWalletKeys(utxolib.testutil.getKeyTriple("cshld2226"));
const signer = rootWalletKeys.triple[0];
const key = signer.toBase58() + "/*";

// The wasm API parses with sane() params, which reject duplicate keys, so the
// rust vectors (which repeat one key via insane parsing) are mirrored with
// distinct generated keys of the same shapes.
function keysFromSeeds(prefix: string, count: number): utxolib.BIP32Interface[] {
  const keys: utxolib.BIP32Interface[] = [];
  for (let i = 0; keys.length < count; i++) {
    keys.push(
      ...new utxolib.bitgo.RootWalletKeys(utxolib.testutil.getKeyTriple(`${prefix}${i}`)).triple,
    );
  }
  return keys.slice(0, count);
}

// X_0 = pk(K); X_{i+1} = or_b(utv:X_i, s:pk(K)) — the CSHLD-2226 repro chain.
function deepOrBChain(depth: number): string {
  let script = `pk(${key})`;
  for (let i = 0; i < depth; i++) {
    script = `or_b(utv:${script},s:pk(${key}))`;
  }
  return script;
}

function psbtForDescriptor(descriptor: Descriptor): utxolib.Psbt {
  const psbt = Object.assign(new utxolib.Psbt({ network: utxolib.networks.bitcoin }), {
    locktime: 0,
  });
  const script = Buffer.from(descriptor.scriptPubkey());
  psbt.addInput({
    hash: Buffer.alloc(32),
    index: 0,
    sequence: 0xfffffffe,
    witnessUtxo: { script, value: BigInt(1e8) },
  });
  psbt.addOutput({ script, value: BigInt(1e8) });
  updateInputWithDescriptor(psbt, 0, descriptor);
  return psbt;
}

describe("deep nested satisfaction stays polynomial", function () {
  this.timeout(5000);

  it("finalizes a depth-25 or_b(utv:…,s:pk(…)) chain in bounded time", () => {
    // 25 levels x ~7 counted opcodes = 175, inside the 201-opcode budget.
    // With the fix this completes in milliseconds; a regressed engine needs
    // 2^25 satisfier calls and trips this.timeout instead.
    const descriptor = Descriptor.fromString(`wsh(${deepOrBChain(25)})`, "derivable");
    const psbt = psbtForDescriptor(descriptor.atDerivationIndex(0));
    psbt.signAllInputsHD(signer);
    finalizePsbt(psbt);
    const tx = psbt.extractTransaction();
    assert.ok(tx.toBuffer().length > 0);
  });

  it("rejects an over-budget chain even with all signatures available", () => {
    // Depth 25 parses and plans; depth 40 (~280 counted opcodes) blows past
    // the 201 budget. The static gate rejects it at planning time even
    // though the signer holds every key: op-count is path-independent, so
    // the satisfier is never consulted.
    assert.ok(Descriptor.fromString(`wsh(${deepOrBChain(25)})`, "derivable"));
    const descriptor = Descriptor.fromString(`wsh(${deepOrBChain(40)})`, "derivable");
    const psbt = psbtForDescriptor(descriptor.atDerivationIndex(0));
    assert.throws(
      () => {
        psbt.signAllInputsHD(signer);
        finalizePsbt(psbt);
      },
      (e: unknown) =>
        isWasmUtxoError(e) &&
        e instanceof Error &&
        e.message.includes(
          "At least one satisfaction path in the Miniscript fragment contains 280 opcodes (limit: 201)",
        ),
    );
  });

  it("reports an unsigned deep chain as unsatisfiable instead of hanging", () => {
    // The attacker shape from the CSHLD-2226 finding: a counterparty
    // supplies the nested witness script and holds no keys. The fixed
    // engine walks the tree once, concludes the script is impossible to
    // satisfy, and reports it; a regressed engine burns exponential CPU
    // computing dissatisfactions first.
    const descriptor = Descriptor.fromString(`wsh(${deepOrBChain(25)})`, "derivable");
    const psbt = psbtForDescriptor(descriptor.atDerivationIndex(0));
    assert.throws(
      () => finalizePsbt(psbt),
      (e: unknown) =>
        isWasmUtxoError(e) &&
        e instanceof Error &&
        e.message.includes("could not satisfy at index 0"),
    );
  });
});

describe("satisfaction resource limits", function () {
  this.timeout(10000);

  // and_v(v:multi(20,…),…): 5 multis x 21 witness elements = 106 > 100 —
  // the rust-vector shape for the Segwitv0 witness-item budget. Distinct
  // keys keep the parse sane; the multis reuse the same 20 keys only within
  // a single multi(), which the sane parser accepts.
  const multiKeys = keysFromSeeds("cshld2226-m", 20);
  const multi20 = `multi(20,${multiKeys.map((k) => k.toBase58() + "/*").join(",")})`;
  const overLimitSource = `and_v(v:${multi20},`.repeat(4) + multi20 + ")".repeat(4);

  it("rejects a wsh script needing more than 100 witness items", () => {
    // With every signature available the chosen satisfaction needs 106
    // witness elements; the path-dependent limit is enforced against the
    // built witness.
    const descriptor = Descriptor.fromString(`wsh(${overLimitSource})`, "derivable");
    const psbt = psbtForDescriptor(descriptor.atDerivationIndex(0));
    for (const k of multiKeys) {
      psbt.signAllInputsHD(k);
    }
    assert.throws(
      () => finalizePsbt(psbt),
      (e: unknown) =>
        isWasmUtxoError(e) &&
        e instanceof Error &&
        e.message.includes(
          "At least one satisfaction path in the Miniscript fragment has 106 witness items (limit: 100)",
        ),
    );
  });

  it("still satisfies through the in-limit branch when only the sibling is over budget", () => {
    // The worst case needs too many witness items, but the chosen path takes
    // the cheap pk branch: the fix must not over-restrict — finalization
    // still succeeds (satisfaction_path_limits_allow_over_limit_sibling_branch).
    const fallbackKey = keysFromSeeds("cshld2226-f", 1)[0];
    const source = `or_d(pk(${fallbackKey.toBase58() + "/*"}),${overLimitSource})`;
    const descriptor = Descriptor.fromString(`wsh(${source})`, "derivable");
    const psbt = psbtForDescriptor(descriptor.atDerivationIndex(0));
    psbt.signAllInputsHD(fallbackKey);
    finalizePsbt(psbt);
    assert.ok(psbt.extractTransaction().toBuffer().length > 0);
  });

  it("rejects a P2SH script whose scriptSig exceeds 1650 bytes", () => {
    // 16 nested and_v(v:pkh(…),…) fragments: the combined scriptSig of the
    // chosen path exceeds the Legacy 1650-byte budget even though the
    // opcode count is fine.
    const pkhKeys = keysFromSeeds("cshld2226-l", 16);
    const pkh = (k: utxolib.BIP32Interface) => `pkh(${k.toBase58() + "/*"})`;
    // and_v(v:pkh(k0), and_v(v:pkh(k1), … pkh(k15))) — 16 distinct keys so
    // every signer participates; the combined scriptSig of the chosen path
    // exceeds the Legacy 1650-byte budget even though the opcode count is fine.
    let source = pkh(pkhKeys[15]);
    for (let i = 14; i >= 0; i--) {
      source = `and_v(v:${pkh(pkhKeys[i])},${source})`;
    }
    const descriptor = Descriptor.fromString(`sh(${source})`, "derivable");
    const at0 = descriptor.atDerivationIndex(0);
    const scriptPubkey = Buffer.from(at0.scriptPubkey());
    const prevTx = new utxolib.Transaction();
    prevTx.addInput(Buffer.alloc(32), 0);
    prevTx.addOutput(scriptPubkey, Number(1e8));
    const psbt = Object.assign(new utxolib.Psbt({ network: utxolib.networks.bitcoin }), {
      locktime: 0,
    });
    psbt.addInput({
      hash: prevTx.getHash(false),
      index: 0,
      sequence: 0xfffffffe,
      nonWitnessUtxo: prevTx.toBuffer(),
    });
    psbt.addOutput({ script: scriptPubkey, value: BigInt(1e8) });
    updateInputWithDescriptor(psbt, 0, at0);
    for (const k of pkhKeys) {
      psbt.signAllInputsHD(k);
    }
    assert.throws(
      () => finalizePsbt(psbt),
      (e: unknown) =>
        isWasmUtxoError(e) &&
        e instanceof Error &&
        e.message.includes(
          "At least one satisfaction path in the Miniscript fragment has 1712 bytes (limit: 1650)",
        ),
    );
  });

  it("rejects a taproot leaf exceeding the 1000-element stack limit at parse time", () => {
    // tr() descriptors run the full ext_check at parse, so the Taproot stack
    // budget is observable without any signatures: the 999-key multi_a plus
    // the two pk branches needs 1001 stack elements.
    const tapKeys = keysFromSeeds("cshld2226-t", 999).map((k) =>
      k.publicKey.toString("hex").slice(2),
    );
    const internalKey = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    const leaf = `and_v(v:pk(${tapKeys[0]}),and_v(v:pk(${tapKeys[1]}),multi_a(1,${tapKeys.join(",")})))`;
    const descriptor = `tr(${internalKey},${leaf})`;
    assert.throws(
      () => Descriptor.fromString(descriptor, "definite"),
      (e: unknown) =>
        isWasmUtxoError(e) &&
        e.message.includes(
          "At least one spend path exceeds the resource limits(stack depth/satisfaction size..)",
        ),
    );
  });
});
