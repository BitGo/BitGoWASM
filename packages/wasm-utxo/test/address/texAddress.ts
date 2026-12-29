import * as assert from "node:assert";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { address as addressNs, zcashAddress } from "../../js/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixturesZcash = path.resolve(__dirname, "../fixtures/zcash");

type TexVector = {
  id: string;
  direction: "decode" | "from_transparent";
  network: "main" | "test" | "regtest";
  input: string;
  // scriptPubKey hex ("decode") or TEX address ("from_transparent"); null means reject
  expect: string | null;
};

const { cases } = JSON.parse(
  fs.readFileSync(path.join(fixturesZcash, "tex_address.json"), "utf8"),
) as { cases: TexVector[] };

const COINS = { main: "zec", test: "tzec" } as const;

const decodeCases = cases.filter((c) => c.direction === "decode");
const valid = decodeCases.filter((c) => c.expect !== null && c.network !== "regtest");
const invalid = decodeCases.filter((c) => c.expect === null);
const regtest = decodeCases.filter((c) => c.network === "regtest");

function coinFor(c: TexVector): "zec" | "tzec" {
  assert.ok(c.network !== "regtest");
  return COINS[c.network];
}

describe("Zcash TEX addresses", function () {
  it("loads every kind of vector", function () {
    assert.ok(valid.length > 0 && invalid.length > 0 && regtest.length > 0);
  });

  it("accepts valid TEX addresses and resolves their P2PKH script", function () {
    for (const c of valid) {
      const coin = coinFor(c);
      assert.strictEqual(zcashAddress.isTexAddress(c.input, coin), true, c.id);
      assert.strictEqual(zcashAddress.hasTransparentReceiver(c.input, coin), true, c.id);
      const script = addressNs.toOutputScriptWithCoin(c.input, coin);
      assert.strictEqual(Buffer.from(script).toString("hex"), c.expect, c.id);
    }
  });

  it("rejects invalid TEX addresses", function () {
    for (const c of invalid) {
      const coin = coinFor(c);
      assert.strictEqual(zcashAddress.isTexAddress(c.input, coin), false, c.id);
      assert.throws(() => addressNs.toOutputScriptWithCoin(c.input, coin), c.id);
    }
  });

  it("rejects valid TEX addresses on the wrong network or coin", function () {
    for (const c of valid) {
      const otherCoin = c.network === "main" ? "tzec" : "zec";
      for (const coin of [otherCoin, "btc"] as const) {
        assert.strictEqual(zcashAddress.isTexAddress(c.input, coin), false, c.id);
        assert.throws(() => addressNs.toOutputScriptWithCoin(c.input, coin), c.id);
      }
    }
  });

  it("does not support regtest TEX addresses", function () {
    for (const c of regtest) {
      for (const coin of ["zec", "tzec"] as const) {
        assert.strictEqual(zcashAddress.isTexAddress(c.input, coin), false, c.id);
        assert.throws(() => addressNs.toOutputScriptWithCoin(c.input, coin), c.id);
      }
    }
  });

  it("isTexAddress is false for transparent and unified addresses", function () {
    const { zip316Mainnet } = JSON.parse(
      fs.readFileSync(path.join(fixturesZcash, "unified_address.json"), "utf8"),
    ) as { zip316Mainnet: { unified: string } };
    const transparent = cases.filter((c) => c.direction === "from_transparent");
    for (const address of [...transparent.map((c) => c.input), zip316Mainnet.unified, ""]) {
      assert.strictEqual(zcashAddress.isTexAddress(address, "zec"), false, address);
      assert.strictEqual(zcashAddress.isTexAddress(address, "tzec"), false, address);
    }
  });
});
