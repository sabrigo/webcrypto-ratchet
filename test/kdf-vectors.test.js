// Known-answer tests for every deterministic key-derivation step (src/kdf.js). The expected
// outputs in test/vectors/kdf-vectors.json come from test/vectors/generate.py, an independent
// Python implementation, so a wrong label, salt, input order or output split fails here even
// when two sessions of this library would still agree with each other.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { handshakeRootSecret, bootstrapHeaderKeys, kdfRootHE, kdfChainBytes } from "../src/kdf.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors/kdf-vectors.json", import.meta.url), "utf8"));
const hex = (value) => Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (value) => Buffer.from(value).toString("hex");

test("handshakeRootSecret matches the independent vectors", async () => {
  for (const v of vectors.handshakeRootSecret) {
    const secret = await handshakeRootSecret(
      v.dhOutputs.map(hex),
      hex(v.pqSharedSecret),
      v.contextInfo,
      hex(v.initiatorIdentityPublic),
      hex(v.recipientIdentityPublic)
    );
    assert.equal(toHex(secret), v.secret, v.name);
  }
});

test("bootstrapHeaderKeys matches the independent vectors", async () => {
  for (const v of vectors.bootstrapHeaderKeys) {
    const { sharedHka, sharedNhkb } = await bootstrapHeaderKeys(hex(v.sharedSecret));
    assert.equal(toHex(sharedHka), v.sharedHka);
    assert.equal(toHex(sharedNhkb), v.sharedNhkb);
  }
});

test("kdfRootHE matches the independent vectors", async () => {
  for (const v of vectors.kdfRootHE) {
    const { root, chain, nextHeaderKey } = await kdfRootHE(hex(v.rootKey), hex(v.dhOutput), hex(v.pqSharedSecret));
    assert.equal(toHex(root), v.root);
    assert.equal(toHex(chain), v.chain);
    assert.equal(toHex(nextHeaderKey), v.nextHeaderKey);
  }
});

test("kdfChainBytes matches the independent vectors", async () => {
  for (const v of vectors.kdfChainBytes) {
    const { messageKeyBytes, nextChain } = await kdfChainBytes(hex(v.chainKey), v.counter);
    assert.equal(toHex(messageKeyBytes), v.messageKey, `counter ${v.counter}`);
    assert.equal(toHex(nextChain), v.nextChain, `counter ${v.counter}`);
  }
});
