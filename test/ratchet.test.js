import test from "node:test";
import assert from "node:assert/strict";
import {
  bytes,
  text,
  base64ToUint8,
  uint8ToBase64,
  exportRawPublic,
  generateDhKeyPair,
  generateSigningKeyPair,
  signBytes,
} from "../src/primitives.js";
import { deriveSecretAsInitiator, deriveSecretAsRecipient, generatePqPreKeyPair } from "../src/x3dh.js";
import { DoubleRatchetSession } from "../src/ratchet.js";

const CONTEXT = "test-session-1";

async function createParty() {
  const identity = await generateDhKeyPair();
  const signing = await generateSigningKeyPair();
  const signedPreKey = await generateDhKeyPair();
  const signedPreKeyPublicRaw = await exportRawPublic(signedPreKey.publicKey);
  const signature = await signBytes(signing.privateKey, signedPreKeyPublicRaw);
  const pqPreKey = generatePqPreKeyPair();
  const pqPreKeySignature = await signBytes(signing.privateKey, pqPreKey.publicKey);
  return {
    identity,
    signedPreKey,
    pqPreKey,
    identityPublicRaw: await exportRawPublic(identity.publicKey),
    signingPublicRaw: await exportRawPublic(signing.publicKey),
    signedPreKeyPublicRaw,
    signedPreKeySignature: signature,
    pqPreKeySignature,
  };
}

async function handshake(alice, bob) {
  const ephemeral = await generateDhKeyPair();
  const ephemeralPublicRaw = await exportRawPublic(ephemeral.publicKey);

  const { secret: aliceSecret, pqCipherText } = await deriveSecretAsInitiator({
    identityPrivateKey: alice.identity.privateKey,
    identityPublicKeyRaw: alice.identityPublicRaw,
    ephemeralPrivateKey: ephemeral.privateKey,
    peerIdentityPublicKeyRaw: bob.identityPublicRaw,
    peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
    peerSignedPreKeySignature: bob.signedPreKeySignature,
    peerSigningPublicKeyRaw: bob.signingPublicRaw,
    peerPqPreKeyPublic: bob.pqPreKey.publicKey,
    peerPqPreKeySignature: bob.pqPreKeySignature,
    contextInfo: CONTEXT,
  });

  const bobSecret = await deriveSecretAsRecipient({
    identityPrivateKey: bob.identity.privateKey,
    identityPublicKeyRaw: bob.identityPublicRaw,
    signedPreKeyPrivateKey: bob.signedPreKey.privateKey,
    peerIdentityPublicKeyRaw: alice.identityPublicRaw,
    peerEphemeralPublicKeyRaw: ephemeralPublicRaw,
    pqPreKeySecretKey: bob.pqPreKey.secretKey,
    pqCipherText,
    contextInfo: CONTEXT,
  });

  assert.deepStrictEqual(aliceSecret, bobSecret, "both sides must derive the same PQXDH secret");

  const aliceSession = new DoubleRatchetSession();
  await aliceSession.initAsInitiator(aliceSecret, bob.signedPreKeyPublicRaw, bob.pqPreKey.publicKey);

  const bobSession = new DoubleRatchetSession();
  await bobSession.initAsRecipient(bobSecret, {
    initialRatchetKeyPair: bob.signedPreKey,
    initialRatchetPublic: bob.signedPreKeyPublicRaw,
    initialPqRatchetKeyPair: bob.pqPreKey,
    remoteRatchetPublic: aliceSession.localRatchetPublic,
    remotePqRatchetPublic: aliceSession.localPqRatchet.publicKey,
    remotePqCipherText: aliceSession.pqCtToSend,
  });

  return { aliceSession, bobSession };
}

test("X3DH signature check rejects a tampered signed prekey", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const ephemeral = await generateDhKeyPair();

  await assert.rejects(
    () =>
      deriveSecretAsInitiator({
        identityPrivateKey: alice.identity.privateKey,
        identityPublicKeyRaw: alice.identityPublicRaw,
        ephemeralPrivateKey: ephemeral.privateKey,
        peerIdentityPublicKeyRaw: bob.identityPublicRaw,
        peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
        peerSignedPreKeySignature: alice.signedPreKeySignature, // wrong signature
        peerSigningPublicKeyRaw: bob.signingPublicRaw,
        peerPqPreKeyPublic: bob.pqPreKey.publicKey,
        peerPqPreKeySignature: bob.pqPreKeySignature,
        contextInfo: CONTEXT,
      }),
    /Invalid signed prekey signature/
  );
});

test("PQXDH signature check rejects a tampered PQ prekey", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const ephemeral = await generateDhKeyPair();

  await assert.rejects(
    () =>
      deriveSecretAsInitiator({
        identityPrivateKey: alice.identity.privateKey,
        identityPublicKeyRaw: alice.identityPublicRaw,
        ephemeralPrivateKey: ephemeral.privateKey,
        peerIdentityPublicKeyRaw: bob.identityPublicRaw,
        peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
        peerSignedPreKeySignature: bob.signedPreKeySignature,
        peerSigningPublicKeyRaw: bob.signingPublicRaw,
        peerPqPreKeyPublic: bob.pqPreKey.publicKey,
        peerPqPreKeySignature: alice.pqPreKeySignature, // wrong signature
        contextInfo: CONTEXT,
      }),
    /Invalid PQ prekey signature/
  );
});

test("handshake + first message roundtrip", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const frame = await aliceSession.encrypt(bytes("hello bob"));
  const plaintext = await bobSession.decrypt(frame);
  assert.equal(text(plaintext), "hello bob");
});

function containsSubarray(haystack, needle) {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

test("the wire frame is a single Uint8Array carrying no plaintext routing metadata", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession } = await handshake(alice, bob);

  const frame = await aliceSession.encrypt(bytes("hello"));
  assert.ok(frame instanceof Uint8Array);
  // The ratchet public keys and KEM ciphertext ride inside the encrypted header -- none of
  // their bytes may appear verbatim anywhere in the frame.
  assert.equal(containsSubarray(frame, aliceSession.localRatchetPublic), false);
  assert.equal(containsSubarray(frame, aliceSession.localPqRatchet.publicKey), false);
  assert.equal(containsSubarray(frame, aliceSession.pqCtToSend), false);
});

test("frames are constant-size for equal plaintexts, ratchet step or not", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const a0 = await aliceSession.encrypt(bytes("same length!"));
  const a1 = await aliceSession.encrypt(bytes("same length!")); // same chain, no ratchet
  assert.equal(text(await bobSession.decrypt(a0)), "same length!");
  assert.equal(text(await bobSession.decrypt(a1)), "same length!");

  const b0 = await bobSession.encrypt(bytes("same length!")); // Bob's first send -- fresh ratchet keys
  assert.equal(text(await aliceSession.decrypt(b0)), "same length!");

  // A length-observer must not be able to tell ratchet-carrying frames from ordinary ones.
  assert.equal(a0.length, a1.length);
  assert.equal(a0.length, b0.length);
});

function flipByte(frame, offset) {
  const copy = frame.slice();
  copy[offset] ^= 0xff;
  return copy;
}

test("a tampered header ciphertext fails to decrypt", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const frame = await aliceSession.encrypt(bytes("hello"));
  await assert.rejects(() => bobSession.decrypt(flipByte(frame, 12))); // first header-ciphertext byte
});

test("out-of-order delivery within one chain uses the skipped-key cache", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const messages = ["msg-0", "msg-1", "msg-2"];
  const frames = [];
  for (const m of messages) frames.push(await aliceSession.encrypt(bytes(m)));

  // deliver out of order: 2, then 0, then 1
  for (const i of [2, 0, 1]) {
    const plaintext = await bobSession.decrypt(frames[i]);
    assert.equal(text(plaintext), messages[i]);
  }
});

test("a late message from a chain already superseded by a DH ratchet still decrypts", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  // Alice sends two messages; only the first is delivered to Bob right away.
  const a0 = await aliceSession.encrypt(bytes("a0"));
  const a1 = await aliceSession.encrypt(bytes("a1")); // delayed -- delivered late, below
  assert.equal(text(await bobSession.decrypt(a0)), "a0");

  // Bob replies -- this is what causes Alice to DH-ratchet forward.
  const b0 = await bobSession.encrypt(bytes("b0"));
  assert.equal(text(await aliceSession.decrypt(b0)), "b0");

  // Alice's next message now carries a brand new ratchet key.
  const a2 = await aliceSession.encrypt(bytes("a2"));
  assert.equal(text(await bobSession.decrypt(a2)), "a2"); // forces Bob to ratchet too

  // The still-delayed a1, from the now-superseded chain, must still decrypt --
  // and must NOT cause Bob to ratchet backward.
  assert.equal(text(await bobSession.decrypt(a1)), "a1");
});

test("a message skipped two ratchet generations ago is still recoverable", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const a0 = await aliceSession.encrypt(bytes("a0"));
  const a1 = await aliceSession.encrypt(bytes("a1")); // delayed until the very end
  assert.equal(text(await bobSession.decrypt(a0)), "a0");

  const b0 = await bobSession.encrypt(bytes("b0"));
  assert.equal(text(await aliceSession.decrypt(b0)), "b0"); // Alice's 1st ratchet

  const a2 = await aliceSession.encrypt(bytes("a2"));
  assert.equal(text(await bobSession.decrypt(a2)), "a2"); // Bob's 1st ratchet of Alice's key -- a1 cached here

  const b1 = await bobSession.encrypt(bytes("b1"));
  assert.equal(text(await aliceSession.decrypt(b1)), "b1"); // Alice's 2nd ratchet

  const a3 = await aliceSession.encrypt(bytes("a3"));
  assert.equal(text(await bobSession.decrypt(a3)), "a3"); // Bob's 2nd ratchet of Alice's key

  // a1 is now two ratchet generations behind Bob's current chain -- only the skip-cache's
  // header-key trial decryption can still recover it.
  assert.equal(text(await bobSession.decrypt(a1)), "a1");
});

test("replaying an already-consumed message key fails instead of succeeding twice", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const frame = await aliceSession.encrypt(bytes("only once"));
  assert.equal(text(await bobSession.decrypt(frame)), "only once");
  await assert.rejects(() => bobSession.decrypt(frame));
});

test("skip count exceeding maxSkip throws instead of growing unbounded", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);
  bobSession.maxSkip = 5;

  let lastFrame;
  for (let i = 0; i < 10; i++) lastFrame = await aliceSession.encrypt(bytes(`m${i}`));

  await assert.rejects(() => bobSession.decrypt(lastFrame), /Too many skipped messages/);
});

// --- commit-only-after-authentication regression tests ---
// A valid header only proves knowledge of a header key, not body authenticity. An on-path
// attacker replaying a legitimate frame with a bit-flipped body must not consume the real
// message's key, evict its skip-cache entry, or force a ratchet step -- the Double Ratchet
// spec's "state is only updated if decryption succeeds" requirement.

function tamperBody(frame) {
  return flipByte(frame, frame.length - 1); // last body-ciphertext byte -- inside the GCM tag
}

test("a tampered body does not burn the message key -- the real frame still decrypts", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const frame = await aliceSession.encrypt(bytes("the real message"));
  await assert.rejects(() => bobSession.decrypt(tamperBody(frame)));
  assert.equal(text(await bobSession.decrypt(frame)), "the real message");
});

test("a tampered ratchet-carrying body does not advance the ratchet or desync the session", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  assert.equal(text(await bobSession.decrypt(await aliceSession.encrypt(bytes("a0")))), "a0");
  const b0 = await bobSession.encrypt(bytes("b0")); // carries Bob's fresh ratchet keys

  // Attacker injects the tampered copy first -- decrypting it hits Alice's viaNext/_advance
  // path, which must fully roll back when the body's auth tag check fails.
  await assert.rejects(() => aliceSession.decrypt(tamperBody(b0)));
  assert.equal(text(await aliceSession.decrypt(b0)), "b0");

  // And the conversation still works in both directions afterward.
  assert.equal(text(await bobSession.decrypt(await aliceSession.encrypt(bytes("a1")))), "a1");
  assert.equal(text(await aliceSession.decrypt(await bobSession.encrypt(bytes("b1")))), "b1");
});

test("a tampered body does not evict a skipped message's cached key", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  const a0 = await aliceSession.encrypt(bytes("a0")); // delayed -- its key lands in the skip cache
  const a1 = await aliceSession.encrypt(bytes("a1"));
  assert.equal(text(await bobSession.decrypt(a1)), "a1"); // skips over a0, caching its key

  await assert.rejects(() => bobSession.decrypt(tamperBody(a0)));
  assert.equal(text(await bobSession.decrypt(a0)), "a0");
});

test("the root secret binds both identity keys by role, not just via the DH outputs", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const mallory = await createParty();
  const ephemeral = await generateDhKeyPair();
  const ephemeralPublicRaw = await exportRawPublic(ephemeral.publicKey);

  const { secret: aliceSecret, pqCipherText } = await deriveSecretAsInitiator({
    identityPrivateKey: alice.identity.privateKey,
    identityPublicKeyRaw: alice.identityPublicRaw,
    ephemeralPrivateKey: ephemeral.privateKey,
    peerIdentityPublicKeyRaw: bob.identityPublicRaw,
    peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
    peerSignedPreKeySignature: bob.signedPreKeySignature,
    peerSigningPublicKeyRaw: bob.signingPublicRaw,
    peerPqPreKeyPublic: bob.pqPreKey.publicKey,
    peerPqPreKeySignature: bob.pqPreKeySignature,
    contextInfo: CONTEXT,
  });

  // Identical DH/KEM inputs on Bob's side, but the KDF is fed a different recipient identity
  // (Mallory's). Every DH output is unchanged -- identityPublicKeyRaw feeds only the binding --
  // so if the secrets still matched, the binding would be dead code.
  const misbound = await deriveSecretAsRecipient({
    identityPrivateKey: bob.identity.privateKey,
    identityPublicKeyRaw: mallory.identityPublicRaw, // wrong identity claimed for the recipient role
    signedPreKeyPrivateKey: bob.signedPreKey.privateKey,
    peerIdentityPublicKeyRaw: alice.identityPublicRaw,
    peerEphemeralPublicKeyRaw: ephemeralPublicRaw,
    pqPreKeySecretKey: bob.pqPreKey.secretKey,
    pqCipherText,
    contextInfo: CONTEXT,
  });
  assert.notDeepStrictEqual(aliceSecret, misbound);

  // And with the honest identity, agreement holds as before.
  const bound = await deriveSecretAsRecipient({
    identityPrivateKey: bob.identity.privateKey,
    identityPublicKeyRaw: bob.identityPublicRaw,
    signedPreKeyPrivateKey: bob.signedPreKey.privateKey,
    peerIdentityPublicKeyRaw: alice.identityPublicRaw,
    peerEphemeralPublicKeyRaw: ephemeralPublicRaw,
    pqPreKeySecretKey: bob.pqPreKey.secretKey,
    pqCipherText,
    contextInfo: CONTEXT,
  });
  assert.deepStrictEqual(aliceSecret, bound);
});

test("deriveSecretAsInitiator rejects a malformed local identity key before deriving the root secret", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const ephemeral = await generateDhKeyPair();

  await assert.rejects(
    () =>
      deriveSecretAsInitiator({
        identityPrivateKey: alice.identity.privateKey,
        identityPublicKeyRaw: alice.identityPublicRaw.slice(1),
        ephemeralPrivateKey: ephemeral.privateKey,
        peerIdentityPublicKeyRaw: bob.identityPublicRaw,
        peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
        peerSignedPreKeySignature: bob.signedPreKeySignature,
        peerSigningPublicKeyRaw: bob.signingPublicRaw,
        peerPqPreKeyPublic: bob.pqPreKey.publicKey,
        peerPqPreKeySignature: bob.pqPreKeySignature,
        contextInfo: CONTEXT,
      }),
    /Invalid initiator identity key length/
  );
});

test("deriveSecretAsRecipient rejects a malformed local identity key before deriving the root secret", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const ephemeral = await generateDhKeyPair();
  const ephemeralPublicRaw = await exportRawPublic(ephemeral.publicKey);
  const { pqCipherText } = await deriveSecretAsInitiator({
    identityPrivateKey: alice.identity.privateKey,
    identityPublicKeyRaw: alice.identityPublicRaw,
    ephemeralPrivateKey: ephemeral.privateKey,
    peerIdentityPublicKeyRaw: bob.identityPublicRaw,
    peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
    peerSignedPreKeySignature: bob.signedPreKeySignature,
    peerSigningPublicKeyRaw: bob.signingPublicRaw,
    peerPqPreKeyPublic: bob.pqPreKey.publicKey,
    peerPqPreKeySignature: bob.pqPreKeySignature,
    contextInfo: CONTEXT,
  });

  await assert.rejects(
    () =>
      deriveSecretAsRecipient({
        identityPrivateKey: bob.identity.privateKey,
        identityPublicKeyRaw: bob.identityPublicRaw.slice(1),
        signedPreKeyPrivateKey: bob.signedPreKey.privateKey,
        peerIdentityPublicKeyRaw: alice.identityPublicRaw,
        peerEphemeralPublicKeyRaw: ephemeralPublicRaw,
        pqPreKeySecretKey: bob.pqPreKey.secretKey,
        pqCipherText,
        contextInfo: CONTEXT,
      }),
    /Invalid recipient identity key length/
  );
});

test("canSend reflects whether a send chain has been established yet", async () => {
  assert.equal(new DoubleRatchetSession().canSend, false);

  const alice = await createParty();
  const bob = await createParty();
  const ephemeral = await generateDhKeyPair();
  const ephemeralPublicRaw = await exportRawPublic(ephemeral.publicKey);

  const { secret: aliceSecret, pqCipherText } = await deriveSecretAsInitiator({
    identityPrivateKey: alice.identity.privateKey,
    identityPublicKeyRaw: alice.identityPublicRaw,
    ephemeralPrivateKey: ephemeral.privateKey,
    peerIdentityPublicKeyRaw: bob.identityPublicRaw,
    peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
    peerSignedPreKeySignature: bob.signedPreKeySignature,
    peerSigningPublicKeyRaw: bob.signingPublicRaw,
    peerPqPreKeyPublic: bob.pqPreKey.publicKey,
    peerPqPreKeySignature: bob.pqPreKeySignature,
    contextInfo: CONTEXT,
  });
  const bobSecret = await deriveSecretAsRecipient({
    identityPrivateKey: bob.identity.privateKey,
    identityPublicKeyRaw: bob.identityPublicRaw,
    signedPreKeyPrivateKey: bob.signedPreKey.privateKey,
    peerIdentityPublicKeyRaw: alice.identityPublicRaw,
    peerEphemeralPublicKeyRaw: ephemeralPublicRaw,
    pqPreKeySecretKey: bob.pqPreKey.secretKey,
    pqCipherText,
    contextInfo: CONTEXT,
  });

  const aliceSession = new DoubleRatchetSession();
  await aliceSession.initAsInitiator(aliceSecret, bob.signedPreKeyPublicRaw, bob.pqPreKey.publicKey);
  assert.equal(aliceSession.canSend, true, "initiator has a send chain immediately");

  // A recipient session that hasn't been told the initiator's ratchet keys yet (deferred until
  // the first decrypt()) has no send chain -- it can only receive.
  const bobSession = new DoubleRatchetSession();
  await bobSession.initAsRecipient(bobSecret, {
    initialRatchetKeyPair: bob.signedPreKey,
    initialRatchetPublic: bob.signedPreKeyPublicRaw,
    initialPqRatchetKeyPair: bob.pqPreKey,
  });
  assert.equal(bobSession.canSend, false);

  const frame = await aliceSession.encrypt(bytes("first"));
  assert.equal(text(await bobSession.decrypt(frame)), "first");
  assert.equal(bobSession.canSend, true, "receiving the first message ratchets a send chain into place");
});

test("the skipped-key cache evicts its oldest entry once it exceeds maxSkip, across ratchet generations", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);
  bobSession.maxSkip = 1;

  // Generation A: a0 is skipped (and cached) while decrypting a1 directly.
  const a0 = await aliceSession.encrypt(bytes("a0"));
  const a1 = await aliceSession.encrypt(bytes("a1"));
  assert.equal(text(await bobSession.decrypt(a1)), "a1");
  assert.equal(bobSession.skippedKeys.size, 1);

  // Bob's reply causes Alice to DH-ratchet forward into generation B.
  const b0 = await bobSession.encrypt(bytes("b0"));
  assert.equal(text(await aliceSession.decrypt(b0)), "b0");

  // Generation B: c0 is skipped while decrypting c1, which forces Bob to ratchet too. That
  // second cached entry pushes the cache past maxSkip, evicting generation A's a0 entry.
  const c0 = await aliceSession.encrypt(bytes("c0"));
  const c1 = await aliceSession.encrypt(bytes("c1"));
  assert.equal(text(await bobSession.decrypt(c1)), "c1");
  assert.equal(bobSession.skippedKeys.size, 1, "cache never grows past maxSkip");

  await assert.rejects(() => bobSession.decrypt(a0), "the evicted generation-A key is gone for good");
  assert.equal(text(await bobSession.decrypt(c0)), "c0", "the newer generation-B key survived the eviction");
});

test("overlapping encrypt()/decrypt() calls on one session are serialized, not interleaved", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const { aliceSession, bobSession } = await handshake(alice, bob);

  // Un-awaited sends must each get their own chain step.
  const frames = await Promise.all(["m0", "m1", "m2"].map((m) => aliceSession.encrypt(bytes(m))));
  for (const [i, frame] of frames.entries()) assert.equal(text(await bobSession.decrypt(frame)), `m${i}`);

  // A failing decrypt's rollback must not undo a send that overlapped it.
  const tampered = tamperBody(await aliceSession.encrypt(bytes("x")));
  const [, b0] = await Promise.all([
    assert.rejects(() => bobSession.decrypt(tampered)),
    bobSession.encrypt(bytes("b0")),
  ]);
  const b1 = await bobSession.encrypt(bytes("b1"));
  assert.equal(text(await aliceSession.decrypt(b0)), "b0");
  assert.equal(text(await aliceSession.decrypt(b1)), "b1");
});

test("a one-time prekey is mixed into the PQXDH secret on both sides", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const ephemeral = await generateDhKeyPair();
  const oneTime = await generateDhKeyPair();

  const { secret: aliceSecret, pqCipherText } = await deriveSecretAsInitiator({
    identityPrivateKey: alice.identity.privateKey,
    identityPublicKeyRaw: alice.identityPublicRaw,
    ephemeralPrivateKey: ephemeral.privateKey,
    peerIdentityPublicKeyRaw: bob.identityPublicRaw,
    peerSignedPreKeyPublicRaw: bob.signedPreKeyPublicRaw,
    peerSignedPreKeySignature: bob.signedPreKeySignature,
    peerSigningPublicKeyRaw: bob.signingPublicRaw,
    peerPqPreKeyPublic: bob.pqPreKey.publicKey,
    peerPqPreKeySignature: bob.pqPreKeySignature,
    peerOneTimePreKeyPublicRaw: await exportRawPublic(oneTime.publicKey),
    contextInfo: CONTEXT,
  });

  const recipientParams = {
    identityPrivateKey: bob.identity.privateKey,
    identityPublicKeyRaw: bob.identityPublicRaw,
    signedPreKeyPrivateKey: bob.signedPreKey.privateKey,
    peerIdentityPublicKeyRaw: alice.identityPublicRaw,
    peerEphemeralPublicKeyRaw: await exportRawPublic(ephemeral.publicKey),
    pqPreKeySecretKey: bob.pqPreKey.secretKey,
    pqCipherText,
    contextInfo: CONTEXT,
  };
  const withOneTime = await deriveSecretAsRecipient({ ...recipientParams, oneTimePreKeyPrivateKey: oneTime.privateKey });
  const withoutOneTime = await deriveSecretAsRecipient(recipientParams);

  assert.deepStrictEqual(withOneTime, aliceSecret);
  assert.notDeepStrictEqual(withoutOneTime, aliceSecret, "dropping the one-time prekey must change the secret");
});

test("encrypt() rejects before a send chain exists and once the send counter is exhausted", async () => {
  await assert.rejects(() => new DoubleRatchetSession().encrypt(bytes("x")), /not ready to send/);

  const { aliceSession } = await handshake(await createParty(), await createParty());
  aliceSession.sendCounter = 0xffffffff + 1;
  await assert.rejects(() => aliceSession.encrypt(bytes("x")), /Send counter exhausted/);
});

test("encrypt() refuses to emit a header from corrupted session state", async () => {
  const alice = await createParty();
  const bob = await createParty();
  const corruptions = [
    [(s) => (s.localRatchetPublic = new Uint8Array(31)), /dh length/],
    [(s) => (s.localPqRatchet = { publicKey: new Uint8Array(1) }), /pqEk length/],
    [(s) => (s.pqCtToSend = new Uint8Array(1)), /pqCt length/],
    [(s) => (s.previousSendCounter = -1), /header field: pn/],
    [(s) => (s.sendCounter = 0.5), /header field: n/],
  ];
  for (const [corrupt, expected] of corruptions) {
    const { aliceSession } = await handshake(alice, bob);
    corrupt(aliceSession);
    await assert.rejects(() => aliceSession.encrypt(bytes("x")), expected);
  }
});

test("decrypt() rejects frames that are not a Uint8Array or are too short to parse", async () => {
  const { aliceSession, bobSession } = await handshake(await createParty(), await createParty());
  const frame = await aliceSession.encrypt(new Uint8Array(0));

  await assert.rejects(() => bobSession.decrypt(uint8ToBase64(frame)), /expected Uint8Array/);
  await assert.rejects(() => bobSession.decrypt(frame.subarray(0, frame.length - 1)), /too short/);
  assert.deepStrictEqual(await bobSession.decrypt(frame), new Uint8Array(0)); // the session is unharmed
});

test("an undecryptable header is rejected after trying each cached header key, leaving the cache intact", async () => {
  const { aliceSession, bobSession } = await handshake(await createParty(), await createParty());
  await aliceSession.encrypt(bytes("m0"));
  await aliceSession.encrypt(bytes("m1"));
  await bobSession.decrypt(await aliceSession.encrypt(bytes("m2")));
  assert.equal(bobSession.skippedKeys.size, 2); // two entries sharing one header key

  const garbage = crypto.getRandomValues(new Uint8Array(4096));
  await assert.rejects(() => bobSession.decrypt(garbage), /Unable to decrypt message header/);
  assert.equal(bobSession.skippedKeys.size, 2);
});

test("a header with an unknown version byte is rejected even under the correct header key", async () => {
  const { aliceSession, bobSession } = await handshake(await createParty(), await createParty());
  const genuine = await aliceSession.encrypt(bytes("hi"));
  const headerLength = genuine.length - bytes("hi").length - 12 - 16 - 12 - 16; // minus body, both IVs, both tags

  const headerPlain = new Uint8Array(headerLength);
  headerPlain[0] = 2; // only version 1 exists
  const key = await crypto.subtle.importKey("raw", aliceSession.headerKeySend, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const headerCiphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, headerPlain));

  const forged = genuine.slice();
  forged.set(iv, 0);
  forged.set(headerCiphertext, 12);
  await assert.rejects(() => bobSession.decrypt(forged), /Unable to decrypt message header/);
  assert.equal(text(await bobSession.decrypt(genuine)), "hi");
});

// --- WR-01: a replayed frame from a retired chain must not fall through to the current chain ---
test("a consumed message from a retired chain is rejected before any work on the current chain", async () => {
  const { aliceSession, bobSession } = await handshake(await createParty(), await createParty());

  // Chain A: Bob decrypts m5 first (m0..m4 cached), then m4 (consumed). m0..m3 stay cached, so
  // chain A's header key stays in the trial list.
  const frames = [];
  for (let i = 0; i < 6; i++) frames.push(await aliceSession.encrypt(bytes(`m${i}`)));
  assert.equal(text(await bobSession.decrypt(frames[5])), "m5");
  assert.equal(text(await bobSession.decrypt(frames[4])), "m4");

  // One ratchet turn each way puts Bob on a new receive chain at counter 1.
  assert.equal(text(await aliceSession.decrypt(await bobSession.encrypt(bytes("b0")))), "b0");
  assert.equal(text(await bobSession.decrypt(await aliceSession.encrypt(bytes("n0")))), "n0");

  let skipCalls = 0;
  const originalSkip = bobSession._skipReceiveKeys.bind(bobSession);
  bobSession._skipReceiveKeys = async (until) => {
    skipCalls += 1;
    return originalSkip(until);
  };
  const receiveCounter = bobSession.receiveCounter;
  const cacheSize = bobSession.skippedKeys.size;

  // Replaying m4 (counter 4 on chain A) used to be processed against Bob's current chain.
  await assert.rejects(() => bobSession.decrypt(frames[4]), /Message key already used or unavailable/);
  assert.equal(skipCalls, 0, "no keys are derived on the current chain");
  assert.equal(bobSession.receiveCounter, receiveCounter);
  assert.equal(bobSession.skippedKeys.size, cacheSize);

  // The keys that are still cached for chain A keep working.
  assert.equal(text(await bobSession.decrypt(frames[0])), "m0");
});

// --- WR-02: bound the trial decryptions an unauthenticated frame can cause ---
test("the skipped-key cache keeps keys for at most maxSkippedGenerations ratchet generations", async () => {
  const { aliceSession, bobSession } = await handshake(await createParty(), await createParty());
  bobSession.maxSkippedGenerations = 2;

  // Three generations, each leaving one skipped key behind in Bob's cache.
  const late = [];
  for (let generation = 0; generation < 3; generation++) {
    late.push(await aliceSession.encrypt(bytes(`late${generation}`)));
    assert.equal(text(await bobSession.decrypt(await aliceSession.encrypt(bytes(`now${generation}`)))), `now${generation}`);
    assert.equal(text(await aliceSession.decrypt(await bobSession.encrypt(bytes(`reply${generation}`)))), `reply${generation}`);
  }

  const generations = new Set([...bobSession.skippedKeys.keys()].map((key) => key.slice(0, key.lastIndexOf(":"))));
  assert.equal(generations.size, 2, "only the two newest generations are kept");

  // The oldest generation's header key is gone, so its late frame can't even be opened.
  await assert.rejects(() => bobSession.decrypt(late[0]), /Unable to decrypt message header/);
  assert.equal(text(await bobSession.decrypt(late[1])), "late1");
  assert.equal(text(await bobSession.decrypt(late[2])), "late2");
});

test("the constructor rejects a maxSkippedGenerations that isn't a positive integer", () => {
  for (const value of [0, -1, 1.5, "5", null]) {
    assert.throws(() => new DoubleRatchetSession({ maxSkippedGenerations: value }), /maxSkippedGenerations/);
  }
  assert.equal(new DoubleRatchetSession().maxSkippedGenerations, 5);
});
