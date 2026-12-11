// Every deterministic key-derivation step of the protocol, kept in one module with no dependency
// on ML-KEM or on key generation. That lets test/kdf-vectors.test.js check each step against
// known-answer vectors computed by an independent implementation (test/vectors/generate.py, using
// Python's hashlib/hmac) -- so a KDF or label change that stays self-consistent between two
// sessions of this library, which round-trip tests can't catch, still shows up as a mismatch.
//
// Not part of the public API: package.json's "exports" only exposes src/index.js.
import { hmac, hkdf, sha256, bytes, concatBytes } from "./primitives.js";

export const IDENTITY_KEY_LENGTH = 32; // X25519 raw public key

const HANDSHAKE_ROOT_INFO = bytes("webcrypto-ratchet-pqxdh-root-v2");
// The label still says "triple-ratchet" so existing sessions keep deriving the same keys; the
// construction is not Signal's Triple Ratchet (see DESIGN.md, deviation D1).
const ROOT_INFO = bytes("webcrypto-ratchet-triple-ratchet-root-v3");
const HEADER_KEY_BOOTSTRAP_INFO = bytes("webcrypto-ratchet-header-key-init-v2");
const MESSAGE_LABEL = bytes("message:");
const CHAIN_LABEL = bytes("chain:");
const EMPTY_SALT = new Uint8Array(0);

// The X3DH spec binds AD = Encode(IK_initiator) || Encode(IK_recipient) into the protocol so
// that a secret can only ever be interpreted as belonging to one ordered pair of identities --
// closing unknown-key-share attacks where a MITM convinces one party they're talking to someone
// else without breaking any DH. The identity keys already enter the DH outputs (dh1/dh2), but
// folding them into the KDF *by role* is what pins WHO is initiator and WHO is recipient. Both
// fields are fixed-length, so concatenation is unambiguous without length prefixes.
export async function handshakeRootSecret(dhOutputs, pqSharedSecret, contextInfo, initiatorIdentityPublic, recipientIdentityPublic) {
  if (initiatorIdentityPublic.length !== IDENTITY_KEY_LENGTH) throw new Error("Invalid initiator identity key length");
  if (recipientIdentityPublic.length !== IDENTITY_KEY_LENGTH) throw new Error("Invalid recipient identity key length");
  const salt = await sha256(bytes(`pqxdh-v2:${contextInfo}`));
  const info = concatBytes(HANDSHAKE_ROOT_INFO, initiatorIdentityPublic, recipientIdentityPublic);
  return hkdf(concatBytes(...dhOutputs, pqSharedSecret), salt, info, 32);
}

// Both parties independently derive the identical pair from the handshake secret they already
// both hold -- no extra round trip needed. Which value becomes "current" vs "next" on each side is
// asymmetric (see initAsInitiator/initAsRecipient) -- that asymmetry, not the shared derivation
// itself, is what makes the very first message in each direction decryptable.
export async function bootstrapHeaderKeys(sharedSecret) {
  const material = await hkdf(sharedSecret, EMPTY_SALT, HEADER_KEY_BOOTSTRAP_INFO, 64);
  return { sharedHka: material.slice(0, 32), sharedNhkb: material.slice(32, 64) };
}

export async function kdfRootHE(rootKey, dhOutput, pqSharedSecret) {
  const material = await hkdf(concatBytes(dhOutput, pqSharedSecret), rootKey, ROOT_INFO, 96);
  return { root: material.slice(0, 32), chain: material.slice(32, 64), nextHeaderKey: material.slice(64, 96) };
}

// Returns raw bytes; ratchet.js imports the message key as a non-extractable AES-GCM CryptoKey.
export async function kdfChainBytes(chainKey, counter) {
  const counterBytes = bytes(String(counter));
  const messageKeyBytes = await hmac(chainKey, concatBytes(MESSAGE_LABEL, counterBytes));
  const nextChain = await hmac(chainKey, concatBytes(CHAIN_LABEL, counterBytes));
  return { messageKeyBytes, nextChain };
}
