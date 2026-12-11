// Hybrid Double Ratchet session with encrypted headers: per-message AES-256-GCM keys derived from a
// chain that rotates on every send/receive, a ratchet step whenever the peer's ratchet keys
// change, and the routing metadata itself (ratchet keys, counters) encrypted under a rotating
// header key -- so an observer of the wire frames sees only opaque ciphertext, never message
// cadence or ratchet timing, on top of the message content already being confidential. This
// follows Signal's own "Double Ratchet with header encryption" extension.
//
// The ratchet step itself runs TWO public-key ratchets and mixes both outputs into the root
// KDF: a classical X25519 DH ratchet, and an ML-KEM-768 KEM ratchet that advances in lockstep
// with it. NOTE: this is NOT Signal's "Triple Ratchet" construction --
// Signal runs the Double Ratchet and SPQR as independent ratchets and combines their output
// keys, where this mixes the KEM secret into the Double Ratchet's own root chain (see
// DESIGN.md, deviation D1). Where DH is symmetric (either side can compute the same value from their own private
// key and the peer's public key), a KEM is not -- only the keypair owner can decapsulate, so
// each ratchet step publishes a fresh ML-KEM public key (for the peer's NEXT step to encapsulate
// against) alongside a ciphertext (produced by encapsulating against the peer's most recently
// published key, for THEM to decapsulate). An adversary has to break both X25519 and ML-KEM to
// recover a step's chain key -- breaking either alone, now or with a future quantum computer,
// isn't enough -- that is the design intent; there is no security proof. (Signal's SPQR chunks
// its KEM payload across several messages via erasure coding and advances on its own schedule;
// none of that is reproduced here -- the KEM public key and ciphertext travel whole, inside the
// already-encrypted header of every frame.)
//
// Includes a bounded skipped-message-key cache (the MAX_SKIP-capped MKSKIPPED store) so a
// dropped or reordered message doesn't kill the session -- only decrypting a message whose key
// is genuinely gone (already used, or older than the cache retains) fails. The cache also stores
// each entry's header key, so a message skipped two or more ratchet generations ago can still be
// recovered when it finally arrives (Signal's TrySkippedMessageKeysHE does the same).
import { dh, bytes, concatBytes, uint8ToBase64, generateDhKeyPair, exportRawPublic } from "./primitives.js";
import { bootstrapHeaderKeys, kdfRootHE, kdfChainBytes } from "./kdf.js";
import { generatePqKeyPair, pqEncapsulate, pqDecapsulate } from "./pq.js";

const DEFAULT_MAX_SKIP = 1000;
// How many ratchet generations (distinct receive header keys) the skipped-key cache keeps keys
// for. Every frame that fails under the current and next header keys is trial-decrypted once per
// generation held, so this caps the work an unauthenticated frame can cause. libsignal likewise
// keeps at most five old receiving chains per session.
const DEFAULT_MAX_SKIPPED_GENERATIONS = 5;
const DEFAULT_AAD_PREFIX = "ratchet-msg";

// --- binary wire format (v1) ---
// Every field in the header is fixed-length (X25519 and ML-KEM-768 sizes are constants of the
// algorithms), so the header needs no length prefixes and the whole frame parses by offset:
//
//   frame := headerIv(12) || headerCiphertext(2329) || bodyIv(12) || bodyCiphertext(>=16)
//   header plaintext := version(1) || dh(32) || pqEk(1184) || pqCt(1088) || pn(4 BE) || n(4 BE)
//
// One frame is one Uint8Array -- send it as a binary WebSocket/fetch payload, or base64 the
// whole thing once for JSON transports. Constant header size also means ratchet-carrying frames
// are indistinguishable from ordinary ones even by length.
const HEADER_VERSION = 1;
const DH_PUBLIC_LENGTH = 32; // X25519 raw public key
const PQ_PUBLIC_LENGTH = 1184; // ML-KEM-768 encapsulation key
const PQ_CIPHERTEXT_LENGTH = 1088; // ML-KEM-768 ciphertext
const COUNTER_LENGTH = 4; // uint32 big-endian
const MAX_COUNTER = 0xffffffff;
const IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const HEADER_PLAINTEXT_LENGTH =
  1 + DH_PUBLIC_LENGTH + PQ_PUBLIC_LENGTH + PQ_CIPHERTEXT_LENGTH + COUNTER_LENGTH + COUNTER_LENGTH; // 2313
const HEADER_CIPHERTEXT_LENGTH = HEADER_PLAINTEXT_LENGTH + GCM_TAG_LENGTH; // 2329
const HEADER_CT_OFFSET = IV_LENGTH; // 12
const BODY_IV_OFFSET = HEADER_CT_OFFSET + HEADER_CIPHERTEXT_LENGTH; // 2341
const BODY_OFFSET = BODY_IV_OFFSET + IV_LENGTH; // 2353
const MIN_FRAME_LENGTH = BODY_OFFSET + GCM_TAG_LENGTH; // 2369 -- empty plaintext still has a GCM tag

async function kdfChain(chainKey, counter) {
  const { messageKeyBytes, nextChain } = await kdfChainBytes(chainKey, counter);
  const messageKey = await crypto.subtle.importKey("raw", messageKeyBytes, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return { messageKey, nextChain };
}

function encodeHeader(dhPublic, pqPublic, pqCipherText, pn, n) {
  if (dhPublic.length !== DH_PUBLIC_LENGTH) throw new Error("Invalid header field: dh length");
  if (pqPublic.length !== PQ_PUBLIC_LENGTH) throw new Error("Invalid header field: pqEk length");
  if (pqCipherText.length !== PQ_CIPHERTEXT_LENGTH) throw new Error("Invalid header field: pqCt length");
  if (!Number.isInteger(pn) || pn < 0 || pn > MAX_COUNTER) throw new Error("Invalid header field: pn");
  if (!Number.isInteger(n) || n < 0 || n > MAX_COUNTER) throw new Error("Invalid header field: n");
  const out = new Uint8Array(HEADER_PLAINTEXT_LENGTH);
  const view = new DataView(out.buffer);
  let offset = 0;
  out[offset] = HEADER_VERSION;
  offset += 1;
  out.set(dhPublic, offset);
  offset += DH_PUBLIC_LENGTH;
  out.set(pqPublic, offset);
  offset += PQ_PUBLIC_LENGTH;
  out.set(pqCipherText, offset);
  offset += PQ_CIPHERTEXT_LENGTH;
  view.setUint32(offset, pn);
  offset += COUNTER_LENGTH;
  view.setUint32(offset, n);
  return out;
}

// The header ciphertext is authenticated (GCM), so by the time this runs the bytes are known to
// come from a holder of the header key -- these checks guard format drift, not attackers.
function decodeHeader(plain) {
  // Unreachable today: decryptHeader always slices a fixed HEADER_CIPHERTEXT_LENGTH out of the frame.
  /* c8 ignore next */
  if (plain.length !== HEADER_PLAINTEXT_LENGTH) throw new Error("Invalid decrypted header: length");
  if (plain[0] !== HEADER_VERSION) throw new Error("Invalid decrypted header: version");
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  let offset = 1;
  const dh = plain.slice(offset, offset + DH_PUBLIC_LENGTH);
  offset += DH_PUBLIC_LENGTH;
  const pqEk = plain.slice(offset, offset + PQ_PUBLIC_LENGTH);
  offset += PQ_PUBLIC_LENGTH;
  const pqCt = plain.slice(offset, offset + PQ_CIPHERTEXT_LENGTH);
  offset += PQ_CIPHERTEXT_LENGTH;
  const pn = view.getUint32(offset);
  offset += COUNTER_LENGTH;
  const n = view.getUint32(offset);
  return { dh, pqEk, pqCt, pn, n };
}

async function encryptHeader(headerKeyBytes, headerPlain) {
  const headerKey = await crypto.subtle.importKey("raw", headerKeyBytes, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const headerIv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const headerCiphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: headerIv }, headerKey, headerPlain)
  );
  return { headerIv, headerCiphertext };
}

// Throws (via crypto.subtle.decrypt's GCM auth-tag check) if headerKeyBytes is the wrong key --
// callers rely on this to trial multiple candidate keys.
async function decryptHeader(headerKeyBytes, frame) {
  const headerKey = await crypto.subtle.importKey("raw", headerKeyBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: frame.subarray(0, IV_LENGTH) },
    headerKey,
    frame.subarray(HEADER_CT_OFFSET, BODY_IV_OFFSET)
  );
  return decodeHeader(new Uint8Array(plaintext));
}

// Binds the body to the exact header bytes on the wire (IV + ciphertext) plus the counter and a
// caller-chosen domain-separation prefix.
function messageAdditionalData(prefix, counter, frame) {
  return concatBytes(bytes(`${prefix}:${counter}:`), frame.subarray(0, BODY_IV_OFFSET));
}

function validateFrame(frame) {
  if (!(frame instanceof Uint8Array)) throw new Error("Invalid ratchet frame: expected Uint8Array");
  if (frame.length < MIN_FRAME_LENGTH) throw new Error("Invalid ratchet frame: too short");
}

export class DoubleRatchetSession {
  /**
   * @param {object} [options]
   * @param {number} [options.maxSkip] - cap on how many message keys can be skipped/cached at
   *   once, both per-jump and in total (default 1000, matching Signal's own reference value).
   *   Guards against a malicious/corrupt counter forcing unbounded memory growth.
   * @param {number} [options.maxSkippedGenerations] - cap on how many ratchet generations the
   *   skipped-key cache keeps keys for (default 5). When a new generation would exceed it, every
   *   cached key from the oldest generation is dropped. Bounds the trial decryptions an
   *   unauthenticated frame can cause.
   * @param {string} [options.associatedDataPrefix] - domain-separation string mixed into the
   *   AES-GCM additional authenticated data alongside the counter and the header ciphertext.
   */
  constructor({
    maxSkip = DEFAULT_MAX_SKIP,
    maxSkippedGenerations = DEFAULT_MAX_SKIPPED_GENERATIONS,
    associatedDataPrefix = DEFAULT_AAD_PREFIX,
  } = {}) {
    if (!Number.isInteger(maxSkippedGenerations) || maxSkippedGenerations < 1) {
      throw new Error("maxSkippedGenerations must be a positive integer");
    }
    this.maxSkip = maxSkip;
    this.maxSkippedGenerations = maxSkippedGenerations;
    this.associatedDataPrefix = associatedDataPrefix;
    this.rootKey = null;
    this.localRatchet = null;
    this.localRatchetPublic = null;
    this.remoteRatchetPublic = null;
    // ML-KEM-768 ratchet, advancing in lockstep with the X25519 ratchet above (see file header).
    this.localPqRatchet = null;
    this.remotePqRatchetPublic = null;
    this.pqCtToSend = null;
    this.sendChainKey = null;
    this.receiveChainKey = null;
    this.sendCounter = 0;
    this.receiveCounter = 0;
    this.previousSendCounter = 0;
    this.headerKeySend = null;
    this.headerKeyReceive = null;
    this.nextHeaderKeySend = null;
    this.nextHeaderKeyReceive = null;
    // `${headerKeyIdBase64}:${counter}` -> { headerKey, messageKey } -- storing the header key
    // inline per entry (rather than a separate id->key table) since maxSkip already bounds the
    // total count, so there's no real table to dedupe.
    this.skippedKeys = new Map();
    this._queue = Promise.resolve();
  }

  // encrypt() and decrypt() both read state, await, then write it back. Overlapping calls would
  // derive two message keys from one chain key, and a failed decrypt's rollback would undo a
  // send that ran in between -- so every call waits for the previous one to settle.
  _serialize(operation) {
    const result = this._queue.then(operation);
    this._queue = result.catch(() => {});
    return result;
  }

  get canSend() {
    return !!this.sendChainKey;
  }

  /**
   * Call after completing PQXDH as the handshake initiator.
   * @param {Uint8Array} sharedSecret - the PQXDH output
   * @param {Uint8Array} remoteRatchetPublic - peer's initial X25519 ratchet public key (their signed prekey)
   * @param {Uint8Array} remotePqRatchetPublic - peer's initial ML-KEM-768 ratchet public key (their PQ prekey)
   */
  async initAsInitiator(sharedSecret, remoteRatchetPublic, remotePqRatchetPublic) {
    const { sharedHka, sharedNhkb } = await bootstrapHeaderKeys(sharedSecret);
    this.rootKey = sharedSecret;
    this.remoteRatchetPublic = remoteRatchetPublic;
    this.remotePqRatchetPublic = remotePqRatchetPublic;
    this.localRatchet = await generateDhKeyPair();
    this.localRatchetPublic = await exportRawPublic(this.localRatchet.publicKey);
    this.localPqRatchet = generatePqKeyPair();
    const { cipherText: pqCt, sharedSecret: pqSharedSecret } = pqEncapsulate(this.remotePqRatchetPublic);
    this.pqCtToSend = pqCt;
    const next = await kdfRootHE(
      this.rootKey,
      await dh(this.localRatchet.privateKey, this.remoteRatchetPublic),
      pqSharedSecret
    );
    this.rootKey = next.root;
    this.sendChainKey = next.chain;
    this.nextHeaderKeySend = next.nextHeaderKey;
    // Only the initiator has a usable "current" key on either side at t=0 -- Bob's first reply
    // will only decrypt under nextHeaderKeyReceive, never a "current" headerKeyReceive, because
    // he hasn't ratcheted anything of his own yet either.
    this.headerKeySend = sharedHka;
    this.headerKeyReceive = null;
    this.nextHeaderKeyReceive = sharedNhkb;
  }

  /**
   * Call after completing PQXDH as the handshake recipient.
   * @param {Uint8Array} sharedSecret - the PQXDH output
   * @param {object} params
   * @param {CryptoKeyPair} params.initialRatchetKeyPair - our already-published keypair (e.g. the
   *   signed prekey) that the initiator used as our stand-in X25519 ratchet key for their first message
   * @param {Uint8Array} params.initialRatchetPublic - raw public key matching initialRatchetKeyPair
   * @param {{publicKey: Uint8Array, secretKey: Uint8Array}} params.initialPqRatchetKeyPair - our
   *   already-published PQ prekey (from generatePqPreKeyPair) that the initiator encapsulated against
   * @param {Uint8Array|null} [params.remoteRatchetPublic] - initiator's X25519 ratchet public key, if
   *   already known from their handshake message; omit to defer until the first decrypt()
   * @param {Uint8Array|null} [params.remotePqRatchetPublic] - initiator's ML-KEM-768 ratchet public
   *   key, required whenever remoteRatchetPublic is given
   * @param {Uint8Array|null} [params.remotePqCipherText] - the ML-KEM ciphertext the initiator sent
   *   (encapsulated against initialPqRatchetKeyPair.publicKey), required whenever remoteRatchetPublic is given
   */
  async initAsRecipient(
    sharedSecret,
    {
      initialRatchetKeyPair,
      initialRatchetPublic,
      initialPqRatchetKeyPair,
      remoteRatchetPublic = null,
      remotePqRatchetPublic = null,
      remotePqCipherText = null,
    }
  ) {
    const { sharedHka, sharedNhkb } = await bootstrapHeaderKeys(sharedSecret);
    this.rootKey = sharedSecret;
    this.localRatchet = initialRatchetKeyPair;
    this.localRatchetPublic = initialRatchetPublic;
    this.localPqRatchet = initialPqRatchetKeyPair;
    this.headerKeySend = null;
    this.nextHeaderKeySend = sharedNhkb;
    this.headerKeyReceive = null;
    this.nextHeaderKeyReceive = sharedHka;
    if (!remoteRatchetPublic) return;
    // The initiator's ratchet keys are already known (BurnerRoom's signal-init includes them up
    // front), which is equivalent to a ratchet step having already conceptually fired -- so this
    // reuses the exact same advance the ratchet takes on every later step.
    await this._advance(remoteRatchetPublic, remotePqRatchetPublic, remotePqCipherText);
  }

  // Shared by decrypt()'s ratchet-detected branch and the eager branch of initAsRecipient above:
  // rotate the receive chain using the CURRENT local ratchet keys against the new remote keys,
  // promote the previously-established "next" header keys to "current" on both sides, then
  // generate fresh local ratchet keypairs and rotate the send chain. next* is always populated by
  // construction (from the bootstrap, or from a prior kdfRootHE call), so the promotion never
  // needs a null-guard -- matching Signal's own unconditional HKs=NHKs / HKr=NHKr swap.
  //
  // Runs the X25519 DH ratchet and the ML-KEM ratchet side by side, one step each, and mixes both
  // outputs into every kdfRootHE call. The KEM half is asymmetric where DH is symmetric: the
  // receive-side step decapsulates newIncomingPqCipherText (which the peer produced by
  // encapsulating against OUR current -- about to be retired -- localPqRatchet public key), while
  // the send-side step encapsulates against newRemotePqPublic (the fresh key the peer just
  // published) to produce the ciphertext THEY'll need to decapsulate next time we hear from them.
  async _advance(newRemotePublic, newRemotePqPublic, newIncomingPqCipherText) {
    this.previousSendCounter = this.sendCounter;
    this.sendCounter = 0;
    this.receiveCounter = 0;
    this.remoteRatchetPublic = newRemotePublic;
    this.remotePqRatchetPublic = newRemotePqPublic;

    this.headerKeyReceive = this.nextHeaderKeyReceive;
    const pqSharedSecretReceive = pqDecapsulate(newIncomingPqCipherText, this.localPqRatchet.secretKey);
    let next = await kdfRootHE(
      this.rootKey,
      await dh(this.localRatchet.privateKey, this.remoteRatchetPublic),
      pqSharedSecretReceive
    );
    this.rootKey = next.root;
    this.receiveChainKey = next.chain;
    this.nextHeaderKeyReceive = next.nextHeaderKey;

    this.localRatchet = await generateDhKeyPair();
    this.localRatchetPublic = await exportRawPublic(this.localRatchet.publicKey);
    this.localPqRatchet = generatePqKeyPair();
    const { cipherText: pqCtSend, sharedSecret: pqSharedSecretSend } = pqEncapsulate(this.remotePqRatchetPublic);
    this.pqCtToSend = pqCtSend;
    this.headerKeySend = this.nextHeaderKeySend;
    next = await kdfRootHE(
      this.rootKey,
      await dh(this.localRatchet.privateKey, this.remoteRatchetPublic),
      pqSharedSecretSend
    );
    this.rootKey = next.root;
    this.sendChainKey = next.chain;
    this.nextHeaderKeySend = next.nextHeaderKey;
  }

  // Derives and caches every not-yet-used message key on the CURRENT receive chain from
  // receiveCounter up to (but not including) untilCounter, tagged with the header key active for
  // that chain right now. Called both when skipping ahead within a chain, and to drain a chain's
  // remaining keys just before _advance() retires it.
  async _skipReceiveKeys(untilCounter) {
    if (!this.receiveChainKey) return;
    if (untilCounter - this.receiveCounter > this.maxSkip) {
      throw new Error("Too many skipped messages");
    }
    const headerKey = this.headerKeyReceive;
    const headerKeyId = uint8ToBase64(headerKey);
    while (this.receiveCounter < untilCounter) {
      const { messageKey, nextChain } = await kdfChain(this.receiveChainKey, this.receiveCounter);
      this._cacheSkippedKey(headerKeyId, headerKey, this.receiveCounter, messageKey);
      this.receiveChainKey = nextChain;
      this.receiveCounter += 1;
    }
    this._pruneSkippedGenerations();
  }

  // Keys of one generation are cached together (only while that chain is the current receive
  // chain), so the Map's insertion order is also generation age: the first ids seen are the oldest.
  _pruneSkippedGenerations() {
    const generations = new Set();
    for (const key of this.skippedKeys.keys()) generations.add(key.slice(0, key.lastIndexOf(":")));
    if (generations.size <= this.maxSkippedGenerations) return;
    const dropped = new Set([...generations].slice(0, generations.size - this.maxSkippedGenerations));
    for (const key of [...this.skippedKeys.keys()]) {
      if (dropped.has(key.slice(0, key.lastIndexOf(":")))) this.skippedKeys.delete(key);
    }
  }

  _cacheSkippedKey(headerKeyId, headerKey, counter, messageKey) {
    this.skippedKeys.set(`${headerKeyId}:${counter}`, { headerKey, messageKey });
    while (this.skippedKeys.size > this.maxSkip) {
      this.skippedKeys.delete(this.skippedKeys.keys().next().value);
    }
  }

  _takeSkippedKey(headerKeyId, counter) {
    const key = `${headerKeyId}:${counter}`;
    const entry = this.skippedKeys.get(key);
    if (entry) this.skippedKeys.delete(key);
    return entry || null;
  }

  /**
   * Encrypts plaintext bytes into a single binary frame ready to send (see the wire-format
   * comment above): headerIv(12) || headerCiphertext(2329) || bodyIv(12) || bodyCiphertext.
   * Send it as a binary payload, or base64 the whole Uint8Array once for JSON transports.
   */
  encrypt(plaintextBytes) {
    return this._serialize(() => this._encrypt(plaintextBytes));
  }

  async _encrypt(plaintextBytes) {
    if (!this.sendChainKey) throw new Error("Ratchet session not ready to send");
    if (this.sendCounter > MAX_COUNTER) throw new Error("Send counter exhausted");
    const counter = this.sendCounter++;
    const { messageKey, nextChain } = await kdfChain(this.sendChainKey, counter);
    this.sendChainKey = nextChain;

    const headerPlain = encodeHeader(
      this.localRatchetPublic,
      this.localPqRatchet.publicKey,
      this.pqCtToSend,
      this.previousSendCounter,
      counter
    );
    const { headerIv, headerCiphertext } = await encryptHeader(this.headerKeySend, headerPlain);

    const bodyIv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const headerSection = concatBytes(headerIv, headerCiphertext);
    const additionalData = concatBytes(bytes(`${this.associatedDataPrefix}:${counter}:`), headerSection);
    const bodyCiphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: bodyIv, additionalData }, messageKey, plaintextBytes)
    );

    return concatBytes(headerSection, bodyIv, bodyCiphertext);
  }

  /**
   * Decrypts a frame produced by encrypt(). Tries the header ciphertext against the current
   * receive header key, then the "next" one (a ratchet just happened), then every header key
   * still referenced by an unconsumed skipped-key cache entry (a message skipped two or more
   * ratchet generations ago, arriving very late) -- matching Signal's TrySkippedMessageKeysHE.
   * Whichever succeeds reveals {dh, pn, n}, and the same in-order/out-of-order/ratchet decision
   * logic as before runs from there, just fed the now-decrypted header instead of what used to
   * be plaintext wire fields.
   */
  decrypt(frame) {
    return this._serialize(() => this._decrypt(frame));
  }

  async _decrypt(frame) {
    validateFrame(frame);

    let header = null;
    let matchedHeaderKey = null;
    let viaNext = false;
    let viaSkippedHeaderKey = false;

    if (this.headerKeyReceive) {
      try {
        header = await decryptHeader(this.headerKeyReceive, frame);
        matchedHeaderKey = this.headerKeyReceive;
      } catch {}
    }
    if (!header && this.nextHeaderKeyReceive) {
      try {
        header = await decryptHeader(this.nextHeaderKeyReceive, frame);
        matchedHeaderKey = this.nextHeaderKeyReceive;
        viaNext = true;
      } catch {}
    }
    if (!header) {
      const tried = new Set();
      for (const entry of this.skippedKeys.values()) {
        const id = uint8ToBase64(entry.headerKey);
        if (tried.has(id)) continue;
        tried.add(id);
        try {
          header = await decryptHeader(entry.headerKey, frame);
          matchedHeaderKey = entry.headerKey;
          viaSkippedHeaderKey = true;
          break;
        } catch {}
      }
    }
    if (!header) throw new Error("Unable to decrypt message header");

    // From here on the session state mutates (skipped-key consumption, chain advances, ratchet
    // steps) BEFORE the body's AES-GCM tag has been checked -- but a valid header only proves
    // knowledge of a header key, not that the body is authentic. An attacker who replays a
    // legitimate frame with a tampered body must not be able to burn the real message's key or
    // desync the ratchet. So: snapshot every piece of mutable state now, and roll all of it back
    // if anything past this point throws -- the Double Ratchet spec's "state is only updated if
    // decryption succeeds" requirement (DECRYPT's try/catch in the reference pseudocode). All
    // state transitions are reassignments (byte arrays and cache entries are never mutated in
    // place), so shallow captures -- including the shallow Map copy -- fully restore.
    const snapshot = this._captureState();
    try {
      // Whichever key matched, the specific counter may already sit in the skip cache -- this is
      // NOT the same question as "did the chain rotate": in an unrotated chain, the current header
      // key trivially matches every counter (past, present, or future), so a same-chain skipped
      // message must still be checked here rather than assumed "new" just because the current key
      // (not a stale one) is what happened to decrypt its header.
      const matchedHeaderKeyId = uint8ToBase64(matchedHeaderKey);
      const cached = this._takeSkippedKey(matchedHeaderKeyId, header.n);
      if (cached) return await this._decryptWith(frame, cached.messageKey, header.n);
      // A header that only an old generation's key opens belongs to that retired chain. If its
      // message key isn't cached, it was already used or evicted -- it must not fall through to
      // the current receive chain, where an old counter could force up to maxSkip derivations.
      if (viaSkippedHeaderKey) throw new Error("Message key already used or unavailable");

      if (viaNext) {
        await this._skipReceiveKeys(header.pn); // no-op when there's no receive chain yet
        await this._advance(header.dh, header.pqEk, header.pqCt);
      } else if (header.n < this.receiveCounter) {
        throw new Error("Message key already used or unavailable");
      }

      if (header.n > this.receiveCounter) await this._skipReceiveKeys(header.n);

      const { messageKey, nextChain } = await kdfChain(this.receiveChainKey, this.receiveCounter);
      this.receiveChainKey = nextChain;
      this.receiveCounter += 1;
      return await this._decryptWith(frame, messageKey, header.n);
    } catch (error) {
      this._restoreState(snapshot);
      throw error;
    }
  }

  _captureState() {
    return {
      rootKey: this.rootKey,
      localRatchet: this.localRatchet,
      localRatchetPublic: this.localRatchetPublic,
      remoteRatchetPublic: this.remoteRatchetPublic,
      localPqRatchet: this.localPqRatchet,
      remotePqRatchetPublic: this.remotePqRatchetPublic,
      pqCtToSend: this.pqCtToSend,
      sendChainKey: this.sendChainKey,
      receiveChainKey: this.receiveChainKey,
      sendCounter: this.sendCounter,
      receiveCounter: this.receiveCounter,
      previousSendCounter: this.previousSendCounter,
      headerKeySend: this.headerKeySend,
      headerKeyReceive: this.headerKeyReceive,
      nextHeaderKeySend: this.nextHeaderKeySend,
      nextHeaderKeyReceive: this.nextHeaderKeyReceive,
      skippedKeys: new Map(this.skippedKeys),
    };
  }

  _restoreState(snapshot) {
    Object.assign(this, snapshot);
  }

  async _decryptWith(frame, messageKey, counter) {
    const additionalData = messageAdditionalData(this.associatedDataPrefix, counter, frame);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: frame.subarray(BODY_IV_OFFSET, BODY_OFFSET), additionalData },
      messageKey,
      frame.subarray(BODY_OFFSET)
    );
    return new Uint8Array(plaintext);
  }
}
