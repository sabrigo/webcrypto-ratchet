#!/usr/bin/env python3
"""Generates test/vectors/kdf-vectors.json with an implementation independent of the library.

Every key-derivation step in src/kdf.js is recomputed here with Python's hashlib and hmac
(RFC 5869 HKDF written out by hand), from fixed inputs. test/kdf-vectors.test.js then checks
the JavaScript/WebCrypto implementation against these outputs.

The inputs are arbitrary fixed byte patterns, not real X25519 or ML-KEM outputs: the KDF steps
treat them as opaque bytes, so any 32-byte value exercises the same code path.

Run from the repository root:  python3 test/vectors/generate.py
"""
import hashlib
import hmac
import json
import os


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    # RFC 5869: an empty salt means HashLen zero bytes.
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def pattern(seed: int, length: int = 32) -> bytes:
    return bytes((seed + i) % 256 for i in range(length))


def handshake_root(dh_outputs, pq_ss, context_info, ik_initiator, ik_recipient):
    salt = hashlib.sha256(("pqxdh-v2:" + context_info).encode("utf-8")).digest()
    info = b"webcrypto-ratchet-pqxdh-root-v2" + ik_initiator + ik_recipient
    return hkdf(b"".join(dh_outputs) + pq_ss, salt, info, 32)


def bootstrap_header_keys(shared_secret):
    material = hkdf(shared_secret, b"", b"webcrypto-ratchet-header-key-init-v2", 64)
    return material[:32], material[32:]


def root_step(root_key, dh_output, pq_ss):
    material = hkdf(dh_output + pq_ss, root_key, b"webcrypto-ratchet-triple-ratchet-root-v3", 96)
    return material[:32], material[32:64], material[64:]


def chain_step(chain_key, counter):
    label = str(counter).encode("ascii")
    message_key = hmac.new(chain_key, b"message:" + label, hashlib.sha256).digest()
    next_chain = hmac.new(chain_key, b"chain:" + label, hashlib.sha256).digest()
    return message_key, next_chain


def main():
    ik_a, ik_b = pattern(0x10), pattern(0x20)
    dh1, dh2, dh3, dh4 = pattern(0x30), pattern(0x40), pattern(0x50), pattern(0x60)
    ss0 = pattern(0x70)

    handshake = []
    for name, dhs, ctx in [
        ("with one-time prekey", [dh1, dh2, dh3, dh4], "vector-context-1"),
        ("without one-time prekey", [dh1, dh2, dh3, b""], "vector-context-1"),
        ("non-ASCII context string", [dh1, dh2, dh3, dh4], "café-ü-中"),
    ]:
        sk = handshake_root(dhs, ss0, ctx, ik_a, ik_b)
        handshake.append({
            "name": name,
            "dhOutputs": [d.hex() for d in dhs],
            "pqSharedSecret": ss0.hex(),
            "contextInfo": ctx,
            "initiatorIdentityPublic": ik_a.hex(),
            "recipientIdentityPublic": ik_b.hex(),
            "secret": sk.hex(),
        })

    # Swapping the roles must change the secret; pin that output too.
    swapped = handshake_root([dh1, dh2, dh3, dh4], ss0, "vector-context-1", ik_b, ik_a)
    handshake.append({
        "name": "identity keys swapped by role",
        "dhOutputs": [d.hex() for d in [dh1, dh2, dh3, dh4]],
        "pqSharedSecret": ss0.hex(),
        "contextInfo": "vector-context-1",
        "initiatorIdentityPublic": ik_b.hex(),
        "recipientIdentityPublic": ik_a.hex(),
        "secret": swapped.hex(),
    })

    sk = bytes.fromhex(handshake[0]["secret"])
    hka, nhkb = bootstrap_header_keys(sk)

    root_key, dh_out, pq_ss = pattern(0x80), pattern(0x90), pattern(0xA0)
    root, chain, next_hk = root_step(root_key, dh_out, pq_ss)

    chain_key = pattern(0xB0)
    chain_steps = []
    for counter in [0, 1, 10, 4294967295]:
        mk, nck = chain_step(chain_key, counter)
        chain_steps.append({"chainKey": chain_key.hex(), "counter": counter, "messageKey": mk.hex(), "nextChain": nck.hex()})

    vectors = {
        "description": "Known-answer vectors for src/kdf.js, computed by test/vectors/generate.py (Python hashlib/hmac). Inputs are fixed byte patterns.",
        "handshakeRootSecret": handshake,
        "bootstrapHeaderKeys": [{"sharedSecret": sk.hex(), "sharedHka": hka.hex(), "sharedNhkb": nhkb.hex()}],
        "kdfRootHE": [{
            "rootKey": root_key.hex(), "dhOutput": dh_out.hex(), "pqSharedSecret": pq_ss.hex(),
            "root": root.hex(), "chain": chain.hex(), "nextHeaderKey": next_hk.hex(),
        }],
        "kdfChainBytes": chain_steps,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kdf-vectors.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
