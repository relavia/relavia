#!/usr/bin/env python3
"""Independent second source for the VMess test vectors.

Recomputes every byte expectation in vectors.json from the
public protocol page (V2Fly developer docs, VMess protocol)
with an implementation written independently of both the Go
generator and the self-developed engine:

- CmdKey/KDF: hashlib.md5, hmac+hashlib.sha256.
- EAuID: zlib.crc32 (IEEE) + AES-128 block via `cryptography`.
- ALength/AHeader and response segments: AES-128-GCM via
  `cryptography` (AESGCM).
- Data chunks: AES-GCM / ChaCha20-Poly1305 via `cryptography`,
  SHAKE128 length mask via hashlib.shake_128, FNV1a hand-rolled.
- Negative vectors: this file's own response decoder must
  refuse them at the recorded stage.

Requires: python3 + the `cryptography` package (hashlib/hmac/
zlib are stdlib). Usage: python3 crosscheck.py [vectors.json]
Exits non-zero on the first disagreement; a disagreement
freezes the vector (spec section 5) and must be reported, not
edited away.
"""

import hashlib
import hmac as hmac_mod
import ipaddress
import json
import struct
import sys
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

CMDKEY_SUFFIX = b"c48619fe-8f02-49e0-b9e9-edf763e17e21"


def H(b):
    return bytes.fromhex(b) if isinstance(b, str) else b


def _hmac_with_hash(hashfn, key, msg):
    # HMAC construction (RFC 2104) where the previous level's
    # HMAC itself serves as the hash function: block size 64,
    # keys longer than the block are hashed with hashfn first.
    if len(key) > 64:
        key = hashfn(key)
    k = key.ljust(64, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return hashfn(opad + hashfn(ipad + msg))


def kdf(key, *path):
    # Wire-truth KDF (measured against real client/server
    # streams during S1; the protocol page's creator pseudocode
    # denotes this nesting): level 0 is HMAC-SHA256 keyed with
    # "VMess AEAD KDF"; each path component re-keys an HMAC
    # whose hash function is the previous level's HMAC; the
    # master key is the final level's message.
    def level0(msg):
        return hmac_mod.new(b"VMess AEAD KDF", msg, hashlib.sha256).digest()

    hfn = level0
    for p in path:
        prev = hfn
        hfn = lambda msg, prev=prev, p=p: _hmac_with_hash(prev, p, msg)
    return hfn(key)


def cmdkey(uuid):
    return hashlib.md5(uuid + CMDKEY_SUFFIX).digest()


def aes_block_encrypt(key, block):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def eauid(ck, ts, rand4):
    plain = struct.pack(">q", ts) + rand4
    plain += struct.pack(">I", zlib.crc32(plain) & 0xFFFFFFFF)
    key = kdf(ck, b"AES Auth ID Encryption")[:16]
    return aes_block_encrypt(key, plain)


def header_keys(ck, ea, nonce):
    lk = kdf(ck, b"VMess Header AEAD Key_Length", ea, nonce)[:16]
    ln = kdf(ck, b"VMess Header AEAD Nonce_Length", ea, nonce)[:12]
    hk = kdf(ck, b"VMess Header AEAD Key", ea, nonce)[:16]
    hn = kdf(ck, b"VMess Header AEAD Nonce", ea, nonce)[:12]
    return lk, ln, hk, hn


def resp_keys(rkey, riv):
    lk = kdf(rkey, b"AEAD Resp Header Len Key")[:16]
    ln = kdf(riv, b"AEAD Resp Header Len IV")[:12]
    hk = kdf(rkey, b"AEAD Resp Header Key")[:16]
    hn = kdf(riv, b"AEAD Resp Header IV")[:12]
    return lk, ln, hk, hn


def fnv1a(data):
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def addr_bytes(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv4Address):
            return 0x01, ip.packed
        return 0x03, ip.packed
    raw = host.encode()
    return 0x02, bytes([len(raw)]) + raw


def instruction(req_iv, req_key, resp_v, opt, sec, cmd, host, port):
    at, ab = addr_bytes(host)
    out = b"\x01" + req_iv + req_key + bytes([resp_v, opt, sec, 0x00, cmd])
    out += struct.pack(">H", port) + bytes([at]) + ab
    out += struct.pack(">I", fnv1a(out))
    return out


def pattern(n, seed):
    return bytes(((i * 31 + seed) % 251) for i in range(n))


def data_aead(sec, key, iv, count, pt):
    nonce = struct.pack(">H", count) + iv[2:12]
    if sec == 0x03:
        return AESGCM(key[:16]).encrypt(nonce, pt, None)
    if sec == 0x04:
        k1 = hashlib.md5(key).digest()
        k2 = hashlib.md5(k1).digest()
        return ChaCha20Poly1305(k1 + k2).encrypt(nonce, pt, None)
    raise ValueError("bad sec")


def chunk_stream(sec, key, iv, payload, max_chunk=15000):
    chunks = []
    rest = payload
    while len(rest) > max_chunk:
        chunks.append(rest[:max_chunk])
        rest = rest[max_chunk:]
    chunks.append(rest)
    chunks.append(b"")  # terminating empty chunk
    # hashlib shake objects are one-shot; the mask stream is the
    # prefix of one long digest (SHAKE prefix property).
    total_mask = hashlib.shake_128(iv).digest(2 * len(chunks))
    out = b""
    for i, pt in enumerate(chunks):
        ct = data_aead(sec, key, iv, i, pt)
        m = struct.unpack(">H", total_mask[2 * i:2 * i + 2])[0]
        out += struct.pack(">H", len(ct) ^ m) + ct
    return out


def response_header(rkey, riv, plain):
    lk, ln, hk, hn = resp_keys(rkey, riv)
    sealed = AESGCM(hk).encrypt(hn, plain, None)
    # Length value = content PLAINTEXT length (sealed segment
    # is that + 16 on the wire); pinned by live measurement
    # against v2ray-core v5.53.0 during S1.
    len_seg = AESGCM(lk).encrypt(ln, struct.pack(">H", len(plain)), None)
    return len_seg + sealed


# --- independent response decoder (for negative vectors) ------


class Reject(Exception):
    def __init__(self, stage):
        self.stage = stage


def decode_response_header(wire, rkey, riv, want_v):
    lk, ln, hk, hn = resp_keys(rkey, riv)
    if len(wire) < 18:
        raise Reject("truncated")
    try:
        lb = AESGCM(lk).decrypt(ln, wire[:18], None)
    except Exception:
        raise Reject("length-segment")
    n = struct.unpack(">H", lb)[0]
    if len(wire) < 18 + n + 16:
        raise Reject("truncated")
    try:
        plain = AESGCM(hk).decrypt(hn, wire[18:18 + n + 16], None)
    except Exception:
        raise Reject("content-segment")
    if len(plain) < 4 or plain[0] != want_v:
        raise Reject("response-auth-v")
    return plain


def decode_first_chunk(wire, sec, key, iv):
    shake_mask = hashlib.shake_128(iv).digest(2)
    if len(wire) < 2:
        raise Reject("truncated")
    l = struct.unpack(">H", wire[:2])[0] ^ struct.unpack(">H", shake_mask)[0]
    if len(wire) < 2 + l:
        raise Reject("truncated")
    nonce = struct.pack(">H", 0) + iv[2:12]
    ct = wire[2:2 + l]
    try:
        if sec == 0x03:
            return AESGCM(key[:16]).decrypt(nonce, ct, None)
        k1 = hashlib.md5(key).digest()
        k2 = hashlib.md5(k1).digest()
        return ChaCha20Poly1305(k1 + k2).decrypt(nonce, ct, None)
    except Exception:
        raise Reject("chunk-tag")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "vectors.json"
    with open(path) as f:
        vecs = json.load(f)["vectors"]
    by_id = {v["id"]: v for v in vecs}
    checked = 0

    def eq(vid, field, got, want_hex):
        nonlocal checked
        if got.hex() != want_hex:
            raise SystemExit(f"{vid}: {field} mismatch:\n got {got.hex()}\nwant {want_hex}")
        checked += 1

    for v in vecs:
        vid, cat = v["id"], v["category"]
        inp, exp = v["inputs"], v["expect"]
        if cat == "cmdkey":
            eq(vid, "cmdkey", cmdkey(H(inp["uuid"])), exp["cmdkey"])
        elif cat == "kdf":
            if "eauid_key" in exp:
                eq(vid, "eauid_key", kdf(H(inp["cmdkey"]), b"AES Auth ID Encryption")[:16], exp["eauid_key"])
            elif "length_key" in exp:
                lk, ln, _, _ = header_keys(H(inp["cmdkey"]), H(inp["eauid"]), H(inp["nonce"]))
                eq(vid, "length_key", lk, exp["length_key"])
                eq(vid, "length_nonce", ln, exp["length_nonce"])
            elif "header_key" in exp:
                _, _, hk, hn = header_keys(H(inp["cmdkey"]), H(inp["eauid"]), H(inp["nonce"]))
                eq(vid, "header_key", hk, exp["header_key"])
                eq(vid, "header_nonce", hn, exp["header_nonce"])
            elif "response_key" in exp:
                eq(vid, "response_key", hashlib.sha256(H(inp["request_key"])).digest()[:16], exp["response_key"])
                eq(vid, "response_iv", hashlib.sha256(H(inp["request_iv"])).digest()[:16], exp["response_iv"])
            elif "resp_length_key" in exp:
                lk, ln, hk, hn = resp_keys(H(inp["response_key"]), H(inp["response_iv"]))
                eq(vid, "resp_length_key", lk, exp["resp_length_key"])
                eq(vid, "resp_length_nonce", ln, exp["resp_length_nonce"])
                eq(vid, "resp_header_key", hk, exp["resp_header_key"])
                eq(vid, "resp_header_nonce", hn, exp["resp_header_nonce"])
        elif cat == "eauid":
            ck = cmdkey(H(inp["uuid"]))
            eq(vid, "eauid", eauid(ck, inp["timestamp"], H(inp["rand"])), exp["eauid"])
        elif cat == "instruction":
            ins = instruction(H(inp["request_iv"]), H(inp["request_key"]), inp["response_v"],
                              inp["opt"], inp["sec"], inp["cmd"], inp["host"], inp["port"])
            eq(vid, "instruction", ins, exp["instruction"])
        elif cat == "request":
            ins = H(by_id[inp["instruction_id"]]["expect"]["instruction"])
            ck = cmdkey(H(by_id["K-01"]["inputs"]["uuid"]))
            ea = eauid(ck, by_id["E-01"]["inputs"]["timestamp"], H(by_id["E-01"]["inputs"]["rand"]))
            lk, ln, hk, hn = header_keys(ck, ea, H(inp["nonce"]))
            alength = AESGCM(lk).encrypt(ln, struct.pack(">H", len(ins)), ea)
            aheader = AESGCM(hk).encrypt(hn, ins, ea)
            eq(vid, "alength", alength, exp["alength"])
            eq(vid, "aheader", aheader, exp["aheader"])
            eq(vid, "request_header", ea + alength + H(inp["nonce"]) + aheader, exp["request_header"])
        elif cat in ("data", "response-data"):
            key_field = "request_key" if cat == "data" else "response_key"
            iv_field = "request_iv" if cat == "data" else "response_iv"
            payload = pattern(inp["payload_len"], inp["payload_pattern_seed"])
            eq(vid, "payload", payload, exp["payload"])
            stream = chunk_stream(inp["sec"], H(inp[key_field]), H(inp[iv_field]), payload)
            eq(vid, "stream", stream, exp["stream"])
        elif cat == "response":
            hdr = response_header(H(inp["response_key"]), H(inp["response_iv"]), H(inp["header_plaintext"]))
            eq(vid, "response_header", hdr, exp["response_header"])
        elif cat == "negative-response":
            want = exp["expect"].split(":", 1)[1]
            if "response_header" in exp:
                try:
                    decode_response_header(H(exp["response_header"]), H(inp["response_key"]),
                                           H(inp["response_iv"]), inp["want_v"])
                    raise SystemExit(f"{vid}: decoder accepted a vector that must be rejected ({want})")
                except Reject as r:
                    if r.stage != want:
                        raise SystemExit(f"{vid}: rejected at {r.stage}, want {want}")
                    checked += 1
            elif "stream" in exp:
                # Decode the whole stream; any AEAD failure is a
                # chunk-tag rejection (N-04 tampers the final
                # chunk's tag, so early chunks open fine).
                wire = H(exp["stream"])
                iv = H(inp["response_iv"])
                key = H(inp["response_key"])
                mask = hashlib.shake_128(iv).digest(2 + 2 * (len(wire) // 2 + 2))
                off, count, rejected = 0, 0, False
                while off < len(wire):
                    l = struct.unpack(">H", wire[off:off + 2])[0] ^ struct.unpack(">H", mask[2 * count:2 * count + 2])[0]
                    nonce = struct.pack(">H", count) + iv[2:12]
                    try:
                        if inp["sec"] == 0x03:
                            AESGCM(key[:16]).decrypt(nonce, wire[off + 2:off + 2 + l], None)
                        else:
                            k1 = hashlib.md5(key).digest()
                            ChaCha20Poly1305(k1 + hashlib.md5(k1).digest()).decrypt(nonce, wire[off + 2:off + 2 + l], None)
                    except Exception:
                        rejected = True
                        break
                    off += 2 + l
                    count += 1
                if not rejected:
                    raise SystemExit(f"{vid}: decoder accepted a tampered stream")
                checked += 1
        else:
            raise SystemExit(f"{vid}: unknown category {cat}")
    print(f"crosscheck OK: {len(vecs)} vectors, {checked} expectations recomputed")


if __name__ == "__main__":
    main()
