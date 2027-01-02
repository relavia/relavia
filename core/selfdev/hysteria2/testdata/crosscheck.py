#!/usr/bin/env python3
"""Independent second source for the Hysteria2 vector set.

Recomputes every deterministic expectation in vectors.json
from the protocol page text, using only the Python standard
library (hashlib.blake2b for Salamander), and fails on any
mismatch. It shares no code with the Go generator or the
engine: an encoding mistake has to be made three times, in
three codebases, to survive.

Usage: python3 crosscheck.py [vectors.json]
Exit code 0 = every vector recomputed equal.
"""
import hashlib
import json
import sys


def varint(v: int) -> bytes:
    if v < 64:
        return bytes([v])
    if v < 16384:
        return bytes([0x40 | (v >> 8), v & 0xFF])
    if v < 1 << 30:
        b = bytearray(v.to_bytes(4, "big"))
        b[0] |= 0x80
        return bytes(b)
    b = bytearray(v.to_bytes(8, "big"))
    b[0] |= 0xC0
    return bytes(b)


def read_varint(data: bytes, off: int):
    first = data[off]
    n = 1 << (first >> 6)
    chunk = data[off:off + n]
    assert len(chunk) == n, "truncated varint"
    val = first & 0x3F
    for c in chunk[1:]:
        val = (val << 8) | c
    return val, off + n


def salamander(password: str, salt: bytes, payload: bytes) -> bytes:
    ks = hashlib.blake2b(password.encode() + salt, digest_size=32).digest()
    return salt + bytes(b ^ ks[i % 32] for i, b in enumerate(payload))


def tcp_request(addr: str, padding: bytes) -> bytes:
    return (varint(0x401) + varint(len(addr)) + addr.encode()
            + varint(len(padding)) + padding)


def udp_message(session: int, packet: int, frag_id: int, frag_count: int,
                addr: str, payload: bytes) -> bytes:
    head = (session.to_bytes(4, "big") + packet.to_bytes(2, "big")
            + bytes([frag_id, frag_count]))
    return head + varint(len(addr)) + addr.encode() + payload


def parse_udp(data: bytes):
    """Returns (fields, error) per the protocol page."""
    if len(data) < 8:
        return None, True
    session = int.from_bytes(data[0:4], "big")
    packet = int.from_bytes(data[4:6], "big")
    frag_id, frag_count = data[6], data[7]
    if frag_count == 0 or frag_id >= frag_count:
        return None, True
    try:
        alen, off = read_varint(data, 8)
    except AssertionError:
        return None, True
    if alen > len(data) - off:
        return None, True
    addr = data[off:off + alen].decode()
    return (session, packet, frag_id, frag_count, addr, data[off + alen:]), False


def parse_tcp_response(data: bytes):
    if len(data) < 1:
        return None, True
    status = data[0]
    try:
        mlen, off = read_varint(data, 1)
        msg = data[off:off + mlen]
        if len(msg) != mlen:
            return None, True
        plen, off2 = read_varint(data, off + mlen)
        if len(data) - off2 < plen:
            return None, True
    except (AssertionError, IndexError):
        return None, True
    return (status, msg.decode()), False


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "vectors.json"
    with open(path) as f:
        doc = json.load(f)
    fails = 0
    for v in doc["vectors"]:
        cat, inp, exp = v["category"], v["inputs"], v["expect"]
        try:
            if cat == "salamander":
                got = salamander(inp["password"], bytes.fromhex(inp["salt"]),
                                 bytes.fromhex(inp["payload"])).hex()
                ok = got == exp["wire"]
            elif cat == "varint":
                ok = varint(int(inp["value"])).hex() == exp["bytes"]
            elif cat == "tcprequest":
                addr = f'{inp["host"]}:{inp["port"]}'
                if ":" in inp["host"] and not inp["host"].startswith("["):
                    addr = f'[{inp["host"]}]:{inp["port"]}'
                got = tcp_request(addr, bytes.fromhex(inp["padding"])).hex()
                ok = got == exp["bytes"]
            elif cat == "tcpresponse":
                parsed, err = parse_tcp_response(bytes.fromhex(inp["wire"]))
                ok = (not err and parsed[0] == exp["status"]
                      and parsed[1] == exp["message"])
            elif cat == "tcpresponse-negative":
                _, err = parse_tcp_response(bytes.fromhex(inp["wire"]))
                ok = err == exp["error"]
            elif cat == "udpmessage":
                got = udp_message(int(inp["session"]), int(inp["packet"]),
                                  int(inp["fragID"]), int(inp["fragCount"]),
                                  inp["addr"],
                                  bytes.fromhex(inp["payload"])).hex()
                ok = got == exp["bytes"]
            elif cat == "udpmessage-negative":
                _, err = parse_udp(bytes.fromhex(inp["wire"]))
                ok = err == exp["error"]
            elif cat == "auth":
                ok = (exp["hysteria-cc-rx"] == "0" and exp["method"] == "POST"
                      and exp["path"] == "/auth" and exp["host"] == "hysteria"
                      and exp["padding-min"] >= 1
                      and exp["padding-max"] > exp["padding-min"])
            else:
                print(f'{v["id"]}: unknown category {cat}')
                ok = False
        except Exception as e:  # noqa: BLE001 - report and count
            print(f'{v["id"]}: exception {e}')
            ok = False
        if not ok:
            print(f'{v["id"]}: MISMATCH')
            fails += 1
    total = len(doc["vectors"])
    print(f"crosscheck: {total - fails}/{total} vectors recomputed equal")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
