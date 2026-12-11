#!/usr/bin/env python3
"""Independent second source for the Trojan test vectors.

Recomputes every byte expectation in vectors.json from first
principles with Python's standard library only - no Trojan code
involved:

- auth vectors (A-*): hashlib.sha224 over the password's UTF-8
  bytes.
- header vectors (H-*): hand-rolled header assembly
  (authHex + CRLF + CMD + SOCKS5 address + port BE + CRLF).
- udp vectors (U-*): hand-rolled UDP packet assembly
  (address + port BE + length BE + CRLF + payload).
- negative config vectors (N-01..N-04): the independent encoder
  must refuse the same inputs (empty password, unencodable
  domain, out-of-range port).
- negative decode vectors (N-05..N-08): an independent reference
  UDP decoder must reject the malformed packets.

Usage: python3 crosscheck.py [vectors.json]
Exits non-zero on the first disagreement; a disagreement freezes
the vector (checklist rule F.1) and must be reported, not edited
away.
"""

import hashlib
import ipaddress
import json
import sys

CMD = {"CONNECT": 0x01, "UDP_ASSOCIATE": 0x03}


def sha224_hex(password: str) -> str:
    return hashlib.sha224(password.encode("utf-8")).hexdigest()


def encode_addr(host: str) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv4Address):
            return b"\x01" + ip.packed
        return b"\x04" + ip.packed
    raw = host.encode("utf-8")
    if not 1 <= len(raw) <= 255:
        raise ValueError(f"domain length {len(raw)} out of range 1..255")
    for label in host.split("."):
        if not 1 <= len(label.encode("utf-8")) <= 63:
            raise ValueError(f"domain label {label!r} out of range 1..63")
    return b"\x03" + bytes([len(raw)]) + raw


def build_header(password: str, cmd: int, host: str, port: int) -> bytes:
    if password == "":
        raise ValueError("empty password")
    if not 0 <= port <= 65535:
        raise ValueError(f"port {port} out of range 0..65535")
    return (sha224_hex(password).encode("ascii") + b"\r\n"
            + bytes([cmd]) + encode_addr(host)
            + port.to_bytes(2, "big") + b"\r\n")


def build_udp_packet(host: str, port: int, payload: bytes) -> bytes:
    if not 0 <= port <= 65535:
        raise ValueError(f"port {port} out of range 0..65535")
    if len(payload) > 65535:
        raise ValueError("payload exceeds 2-byte length field")
    return (encode_addr(host) + port.to_bytes(2, "big")
            + len(payload).to_bytes(2, "big") + b"\r\n" + payload)


def decode_udp_packet(data: bytes) -> tuple:
    """Reference UDP packet decoder (spec section 2.2).

    Returns (host, port, payload). Raises ValueError on any
    malformed input; the packet must be consumed exactly - no
    trailing bytes are tolerated.
    """
    if not data:
        raise ValueError("empty packet")
    atyp = data[0]
    off = 1
    if atyp == 0x01:
        if len(data) < off + 4:
            raise ValueError("IPv4 address truncated")
        host = str(ipaddress.IPv4Address(data[off:off + 4]))
        off += 4
    elif atyp == 0x04:
        if len(data) < off + 16:
            raise ValueError("IPv6 address truncated")
        host = str(ipaddress.IPv6Address(data[off:off + 16]))
        off += 16
    elif atyp == 0x03:
        if len(data) < off + 1:
            raise ValueError("domain length truncated")
        n = data[off]
        off += 1
        if len(data) < off + n:
            raise ValueError("domain truncated")
        host = data[off:off + n].decode("utf-8")
        off += n
    else:
        raise ValueError(f"unknown ATYP 0x{atyp:02x}")
    if len(data) < off + 2 + 2 + 2:
        raise ValueError("port/length/CRLF truncated")
    port = int.from_bytes(data[off:off + 2], "big")
    off += 2
    length = int.from_bytes(data[off:off + 2], "big")
    off += 2
    if data[off:off + 2] != b"\r\n":
        raise ValueError("missing CRLF after length field")
    off += 2
    if len(data) - off < length:
        raise ValueError(
            f"length field {length} exceeds available payload {len(data) - off}")
    payload = data[off:off + length]
    off += length
    if off != len(data):
        raise ValueError(f"{len(data) - off} trailing bytes after payload")
    return host, port, payload


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "vectors.json"
    with open(path) as f:
        doc = json.load(f)
    vectors = doc["vectors"]
    checked = 0
    for v in vectors:
        vid, inp, exp = v["id"], v["inputs"], v["expected"]
        cat = v["category"]
        if v["priority"] == "P0" and len(v.get("sources", [])) < 2:
            print(f"MISMATCH {vid}: P0 vector has fewer than 2 sources")
            return 1
        if cat == "auth":
            pw = inp["password"]
            if bytes.fromhex(inp["passwordHex"]) != pw.encode("utf-8"):
                print(f"MISMATCH {vid}: passwordHex is not the UTF-8 bytes of password")
                return 1
            got = sha224_hex(pw)
            if got != exp["sha224Hex"]:
                print(f"MISMATCH {vid}: python-sha224={got} vectors.json={exp['sha224Hex']}")
                return 1
            print(f"OK {vid} (Python hashlib.sha224 agrees)")
            checked += 1
        elif cat == "header":
            got_auth = sha224_hex(inp["password"])
            got_hdr = build_header(inp["password"], CMD[inp["cmd"]],
                                   inp["host"], inp["port"])
            if got_auth != exp["authHex"]:
                print(f"MISMATCH {vid}: authHex python={got_auth} vectors.json={exp['authHex']}")
                return 1
            if got_hdr.hex() != exp["headerHex"] or len(got_hdr) != exp["totalLen"]:
                print(f"MISMATCH {vid}: header python={got_hdr.hex()} "
                      f"(len {len(got_hdr)}) vectors.json={exp['headerHex']} "
                      f"(len {exp['totalLen']})")
                return 1
            print(f"OK {vid} (Python header assembly agrees)")
            checked += 1
        elif cat == "udp":
            payload = bytes.fromhex(inp["payload"])
            if len(payload) != inp["payloadLen"]:
                print(f"MISMATCH {vid}: payload length {len(payload)} != inputs.payloadLen {inp['payloadLen']}")
                return 1
            got_pkt = build_udp_packet(inp["host"], inp["port"], payload)
            if got_pkt.hex() != exp["packetHex"]:
                print(f"MISMATCH {vid}: packet python={got_pkt.hex()} vectors.json={exp['packetHex']}")
                return 1
            if len(payload) != exp["lengthField"] or len(got_pkt) != exp["totalLen"]:
                print(f"MISMATCH {vid}: lengthField/totalLen disagree "
                      f"(python {len(payload)}/{len(got_pkt)}, "
                      f"vectors.json {exp['lengthField']}/{exp['totalLen']})")
                return 1
            print(f"OK {vid} (Python UDP packet assembly agrees)")
            checked += 1
        elif cat == "negative":
            if vid in ("N-01", "N-02", "N-03", "N-04"):
                try:
                    build_header(inp.get("password", "trojan-test-001"),
                                 CMD["CONNECT"], inp.get("host", "example.com"),
                                 inp["port"] if "port" in inp else 443)
                except ValueError as e:
                    print(f"OK {vid} (Python encoder refuses: {e})")
                    checked += 1
                    continue
                print(f"MISMATCH {vid}: Python encoder accepted an input the vector says is invalid")
                return 1
            elif vid in ("N-05", "N-06", "N-07", "N-08"):
                try:
                    decode_udp_packet(bytes.fromhex(inp["packetHex"]))
                except ValueError as e:
                    print(f"OK {vid} (Python reference decoder rejects: {e})")
                    checked += 1
                    continue
                print(f"MISMATCH {vid}: Python reference decoder accepted a malformed packet")
                return 1
            else:
                print(f"SKIP {vid}: unknown negative vector")
        else:
            print(f"SKIP {vid}: unknown category {cat}")
    print(f"crosscheck: {checked} Trojan vectors verified")
    return 0 if checked else 1


if __name__ == "__main__":
    sys.exit(main())
