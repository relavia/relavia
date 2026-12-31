#!/usr/bin/env python3
"""Independent cross-check of the frozen VLESS vectors.

A second implementation of the VLESS base-form byte layout,
written from the public protocol page and the S0-measured
facts (version byte 0; port before the address; 2-byte
big-endian UDP length counting the payload itself), in pure
Python standard library - VLESS base form has no protocol
cryptography, so no third-party packages are needed. It
shares no code with the Go vector generator or the engine.

Usage: python3 crosscheck.py vectors.json
Exits non-zero and prints every disagreement it finds.
"""
import json
import sys


def parse_uuid(s):
    h = s.replace("-", "")
    assert len(h) == 32, "uuid string must carry 32 hex digits"
    return bytes.fromhex(h)


def build_header(uuid_bytes, cmd, host, port):
    out = bytearray()
    out.append(0x00)  # version, S0 item 2: measured value is 0
    out += uuid_bytes
    out.append(0x00)  # addons length M=0 (base form)
    out.append(cmd)
    out += port.to_bytes(2, "big")  # port precedes the address
    # Address: use ipaddress semantics via manual classification.
    import ipaddress

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and isinstance(ip, ipaddress.IPv4Address):
        out.append(0x01)
        out += ip.packed
    elif ip is not None:
        out.append(0x03)
        out += ip.packed
    else:
        raw = host.encode()
        assert 1 <= len(raw) <= 255
        out.append(0x02)
        out.append(len(raw))
        out += raw
    return bytes(out)


def build_frame(payload):
    return len(payload).to_bytes(2, "big") + payload


def parse_response(stream):
    """Strict response-header parse per spec sections 2.2/3.2.

    Returns (payload_bytes,) on success; raises ValueError
    with a stage tag ('version' / 'truncated') on failure.
    """
    if len(stream) < 1:
        raise ValueError("truncated")
    if stream[0] != 0x00:
        raise ValueError("version")
    if len(stream) < 2:
        raise ValueError("truncated")
    n = stream[1]
    if len(stream) < 2 + n:
        raise ValueError("truncated")
    return stream[2 + n :]


def main():
    with open(sys.argv[1], "rb") as f:
        doc = json.load(f)
    vectors = doc["vectors"]
    checked = 0
    failures = []

    def expect(cond, msg):
        nonlocal checked
        checked += 1
        if not cond:
            failures.append(msg)

    for v in vectors:
        vid, cat = v["id"], v["category"]
        inp, exp = v["inputs"], v["expect"]
        if cat == "uuid":
            got = parse_uuid(inp["uuid"])
            expect(got.hex() == exp["bytes"], f"{vid}: uuid bytes mismatch")
        elif cat == "request":
            got = build_header(bytes.fromhex(inp["uuid"]), inp["cmd"], inp["host"], inp["port"])
            expect(got.hex() == exp["header"], f"{vid}: request header mismatch")
        elif cat == "udp-frame":
            got = build_frame(bytes.fromhex(inp["payload"]))
            expect(got.hex() == exp["frame"], f"{vid}: udp frame mismatch")
        elif cat == "response":
            got = parse_response(bytes.fromhex(inp["stream"]))
            expect(got.hex() == exp["payload"], f"{vid}: response payload mismatch")
        elif cat == "response-negative":
            try:
                parse_response(bytes.fromhex(inp["stream"]))
                failures.append(f"{vid}: negative vector parsed without error")
                checked += 1
            except ValueError as e:
                expect(str(e) == exp["stage"], f"{vid}: failure stage {e} != {exp['stage']}")
        else:
            failures.append(f"{vid}: unknown category {cat}")

    if failures:
        for f_ in failures:
            print("FAIL:", f_)
        print(f"crosscheck FAILED: {len(failures)} problem(s), {checked} expectations checked")
        return 1
    print(f"crosscheck OK: {len(vectors)} vectors, {checked} expectations recomputed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
