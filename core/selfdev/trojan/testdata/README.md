# Trojan test vectors

`vectors.json` is the frozen vector set for the self-developed
Trojan engine, generated per
`docs/自研协议路线-02-trojan.md` §2.2 and §5. Every password
in it is a **TEST-ONLY** value.

## Regeneration (must be byte-identical)

```sh
cd genvectors && go run .        # rewrites ../vectors.json
git diff ../vectors.json         # must be empty
```

A non-empty diff means the generator or an expectation changed.
Vector files are **append-only**: a changed expectation gets a
new vector ID with a supersedes note, never an in-place edit
(checklist rule F.2).

`genvectors` carries its own minimal `go.mod` (stdlib only, Go
1.23+) so it runs standalone, independent of the `core` module's
toolchain requirement. It shares no assembly code with the
self-developed Trojan engine (spec §5 dual-source rule).

## Dual-source cross-checks (checklist rule F.1)

Every P0 expectation carries at least two independent sources,
recorded per vector in its `sources` field:

| Family | Source 1 | Source 2 |
| --- | --- | --- |
| Auth SHA224 (A-01..06) | Trojan spec §2.2 + generator | Python `hashlib.sha224` (`crosscheck.py`) |
| TCP headers (H-01..11) | Trojan spec §2.2 + generator | Python independent header assembly (`crosscheck.py`) |
| UDP packets (U-01..05) | Trojan spec §2.2 + generator | Python independent UDP packet assembly (`crosscheck.py`) |
| Negative config (N-01..04) | Trojan spec §2.3 (`KindInvalidConfig`) | Python independent encoder refuses the same inputs (`crosscheck.py`) |
| Negative UDP decode (N-05..08) | Trojan spec §4.4 | Python reference UDP decoder rejects the malformed packets (`crosscheck.py`) |

The third source on header/UDP vectors - live interop against
trojan-go v0.10.6 / sing-box v1.14.4 - is recorded as
`(rig, pending)`: it has **not** been run yet. It belongs to the
rig half of the main task; no vector in this set claims a live
interop pass.

Run the offline checks with:

```sh
python3 crosscheck.py vectors.json
```

If any check disagrees, the affected vector is **frozen**: do
not edit the expectation to match; report the divergence and
adjudicate per the spec's G4 rule.

## Open questions / ambiguities (recorded, not silently settled)

- **255-character domain (H-06):** the 1-byte length field counts
  the full domain string **including dots** - 4 x 63-char labels
  + 3 dots = 255 bytes. The domain-length cap is a cap on
  transmitted bytes, not on label characters.
- **Port 0 (H-10, P1):** the wire encoding is unambiguous
  (`0x0000`); whether a server accepts a CONNECT to port 0 is a
  rig question, not a vector question.
- **Empty UDP packet (U-02):** the encoding is fixed (length
  field 0 + CRLF + no payload). Whether a zero-length packet is
  accepted is undetermined by the spec (route spec §6 item 2);
  acceptance is decided by the trojan-go live test.
- **Length 0 with trailing bytes (N-06):** recorded as
  `protocol_error` per route spec §4.4. Whether a decoder must
  treat trailing bytes as the next packet or as an error is
  decided by the trojan-go live test; this vector records the
  spec §4.4 expectation.
- **Non-ASCII passwords (A-03/H-09):** the SHA224 input is the
  password's UTF-8 bytes (route spec §4.2).
