# VLESS test vectors

`vectors.json` is the frozen vector set for the self-developed
VLESS engine, generated per `docs/自研协议路线-04-vless.md`
§2.2 and §5, with the byte facts pinned by S0 black-box
measurement (`docs/自研协议路线-04-vless-S0核对报告.md`).
Every UUID in it is a **TEST-ONLY** value.

## Regeneration (must be byte-identical)

```sh
cd genvectors && go run .        # rewrites ../vectors.json
git diff ../vectors.json         # must be empty
```

A non-empty diff means the generator or an expectation changed.
Vector files are **append-only**: a changed expectation gets a
new vector ID with a supersedes note, never an in-place edit
(checklist rule F.2).

`genvectors` carries its own minimal `go.mod` (standard
library only - the VLESS base form has no protocol
cryptography) so it runs standalone. It shares no assembly
code with the self-developed VLESS engine (spec §5
dual-source rule).

## Dual-source cross-checks (checklist rule F.1)

Every P0 expectation carries at least two independent sources,
recorded per vector in its `sources` field:

| Family | Source 1 | Source 2 |
| --- | --- | --- |
| UUID parsing (U-01..03) | spec §2.2 + generator | Python `bytes.fromhex` (`crosscheck.py`) |
| Request headers (H-01..10) | spec §2.2 + S0 items 2/4 + generator | Python independent header assembly (`crosscheck.py`) |
| UDP frames (F-01..04) | spec §2.2 + S0 item 1 + generator | Python independent framing (`crosscheck.py`) |
| Response headers (S-01..04) | spec §2.2 + generator | Python strict reference parser (`crosscheck.py`) |
| Negative response (N-01..05) | spec §4.4 + generator | Python reference parser rejects at the recorded stage (`crosscheck.py`) |

The third source - live interop against Xray-core v26.12.22 /
sing-box v1.14.4 - is exercised by the differential rig
(`core/selfdev/diffrig/vless_rig_test.go`) and recorded in the
S1 run record, not in this file.

Run the offline checks with:

```sh
python3 crosscheck.py vectors.json   # standard library only
```

If any check disagrees, the affected vector is **frozen**: do
not edit the expectation to match; report the divergence and
adjudicate per the spec's G4 rule.

## Measured facts baked into this set (S0, 2026-12-31)

- **Version byte is 0** in both directions; the protocol
  page's "test 0 / release 1" wording does not match any
  measured implementation, and versions 1/2 are rejected by
  servers A and B (S0 item 2). N-01/N-02 pin the rejection,
  including the fallbacks trap byte 'H' (0x48).
- **Port precedes the address**, and the address-type
  numbering is IPv4=0x01 / domain=0x02 / IPv6=0x03 (protocol
  page; S0 item 12) - the H family pins both, including the
  domain length boundaries 1/255 and port boundaries 0/65535.
- **UDP length counts the payload itself** (S0 item 1); F-01
  pins the empty datagram as a bare zero length.
- Response Addons are skipped **by length**, never assumed
  empty (spec §2.2): S-02/S-04 carry non-empty Addons, N-04
  pins the exaggerated-length truncation.
