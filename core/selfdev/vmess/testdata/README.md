# VMess test vectors

`vectors.json` is the frozen vector set for the self-developed
VMess engine, generated per `docs/自研协议路线-03-vmess.md`
§2.2 and §5. Every UUID in it is a **TEST-ONLY** value.

## Regeneration (must be byte-identical)

```sh
cd genvectors && go run .        # rewrites ../vectors.json
git diff ../vectors.json         # must be empty
```

A non-empty diff means the generator or an expectation changed.
Vector files are **append-only**: a changed expectation gets a
new vector ID with a supersedes note, never an in-place edit
(checklist rule F.2).

`genvectors` carries its own minimal `go.mod` (stdlib +
`golang.org/x/crypto` for ChaCha20-Poly1305/SHAKE128) so it
runs standalone. It shares no assembly code with the
self-developed VMess engine (spec §5 dual-source rule).

## Dual-source cross-checks (checklist rule F.1)

Every P0 expectation carries at least two independent sources,
recorded per vector in its `sources` field:

| Family | Source 1 | Source 2 |
| --- | --- | --- |
| CmdKey / KDF (K-01..06) | VMess spec §2.2 + generator | Python `hashlib`/`hmac` (`crosscheck.py`) |
| EAuID (E-01) | VMess spec §2.2 + generator | Python `zlib.crc32` + AES block (`crosscheck.py`) |
| Instruction (I-01..05) | VMess spec §2.2 + generator | Python independent instruction assembly (`crosscheck.py`) |
| Request header (R-01..04) | VMess spec §2.2 + generator | Python AES-GCM assembly (`crosscheck.py`) |
| Data chunks (D-01..06) | VMess spec §2.2 + generator | Python AES-GCM/ChaCha + SHAKE128 mask (`crosscheck.py`) |
| Response (S-01..04) | VMess spec §2.2 + generator | Python independent response assembly (`crosscheck.py`) |
| Negative response (N-01..04) | VMess spec §4.4 | Python reference decoder rejects at the recorded stage (`crosscheck.py`) |

The third source - live interop against v2ray-core v5.53.0 /
sing-box v1.14.4 - is exercised by the differential rig
(`core/selfdev/diffrig/vmess_rig_test.go`) and recorded in the
S1 run record, not in this file.

Run the offline checks with:

```sh
python3 crosscheck.py vectors.json   # needs the `cryptography` package
```

If any check disagrees, the affected vector is **frozen**: do
not edit the expectation to match; report the divergence and
adjudicate per the spec's G4 rule.

## Measured corrections baked into this set (S1, 2026-12-28)

Two readings of the protocol page did not survive black-box
measurement; the vectors encode the measured truth and the S1
run record carries the evidence:

- **KDF nesting**: the page's creator pseudocode denotes an
  HMAC whose *hash function is the previous level's HMAC*
  (not a chain of digests re-keyed in the plain way). A digest-
  chain implementation produces EAuIDs real servers reject as
  `invalid user`; the nested construction opens genuine
  captured streams (EAuID CRC, ALength/AHeader GCM, instruction
  FNV and chunk payload all verify).
- **Response length segment**: its 2-byte value is the
  response content's **plaintext** length (the sealed segment
  on the wire is that + 16 tag bytes), measured against
  v2ray-core v5.53.0 (a 4-byte content plaintext arrived with
  length value 4, not 20).
