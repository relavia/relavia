# Hysteria2 test vectors

`vectors.json` is the frozen vector set for the self-developed
Hysteria2 engine, generated per `docs/自研协议路线-05-quic家族-
hysteria2-tuic.md` §6, with the byte facts pinned by S0 black-box
measurement (`docs/自研协议路线-05-quic家族-S0核对报告.md`):
the /auth header set (CC-RX always "0", padding random-length),
the Salamander transform (S-1/S-2 are the S0 hand-computed
vectors, frozen verbatim), TCPRequest/TCPResponse and
UDPMessage framing, and the QUIC varint boundaries. Every
credential-looking value in it is a **TEST-ONLY** value.

## Regeneration (must be byte-identical)

```sh
cd genvectors && go run . > ../vectors.json
git diff ../vectors.json         # must be empty
```

A non-empty diff means the generator or an expectation changed.
Vector files are **append-only**: a changed expectation gets a
new vector ID with a supersedes note, never an in-place edit
(checklist rule F.2).

`genvectors` carries its own minimal `go.mod` so it runs
standalone. It shares no assembly code with the self-developed
Hysteria2 engine (spec §6 dual-source rule): the varint, the
frame assembly and the Salamander transform are all written
again there, from the protocol page text.

## Dual-source cross-checks (checklist rule F.1)

Every P0 expectation carries at least two independent sources,
recorded per vector in its `sources` field:

- `genvectors` (Go, this directory) - first source;
- `crosscheck.py` (Python, stdlib only) - second source:
  recomputes every deterministic expectation from the inputs
  (`python3 crosscheck.py vectors.json` must print 26/26);
- the engine's own `TestVectors` (`../vectors_test.go`) - the
  third check, running the engine's assembly/parsing code
  against the same frozen bytes.

S-1/S-2 additionally rest on the S0 report's hand computation
(Python hashlib), making them three-source vectors.
