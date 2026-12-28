// Command genvectors generates the frozen VMess test vectors
// (testdata/vectors.json) for the self-developed VMess engine.
//
// It is an INDEPENDENT implementation written from the public
// protocol page (V2Fly developer docs, VMess protocol) and the
// project spec (docs/自研协议路线-03-vmess.md sections 2.2 and
// 5). It shares no assembly code with the self-developed engine
// in core/selfdev/vmess (spec section 5 dual-source rule): the
// engine is checked against these vectors, never the other way
// round. Every expectation is additionally cross-checked by
// ../crosscheck.py (a second independent implementation in
// Python) - see ../README.md.
//
// All UUIDs and payloads are TEST-ONLY values, generated from
// fixed seeds so regeneration is byte-identical.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"net"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"
)

// --- primitives assembled per the protocol page ----------------

// hashFunc is a one-shot keyed hash: the digest of a whole
// message under one KDF level.
type hashFunc func(msg []byte) []byte

// hmacLevel builds the next KDF level: an HMAC (RFC 2104,
// block size 64) whose hash function is the previous level.
func hmacLevel(prev hashFunc, key []byte) hashFunc {
	const blockSize = 64
	k := key
	if len(k) > blockSize {
		k = prev(k)
	}
	padded := make([]byte, blockSize)
	copy(padded, k)
	return func(msg []byte) []byte {
		inner := make([]byte, 0, blockSize+len(msg))
		for i := 0; i < blockSize; i++ {
			inner = append(inner, padded[i]^0x36)
		}
		inner = prev(append(inner, msg...))
		outer := make([]byte, 0, blockSize+len(inner))
		for i := 0; i < blockSize; i++ {
			outer = append(outer, padded[i]^0x5c)
		}
		return prev(append(outer, inner...))
	}
}

// kdf is the wire-truth VMess AEAD KDF (measured against real
// client/server streams during S1; the protocol page's creator
// pseudocode denotes this nesting): level 0 is HMAC-SHA256
// keyed with "VMess AEAD KDF"; each path component re-keys an
// HMAC whose hash function is the previous level's HMAC; the
// master key is the final level's message.
func kdf(key []byte, path ...[]byte) []byte {
	cur := func(msg []byte) []byte {
		h := hmac.New(sha256.New, []byte("VMess AEAD KDF"))
		h.Write(msg)
		return h.Sum(nil)
	}
	for _, p := range path {
		cur = hmacLevel(cur, p)
	}
	return cur(key)
}

func cmdKey(uuid []byte) []byte {
	h := md5.New()
	h.Write(uuid)
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	return h.Sum(nil)
}

func eauid(ck []byte, ts int64, rand4 []byte) []byte {
	plain := make([]byte, 0, 16)
	var tb [8]byte
	binary.BigEndian.PutUint64(tb[:], uint64(ts))
	plain = append(plain, tb[:]...)
	plain = append(plain, rand4...)
	var cb [4]byte
	binary.BigEndian.PutUint32(cb[:], crc32.ChecksumIEEE(plain))
	plain = append(plain, cb[:]...)
	key := kdf(ck, []byte("AES Auth ID Encryption"))[:16]
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	out := make([]byte, 16)
	block.Encrypt(out, plain)
	return out
}

func gcmSeal(key, nonce, pt, ad []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g.Seal(nil, nonce, pt, ad)
}

func headerKeys(ck, eauidB, nonce []byte) (lenKey, lenNonce, hdrKey, hdrNonce []byte) {
	lenKey = kdf(ck, []byte("VMess Header AEAD Key_Length"), eauidB, nonce)[:16]
	lenNonce = kdf(ck, []byte("VMess Header AEAD Nonce_Length"), eauidB, nonce)[:12]
	hdrKey = kdf(ck, []byte("VMess Header AEAD Key"), eauidB, nonce)[:16]
	hdrNonce = kdf(ck, []byte("VMess Header AEAD Nonce"), eauidB, nonce)[:12]
	return
}

func respKeys(respKey, respIV []byte) (lenKey, lenNonce, hdrKey, hdrNonce []byte) {
	lenKey = kdf(respKey, []byte("AEAD Resp Header Len Key"))[:16]
	lenNonce = kdf(respIV, []byte("AEAD Resp Header Len IV"))[:12]
	hdrKey = kdf(respKey, []byte("AEAD Resp Header Key"))[:16]
	hdrNonce = kdf(respIV, []byte("AEAD Resp Header IV"))[:12]
	return
}

// instruction assembles the instruction-section plaintext.
// opt is the full Opt byte; ps is the P|Sec byte.
func instruction(reqIV, reqKey []byte, respV, opt, ps, cmd byte, port uint16, addrType byte, addr []byte) []byte {
	out := []byte{0x01}
	out = append(out, reqIV...)
	out = append(out, reqKey...)
	out = append(out, respV, opt, ps, 0x00, cmd)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	out = append(out, pb[:]...)
	out = append(out, addrType)
	out = append(out, addr...)
	// P = 0 in all vectors: no margin bytes.
	f := fnv.New32a()
	f.Write(out)
	var fb [4]byte
	binary.BigEndian.PutUint32(fb[:], f.Sum32())
	out = append(out, fb[:]...)
	return out
}

func addrBytes(host string, port uint16) (byte, []byte) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return 0x01, v4
		}
		return 0x03, ip.To16()
	}
	return 0x02, append([]byte{byte(len(host))}, host...)
}

// dataAEAD builds the chunk AEAD for one direction.
func dataAEAD(sec byte, key, iv []byte) cipher.AEAD {
	switch sec {
	case 0x03:
		block, err := aes.NewCipher(key[:16])
		if err != nil {
			panic(err)
		}
		g, err := cipher.NewGCM(block)
		if err != nil {
			panic(err)
		}
		return g
	case 0x04:
		k1 := md5.Sum(key)
		k2 := md5.Sum(k1[:])
		ck := append(append([]byte{}, k1[:]...), k2[:]...)
		c, err := chacha20poly1305.New(ck)
		if err != nil {
			panic(err)
		}
		return c
	}
	panic("bad sec")
}

func chunkNonce(count uint16, iv []byte) []byte {
	n := make([]byte, 0, 12)
	var cb [2]byte
	binary.BigEndian.PutUint16(cb[:], count)
	n = append(n, cb[:]...)
	n = append(n, iv[2:12]...)
	return n
}

// chunkStream encodes payload as VMess standard-format chunks
// with the Shake length mask applied (Opt M on, P off), ending
// with the terminating empty chunk. iv is the direction's
// encryption IV (request IV or response IV).
func chunkStream(sec byte, key, iv, payload []byte, maxChunk int) []byte {
	aead := dataAEAD(sec, key, iv)
	shake := sha3.NewShake128()
	shake.Write(iv)
	mask := make([]byte, 2*(len(payload)/maxChunk+2))
	shake.Read(mask)
	var out []byte
	var count uint16
	mi := 0
	emit := func(pt []byte) {
		ct := aead.Seal(nil, chunkNonce(count, iv), pt, nil)
		count++
		l := uint16(len(ct)) ^ binary.BigEndian.Uint16(mask[mi:mi+2])
		mi += 2
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], l)
		out = append(out, lb[:]...)
		out = append(out, ct...)
	}
	for len(payload) > maxChunk {
		emit(payload[:maxChunk])
		payload = payload[maxChunk:]
	}
	emit(payload)
	emit(nil) // terminating empty chunk
	return out
}

// responseHeader builds the two response header segments for
// plaintext hdr. The length segment carries the content
// segment's PLAINTEXT length (the sealed segment on the wire
// is that plus the 16-byte tag) - pinned by live measurement
// against v2ray-core v5.53.0 during S1 (a 4-byte content
// plaintext arrived with length value 4, not 20).
func responseHeader(respKey, respIV, hdr []byte) []byte {
	lk, ln, hk, hn := respKeys(respKey, respIV)
	sealed := gcmSeal(hk, hn, hdr, nil)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(hdr)))
	lenSeg := gcmSeal(lk, ln, lb[:], nil)
	return append(lenSeg, sealed...)
}

// --- vector bookkeeping -----------------------------------------

type vector struct {
	ID       string         `json:"id"`
	Priority string         `json:"priority"`
	Category string         `json:"category"`
	Inputs   map[string]any `json:"inputs"`
	Expect   map[string]any `json:"expect"`
	Sources  []string       `json:"sources"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func pattern(n int, seed byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*31 + int(seed)) % 251)
	}
	return out
}

var (
	testUUID = []byte{0x40, 0x73, 0x20, 0x40, 0x00, 0x00, 0x40, 0x00,
		0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01} // 40732040-0000-4000-8000-000000000001 TEST-ONLY
	fixedTS    = int64(1760000000)
	fixedRand4 = []byte{0x11, 0x22, 0x33, 0x44}
	fixedNonce = []byte{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7}
	fixedReqIV = []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F}
	fixedReqKey = []byte{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F}
	fixedRespV = byte(0x5A)
)

const srcPair = "spec section 2.2 + this generator; python crosscheck.py (independent)"

func main() {
	ck := cmdKey(testUUID)
	ea := eauid(ck, fixedTS, fixedRand4)
	lk, ln, hk, hn := headerKeys(ck, ea, fixedNonce)
	respKeyB := sha256.Sum256(fixedReqKey)
	respIVB := sha256.Sum256(fixedReqIV)
	respKey, respIV := respKeyB[:16], respIVB[:16]
	rlk, rln, rhk, rhn := respKeys(respKey, respIV)

	var vecs []vector
	add := func(v vector) { vecs = append(vecs, v) }

	add(vector{"K-01", "P0", "cmdkey",
		map[string]any{"uuid": hx(testUUID)},
		map[string]any{"cmdkey": hx(ck)}, []string{srcPair}})
	add(vector{"K-02", "P0", "kdf",
		map[string]any{"cmdkey": hx(ck)},
		map[string]any{"eauid_key": hx(kdf(ck, []byte("AES Auth ID Encryption"))[:16])}, []string{srcPair}})
	add(vector{"K-03", "P0", "kdf",
		map[string]any{"cmdkey": hx(ck), "eauid": hx(ea), "nonce": hx(fixedNonce)},
		map[string]any{"length_key": hx(lk), "length_nonce": hx(ln)}, []string{srcPair}})
	add(vector{"K-04", "P0", "kdf",
		map[string]any{"cmdkey": hx(ck), "eauid": hx(ea), "nonce": hx(fixedNonce)},
		map[string]any{"header_key": hx(hk), "header_nonce": hx(hn)}, []string{srcPair}})
	add(vector{"K-05", "P0", "kdf",
		map[string]any{"request_key": hx(fixedReqKey), "request_iv": hx(fixedReqIV)},
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV)}, []string{srcPair}})
	add(vector{"K-06", "P0", "kdf",
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV)},
		map[string]any{"resp_length_key": hx(rlk), "resp_length_nonce": hx(rln),
			"resp_header_key": hx(rhk), "resp_header_nonce": hx(rhn)}, []string{srcPair}})

	add(vector{"E-01", "P0", "eauid",
		map[string]any{"uuid": hx(testUUID), "timestamp": fixedTS, "rand": hx(fixedRand4)},
		map[string]any{"eauid": hx(ea)}, []string{srcPair}})

	// Instruction plaintexts. ps byte: P=0 high nibble | Sec low.
	type icase struct {
		id, host string
		port     uint16
		sec, cmd byte
		opt      byte
	}
	icases := []icase{
		{"I-01", "192.0.2.1", 8388, 0x03, 0x01, 0x05},
		{"I-02", "example.com", 443, 0x04, 0x01, 0x05},
		{"I-03", "2001:db8::1", 53, 0x03, 0x02, 0x05},
		{"I-04", "a.b", 80, 0x05, 0x01, 0x00},
		{"I-05", "x", 1, 0x04, 0x02, 0x05},
	}
	instrByID := map[string][]byte{}
	for _, c := range icases {
		at, ab := addrBytes(c.host, c.port)
		ins := instruction(fixedReqIV, fixedReqKey, fixedRespV, c.opt, c.sec, c.cmd, c.port, at, ab)
		instrByID[c.id] = ins
		add(vector{c.id, "P0", "instruction",
			map[string]any{"request_iv": hx(fixedReqIV), "request_key": hx(fixedReqKey),
				"response_v": fixedRespV, "opt": c.opt, "sec": c.sec, "cmd": c.cmd,
				"host": c.host, "port": c.port},
			map[string]any{"instruction": hx(ins)}, []string{srcPair}})
	}

	// Full request headers for I-01..I-04.
	for _, id := range []string{"I-01", "I-02", "I-03", "I-04"} {
		ins := instrByID[id]
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(ins)))
		alength := gcmSeal(lk, ln, lb[:], ea)
		aheader := gcmSeal(hk, hn, ins, ea)
		full := append(append(append(append([]byte{}, ea...), alength...), fixedNonce...), aheader...)
		add(vector{"R-" + id[2:], "P0", "request",
			map[string]any{"instruction_id": id, "nonce": hx(fixedNonce)},
			map[string]any{"alength": hx(alength), "aheader": hx(aheader), "request_header": hx(full)},
			[]string{srcPair}})
	}

	// Data chunk streams (request direction).
	type dcase struct {
		id   string
		sec  byte
		size int
		seed byte
	}
	for _, c := range []dcase{
		{"D-01", 0x03, 100, 7},
		{"D-02", 0x03, 40000, 8},
		{"D-03", 0x04, 1024, 9},
		{"D-04", 0x03, 0, 10},
		{"D-05", 0x04, 15001, 11},
		{"D-06", 0x03, 15000, 12},
	} {
		payload := pattern(c.size, c.seed)
		stream := chunkStream(c.sec, fixedReqKey, fixedReqIV, payload, 15000)
		add(vector{c.id, "P0", "data",
			map[string]any{"sec": c.sec, "request_key": hx(fixedReqKey), "request_iv": hx(fixedReqIV),
				"payload_pattern_seed": c.seed, "payload_len": c.size},
			map[string]any{"payload": hx(payload), "stream": hx(stream)}, []string{srcPair}})
	}

	// Response header vectors.
	respHdrPlain := []byte{fixedRespV, 0x00, 0x00, 0x00}
	add(vector{"S-01", "P0", "response",
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV),
			"header_plaintext": hx(respHdrPlain)},
		map[string]any{"response_header": hx(responseHeader(respKey, respIV, respHdrPlain))},
		[]string{srcPair}})
	// Dynamic port command: Cmd=0x01, content = port(2) + address
	// per the protocol page tail table (23 bytes total content in
	// the S0 fake-server sample: port + ipv4 + ... recorded in
	// the S0 report as a 23-byte content). Here: port 21011 and
	// an IPv4 address, M = len(content).
	dynContent := []byte{0x52, 0x13, 0x01, 127, 0, 0, 1}
	dynPlain := append([]byte{fixedRespV, 0x00, 0x01, byte(len(dynContent))}, dynContent...)
	add(vector{"S-02", "P1", "response",
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV),
			"header_plaintext": hx(dynPlain)},
		map[string]any{"response_header": hx(responseHeader(respKey, respIV, dynPlain))},
		[]string{srcPair}})

	// Response data chunks (Sec mirrors the request cipher;
	// response direction uses response key/IV and ResponseMask).
	for _, c := range []dcase{
		{"S-03", 0x03, 100, 21},
		{"S-04", 0x04, 1024, 22},
	} {
		payload := pattern(c.size, c.seed)
		stream := chunkStream(c.sec, respKey, respIV, payload, 15000)
		add(vector{c.id, "P0", "response-data",
			map[string]any{"sec": c.sec, "response_key": hx(respKey), "response_iv": hx(respIV),
				"payload_pattern_seed": c.seed, "payload_len": c.size},
			map[string]any{"payload": hx(payload), "stream": hx(stream)}, []string{srcPair}})
	}

	// Negative response vectors: expectations are rejection at
	// the named stage, checked by crosscheck.py (its decoder
	// must refuse) and by the engine's response-path tests.
	goodHdr := responseHeader(respKey, respIV, respHdrPlain)
	badV := responseHeader(respKey, respIV, []byte{fixedRespV ^ 0xFF, 0x00, 0x00, 0x00})
	add(vector{"N-01", "P0", "negative-response",
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV), "want_v": fixedRespV},
		map[string]any{"response_header": hx(badV), "expect": "reject:response-auth-v"},
		[]string{srcPair}})
	tampered := append([]byte{}, goodHdr...)
	tampered[0] ^= 0x01
	add(vector{"N-02", "P0", "negative-response",
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV), "want_v": fixedRespV},
		map[string]any{"response_header": hx(tampered), "expect": "reject:length-segment"},
		[]string{srcPair}})
	add(vector{"N-03", "P1", "negative-response",
		map[string]any{"response_key": hx(respKey), "response_iv": hx(respIV), "want_v": fixedRespV},
		map[string]any{"response_header": hx(goodHdr[:10]), "expect": "reject:truncated"},
		[]string{srcPair}})
	goodStream := chunkStream(0x03, respKey, respIV, pattern(100, 21), 15000)
	badStream := append([]byte{}, goodStream...)
	badStream[len(badStream)-1] ^= 0x01
	add(vector{"N-04", "P0", "negative-response",
		map[string]any{"sec": 3, "response_key": hx(respKey), "response_iv": hx(respIV)},
		map[string]any{"stream": hx(badStream), "expect": "reject:chunk-tag"},
		[]string{srcPair}})

	set := map[string]any{"version": 1, "vectors": vecs}
	data, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		panic(err)
	}
	out := "../vectors.json"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote %s with %d vectors\n", out, len(vecs))
}
