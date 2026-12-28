// Package vmess is the project's self-developed VMess client
// engine (spec: docs/自研协议路线-03-vmess.md). It implements
// the client outbound for the v1 scope of spec section 1.2 -
// VMessAEAD only (alterId 0), raw/tcp direct connections with
// an optional outer TLS layer, data ciphers aes-128-gcm /
// chacha20-poly1305 / auto / none, TCP (Cmd 0x01) and UDP
// (Cmd 0x02) - behind plain Go interfaces, so the composite
// adapter in core/selfdev can route VMess nodes to it while
// sing-box remains the fallback backend and differential
// control group.
//
// Cryptography is assembled exclusively from vetted primitives
// (Go standard library crypto/aes, crypto/cipher, crypto/hmac,
// crypto/sha256, crypto/md5 at the spec-mandated positions
// only, and golang.org/x/crypto for ChaCha20-Poly1305 and
// SHAKE128). Per the spec's red line (section 0), no
// cryptographic primitive is implemented in this package; only
// protocol framing and session management are. The KDF's
// nested-HMAC assembly follows the protocol page's creator
// pseudocode; its exact nesting semantics were pinned by
// black-box measurement against real client/server streams
// during S1 (see the S1 run record): each level's HMAC uses
// the previous level's HMAC as its hash function.
//
// Credentials are UUIDs (spec 9.1 via spec section 0): they
// are never logged, and test values in this package's tests
// are TEST-ONLY.
package vmess

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// Command bytes (spec section 2.2).
const (
	CmdTCP = 0x01
	CmdUDP = 0x02
)

// Data security (Sec) bytes (spec section 2.2).
const (
	secLegacyCFB = 0x01
	secAESGCM    = 0x03
	secChaCha    = 0x04
	secNone      = 0x05
)

// Cipher names in the unified node model (spec section 2.3).
const (
	CipherAuto    = "auto"
	CipherAESGCM  = "aes-128-gcm"
	CipherChaCha  = "chacha20-poly1305"
	CipherNone    = "none"
	CipherZero    = "zero"
)

// MaxChunkPlaintext is the send-side per-chunk plaintext cap,
// aligned with the control group's measured 15000 B (spec
// section 2.2, S0 item 8). The receive side tolerates chunks
// up to the protocol maximum of 2^14 plaintext bytes.
const MaxChunkPlaintext = 15000

// protocolMaxChunkPlaintext is the protocol ceiling for one
// chunk's plaintext (2^14); receive-side only.
const protocolMaxChunkPlaintext = 16384

// ErrProtocol marks a structurally invalid peer message.
var ErrProtocol = errors.New("vmess: protocol violation")

// Config carries the VMess node parameters the engine consumes
// (spec section 2.3). TLS selects the outer TLS layer
// (security.type=tls); ServerName/ALPN/AllowInsecure apply
// only then, with the Trojan slice's semantics.
type Config struct {
	UUID     string
	Cipher   string // "", auto, aes-128-gcm, chacha20-poly1305, none
	TLS      bool
	// UDPEnabled mirrors the node model's udp switch: when
	// false, DialUDP refuses with KindUnsupported (spec
	// section 2.2: udp=false serves TCP only).
	UDPEnabled    bool
	ServerName    string
	ALPN          []string
	AllowInsecure bool
	// RootCAs overrides the system roots for the outer TLS
	// layer. Nil means system roots. Test-only wiring.
	RootCAs *x509.CertPool
	Dialer  *net.Dialer
	// Now is a test seam for the EAuID timestamp (the spec
	// forbids touching the host clock in rigs; spec section
	// 4.1). Nil means time.Now. Production never sets it.
	Now func() time.Time
	// Rand is a test seam for every random draw (EAuID rand,
	// header nonce, request IV/Key, response V). Nil means
	// crypto/rand. Production never sets it.
	Rand io.Reader
}

// Client is a VMess client engine bound to one UUID and data
// cipher. It is safe for concurrent use; each Dial creates
// independent session state.
type Client struct {
	uuid   [16]byte
	cmdKey []byte
	sec    byte // resolved Sec byte actually sent
	cfg    Config
	dialer *net.Dialer
	rand   io.Reader
}

// ParseUUID parses a standard UUID string (hyphenated, or a
// bare 32-digit hex string) into its 16 raw bytes - the form
// CmdKey derivation consumes (spec section 2.2: the UUID's raw
// bytes, not its string form).
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 {
		return out, fmt.Errorf("uuid %q is not a standard UUID", s)
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return out, fmt.Errorf("uuid %q is not a standard UUID", s)
	}
	copy(out[:], b)
	return out, nil
}

// CmdKey derives the 16-byte command key from a UUID's raw
// bytes (protocol page formula; MD5 appears only here and in
// the ChaCha data-key derivation, the two positions the spec
// mandates, section 0 red line 1).
func CmdKey(uuid []byte) []byte {
	h := md5.New()
	h.Write(uuid)
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	return h.Sum(nil)
}

// hashFunc is a one-shot keyed hash: the digest of a whole
// message under one KDF level.
type hashFunc func(msg []byte) []byte

// hmacLevel builds the next KDF level: an HMAC (RFC 2104,
// block size 64) whose hash function is the previous level's
// HMAC - the nesting the protocol page's creator pseudocode
// denotes, pinned by S1 black-box measurement.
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

// KDF derives a subkey from a master key and path components
// (protocol page): level 0 is HMAC-SHA256 keyed with
// "VMess AEAD KDF"; each path component re-keys an HMAC whose
// hash function is the previous level's HMAC; the master key
// is the final level's message. It is a pure function of its
// inputs so the frozen vector set can check it offline; the
// vector generator must not import this function (spec
// section 5: independent assembly).
func KDF(key []byte, path ...[]byte) []byte {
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

// EAuID builds the 16-byte encrypted authentication ID for a
// timestamp and 4 random bytes (protocol page): the plaintext
// is ts (8 B big-endian unix seconds) || rand || CRC32-IEEE
// of the first 12 bytes, AES-128 block-encrypted under
// KDF(cmdKey, "AES Auth ID Encryption")[:16].
func EAuID(cmdKey []byte, ts int64, rand4 []byte) []byte {
	plain := make([]byte, 0, 16)
	var tb [8]byte
	binary.BigEndian.PutUint64(tb[:], uint64(ts))
	plain = append(plain, tb[:]...)
	plain = append(plain, rand4...)
	var cb [4]byte
	binary.BigEndian.PutUint32(cb[:], crc32.ChecksumIEEE(plain))
	plain = append(plain, cb[:]...)
	block, err := aes.NewCipher(KDF(cmdKey, []byte("AES Auth ID Encryption"))[:16])
	if err != nil {
		panic(err) // 16-byte key cannot fail
	}
	out := make([]byte, 16)
	block.Encrypt(out, plain)
	return out
}

// resolveSec maps a model cipher name to the Sec byte the
// engine sends (spec section 2.2). The empty string normalises
// to auto, mirroring the control-group adapter's compile rule.
// auto resolves per the V2Ray configuration documentation:
// aes-128-gcm on amd64/arm64/s390x, chacha20-poly1305
// elsewhere. An out-of-scope name is KindUnsupported.
func resolveSec(cipherName string) (byte, error) {
	switch cipherName {
	case "", CipherAuto:
		return autoSec(), nil
	case CipherAESGCM:
		return secAESGCM, nil
	case CipherChaCha:
		return secChaCha, nil
	case CipherNone:
		return secNone, nil
	}
	return 0, kernel.NewError(kernel.KindUnsupported, "vmess.NewClient",
		"cipher is out of scope for the self-developed engine: "+cipherName, nil)
}

// NewClient validates the node parameters and builds a Client.
//
// Error classification (spec section 3.4): a malformed UUID is
// KindInvalidConfig; an out-of-scope cipher (zero, or a value
// outside the model enum) is KindUnsupported - both before any
// network activity.
func NewClient(cfg Config) (*Client, error) {
	uuid, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vmess.NewClient",
			"vmess uuid is not a standard UUID", err)
	}
	sec, err := resolveSec(cfg.Cipher)
	if err != nil {
		return nil, err
	}
	d := cfg.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	r := cfg.Rand
	if r == nil {
		r = rand.Reader
	}
	return &Client{
		uuid:   uuid,
		cmdKey: CmdKey(uuid[:]),
		sec:    sec,
		cfg:    cfg,
		dialer: d,
		rand:   r,
	}, nil
}

func (c *Client) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

func (c *Client) random(b []byte) error {
	_, err := io.ReadFull(c.rand, b)
	return err
}

// SecByte reports the resolved data-security byte the engine
// sends for its configured cipher (after auto resolution).
func (c *Client) SecByte() byte { return c.sec }

// optByte is the Opt byte for the resolved cipher: encrypted
// ciphers send S+M (0x05, the control group's measured value,
// spec section 2.2), none sends 0x00 (basic-format raw stream).
func (c *Client) optByte() byte {
	if c.sec == secNone {
		return 0x00
	}
	return 0x05
}

// BuildInstruction assembles the instruction section plaintext
// (protocol page layout, spec section 2.2): Ver || request IV
// || request Key || response V || Opt || P/Sec || reserved ||
// Cmd || Port || address type || address || P padding bytes ||
// FNV1a checksum. The engine sends P=0 padding. Note the two
// classic traps the vectors pin down: the port precedes the
// address, and the address-type numbering differs from SOCKS5
// (domain is 0x02). It is a pure function of its inputs so the
// frozen vector set can check it offline.
func BuildInstruction(reqIV, reqKey []byte, respV, opt, sec, cmd byte, target shadowsocks.Addr) ([]byte, error) {
	if len(reqIV) != 16 || len(reqKey) != 16 {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vmess.BuildInstruction",
			"request IV and Key must be 16 bytes each", nil)
	}
	if cmd != CmdTCP && cmd != CmdUDP {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vmess.BuildInstruction",
			fmt.Sprintf("unknown vmess command 0x%02x", cmd), nil)
	}
	if target.Port < 0 || target.Port > 65535 {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vmess.BuildInstruction",
			fmt.Sprintf("port %d out of range 0..65535", target.Port), nil)
	}
	out := make([]byte, 0, 64)
	out = append(out, 0x01) // Ver
	out = append(out, reqIV...)
	out = append(out, reqKey...)
	// The P/Sec byte: high nibble is the padding length P
	// (the engine sends 0), low nibble is Sec.
	out = append(out, respV, opt, sec&0x0F, 0x00, cmd)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(target.Port))
	out = append(out, p[:]...)
	if ip := net.ParseIP(target.Host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x03)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(target.Host) == 0 || len(target.Host) > 255 {
			return nil, kernel.NewError(kernel.KindInvalidConfig, "vmess.BuildInstruction",
				fmt.Sprintf("domain length %d out of range 1..255", len(target.Host)), nil)
		}
		out = append(out, 0x02, byte(len(target.Host)))
		out = append(out, target.Host...)
	}
	f := fnv.New32a()
	f.Write(out)
	var fb [4]byte
	binary.BigEndian.PutUint32(fb[:], f.Sum32())
	return append(out, fb[:]...), nil
}

// headerKeys derives the ALength/AHeader AEAD key/nonce pairs
// for a request (protocol page formulas, AD = EAuID at use).
func headerKeys(cmdKey, eauid, nonce []byte) (lenKey, lenNonce, hdrKey, hdrNonce []byte) {
	lenKey = KDF(cmdKey, []byte("VMess Header AEAD Key_Length"), eauid, nonce)[:16]
	lenNonce = KDF(cmdKey, []byte("VMess Header AEAD Nonce_Length"), eauid, nonce)[:12]
	hdrKey = KDF(cmdKey, []byte("VMess Header AEAD Key"), eauid, nonce)[:16]
	hdrNonce = KDF(cmdKey, []byte("VMess Header AEAD Nonce"), eauid, nonce)[:12]
	return
}

// respKeys derives the response header key/nonce pairs: the
// Key derivations take the response Key as KDF master, the
// Nonce derivations the response IV (protocol page; the
// length segment's nonce path is "... Len IV", not "Len
// Nonce" - S0 item 12).
func respKeys(respKey, respIV []byte) (lenKey, lenNonce, hdrKey, hdrNonce []byte) {
	lenKey = KDF(respKey, []byte("AEAD Resp Header Len Key"))[:16]
	lenNonce = KDF(respIV, []byte("AEAD Resp Header Len IV"))[:12]
	hdrKey = KDF(respKey, []byte("AEAD Resp Header Key"))[:16]
	hdrNonce = KDF(respIV, []byte("AEAD Resp Header IV"))[:12]
	return
}

// SealHeader assembles the request header wire bytes for one
// session: EAuID || ALength || Nonce || AHeader (spec section
// 2.2). ts and all random draws are parameters so the frozen
// vector set can check the assembly offline.
func SealHeader(cmdKey []byte, ts int64, eauidRand, nonce, instruction []byte) ([]byte, error) {
	if len(eauidRand) != 4 || len(nonce) != 8 {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vmess.SealHeader",
			"EAuID rand must be 4 bytes and header nonce 8 bytes", nil)
	}
	ea := EAuID(cmdKey, ts, eauidRand)
	lk, ln, hk, hn := headerKeys(cmdKey, ea, nonce)
	lg, err := cipher.NewGCMWithNonceSize(aesCipher(lk), 12)
	if err != nil {
		return nil, err
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(instruction)))
	alength := lg.Seal(nil, ln, lb[:], ea)
	hg, err := cipher.NewGCMWithNonceSize(aesCipher(hk), 12)
	if err != nil {
		return nil, err
	}
	aheader := hg.Seal(nil, hn, instruction, ea)
	out := make([]byte, 0, 16+len(alength)+8+len(aheader))
	out = append(out, ea...)
	out = append(out, alength...)
	out = append(out, nonce...)
	out = append(out, aheader...)
	return out, nil
}

func aesCipher(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // key sizes are fixed by construction
	}
	return b
}

// dataAEAD builds the AEAD for one data-chunk direction under
// the resolved cipher: AES-128-GCM keyed with the body Key, or
// ChaCha20-Poly1305 keyed with MD5(Key) || MD5(MD5(Key))
// (protocol page formulas).
func dataAEAD(sec byte, bodyKey []byte) (cipher.AEAD, error) {
	switch sec {
	case secAESGCM:
		return cipher.NewGCM(aesCipher(bodyKey[:16]))
	case secChaCha:
		h1 := md5.Sum(bodyKey)
		h2 := md5.Sum(h1[:])
		return chacha20poly1305.New(append(h1[:], h2[:]...))
	}
	return nil, kernel.NewError(kernel.KindUnsupported, "vmess.dataAEAD",
		fmt.Sprintf("no AEAD for data security 0x%02x", sec), nil)
}

// chunkNonce builds the per-chunk AEAD nonce: the chunk count
// (2 B big-endian, from 0) || body IV bytes [2:12] (protocol
// page "bytes 3 to 12", 1-based; S0 item 12 pinned the
// reading).
func chunkNonce(count uint16, bodyIV []byte) []byte {
	n := make([]byte, 0, 12)
	var cb [2]byte
	binary.BigEndian.PutUint16(cb[:], count)
	n = append(n, cb[:]...)
	return append(n, bodyIV[2:12]...)
}

// shakeMask is a sequential SHAKE128 byte stream (the Opt M
// length mask source): RequestMask = Shake(request IV),
// ResponseMask = Shake(response IV).
type shakeMask struct {
	h sha3.ShakeHash
}

func newShakeMask(iv []byte) *shakeMask {
	h := sha3.NewShake128()
	h.Write(iv)
	return &shakeMask{h: h}
}

// next returns the next 2 mask bytes as a uint16.
func (m *shakeMask) next() uint16 {
	var b [2]byte
	_, _ = io.ReadFull(m.h, b[:])
	return binary.BigEndian.Uint16(b[:])
}

// session carries one connection's data-plane state.
type session struct {
	sec     byte
	reqIV   []byte
	reqKey  []byte
	respV   byte
	respKey []byte // SHA256(reqKey)[:16]
	respIV  []byte // SHA256(reqIV)[:16]

	wCount uint16
	wMask  *shakeMask
	rCount uint16
	rMask  *shakeMask
	wAEAD  cipher.AEAD
	rAEAD  cipher.AEAD
}

func newSession(sec byte, reqIV, reqKey []byte, respV byte) (*session, error) {
	s := &session{sec: sec, reqIV: reqIV, reqKey: reqKey, respV: respV}
	rk := sha256.Sum256(reqKey)
	s.respKey = rk[:16]
	ri := sha256.Sum256(reqIV)
	s.respIV = ri[:16]
	if sec == secNone {
		return s, nil
	}
	var err error
	if s.wAEAD, err = dataAEAD(sec, reqKey); err != nil {
		return nil, err
	}
	if s.rAEAD, err = dataAEAD(sec, s.respKey); err != nil {
		return nil, err
	}
	s.wMask = newShakeMask(reqIV)
	s.rMask = newShakeMask(s.respIV)
	return s, nil
}

// dialRaw establishes the underlying stream to the VMess
// server: a plain TCP connection, wrapped in TLS when the node
// carries security=tls (spec section 2.2 TLS face, Trojan
// slice semantics).
func (c *Client) dialRaw(ctx context.Context, serverAddr string) (net.Conn, error) {
	raw, err := c.dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, kernel.NewError(kernel.KindNetwork, "vmess.dial",
			"dial vmess server", err)
	}
	if !c.cfg.TLS {
		return raw, nil
	}
	sni := c.cfg.ServerName
	if sni == "" {
		if host, _, err := net.SplitHostPort(serverAddr); err == nil {
			sni = host
		}
	}
	tcfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         append([]string(nil), c.cfg.ALPN...),
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.cfg.AllowInsecure, //nolint:gosec // allowInsecure is a node-model field, consumed as-is
	}
	if c.cfg.RootCAs != nil {
		tcfg.RootCAs = c.cfg.RootCAs
	}
	tconn := tls.Client(raw, tcfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "vmess.dial",
			"TLS handshake with vmess server failed", err)
	}
	return tconn, nil
}

// openSession dials the server and writes the request header
// for one session to target with the given command, returning
// the live stream connection and its session state. A returned
// connection is "header sent", not "authenticated" - VMess has
// no handshake response; authentication failure surfaces on
// the first read (spec section 3.2), where the response header
// is verified against the request's response V.
func (c *Client) openSession(ctx context.Context, serverAddr string, cmd byte, target shadowsocks.Addr) (net.Conn, *session, error) {
	reqIV := make([]byte, 16)
	reqKey := make([]byte, 16)
	nonce := make([]byte, 8)
	eaRand := make([]byte, 4)
	var v [1]byte
	for _, b := range [][]byte{reqIV, reqKey, nonce, eaRand, v[:]} {
		if err := c.random(b); err != nil {
			return nil, nil, kernel.NewError(kernel.KindInternal, "vmess.openSession",
				"draw session randomness", err)
		}
	}
	ins, err := BuildInstruction(reqIV, reqKey, v[0], c.optByte(), c.sec, cmd, target)
	if err != nil {
		return nil, nil, err
	}
	header, err := SealHeader(c.cmdKey, c.now().Unix(), eaRand, nonce, ins)
	if err != nil {
		return nil, nil, err
	}
	conn, err := c.dialRaw(ctx, serverAddr)
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	}
	if _, err := conn.Write(header); err != nil {
		_ = conn.Close()
		return nil, nil, kernel.NewError(kernel.KindHandshakeFailed, "vmess.openSession",
			"write vmess request header", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	sess, err := newSession(c.sec, reqIV, reqKey, v[0])
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, sess, nil
}

// DialTCP connects to the VMess server at serverAddr
// ("host:port") and returns a plaintext stream connection to
// target through it (Cmd 0x01). Writes are chunk-encoded per
// the data format; reads verify the response header (response
// V) before yielding payload, per spec section 3.2.
func (c *Client) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	raw, sess, err := c.openSession(ctx, serverAddr, CmdTCP, target)
	if err != nil {
		return nil, err
	}
	return newStreamConn(raw, sess), nil
}

// autoSec resolves the auto cipher for this platform (spec
// section 2.2, V2Ray configuration documentation).
func autoSec() byte {
	switch runtime.GOARCH {
	case "amd64", "arm64", "s390x":
		return secAESGCM
	}
	return secChaCha
}
